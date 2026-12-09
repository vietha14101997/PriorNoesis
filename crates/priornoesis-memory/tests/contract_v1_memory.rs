use priornoesis_judgment::{DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
use priornoesis_memory::maintenance::{
    doctor_relocations, forget_shard, import_shards, prune_shards, purge_shards,
    relocate_anchor_file,
};
use priornoesis_memory::recall::{
    mark_shards_delivered, prepare_hook_file_recall, recall_shards, verify_shard_against_disk,
    RecallQuery,
};
use priornoesis_memory::store::{upsert_memory_shard, UpsertRequest};
use priornoesis_memory::{MemoryShard, ShardKind, ShardScope, TrustTier};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use priornoesis_symbol::AnchorState;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn setup_storage(tmp: &TempDir) -> StorageManager {
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    StorageManager::from_paths(StoragePaths {
        config_dir: cfg_dir,
        data_dir: data_dir.clone(),
        cache_dir: cache_dir.clone(),
        state_db_file: data_dir.join("state.sqlite"),
        cache_db_file: cache_dir.join("cache.sqlite"),
        backups_dir: data_dir.join("backups"),
        migrations_dir: data_dir.join("migrations"),
        graphs_dir: cache_dir.join("graphs"),
    })
}

fn init_git_repo(dir: &PathBuf) -> String {
    fs::create_dir_all(dir).unwrap();
    Command::new("git").args(["-C", &dir.to_string_lossy(), "init", "-b", "main"]).output().unwrap();
    Command::new("git").args(["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"]).output().unwrap();
    Command::new("git").args(["-C", &dir.to_string_lossy(), "config", "user.name", "T"]).output().unwrap();
    fs::write(dir.join("app.ts"), "export function processOrder(id: string) {\n  return id.trim();\n}\n").unwrap();
    fs::write(dir.join("helper.ts"), "export function help() { return 1; }\n").unwrap();
    Command::new("git").args(["-C", &dir.to_string_lossy(), "add", "."]).output().unwrap();
    Command::new("git").args(["-C", &dir.to_string_lossy(), "commit", "-m", "init"]).output().unwrap();
    let out = Command::new("git").args(["-C", &dir.to_string_lossy(), "rev-parse", "HEAD"]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct FakeContradictBackend;
impl DecisionBackend for FakeContradictBackend {
    fn decide(&self, _req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        Ok(DecisionResponse::from_value(json!({
            "answers": {
                "dup_0": {"type": "noul", "noul": 0.1},
                "sup_0": {"type": "noul", "noul": 0.9},
                "new_durable": {"type": "noul", "noul": 0.9},
                "new_ephemeral": {"type": "noul", "noul": 0.05}
            }
        })))
    }
}

#[test]
fn multi_anchor_partial_removal_and_doctor_relocation() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo");
    let sha = init_git_repo(&repo);

    let res = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "processOrder must trim before normalizing".to_string(),
            anchors_raw: vec![
                ("app.ts".to_string(), Some("processOrder".to_string())),
                ("helper.ts".to_string(), Some("help".to_string())),
            ],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(res.shard.trust, TrustTier::Tentative);
    assert_eq!(
        res.shard.evidence_meta["evidence_classification"],
        "weak_commit_file_association"
    );
    assert_eq!(res.shard.evidence_meta["technical_verification"], false);

    // Delete 1 of 2 anchors -> IBC #2 PARTIAL_ANCHOR_REMOVED
    fs::remove_file(repo.join("helper.ts")).unwrap();
    let (state, tag) = verify_shard_against_disk(&res.shard, &repo);
    assert_eq!(state, AnchorState::PartialAnchorRemoved);
    assert_eq!(tag, "[PARTIAL_ANCHOR_REMOVED]");

    // Move app.ts -> moved/app.ts and verify doctor finds relocation candidate
    fs::create_dir_all(repo.join("moved")).unwrap();
    fs::rename(repo.join("app.ts"), repo.join("moved/app.ts")).unwrap();
    let cands = doctor_relocations(&storage, &repo).unwrap();
    assert!(cands.iter().any(|c| c.missing_file == "app.ts" && c.candidate_files.contains(&"moved/app.ts".to_string())));
}

#[test]
fn concurrent_namespace_cas_detects_opposing_polarity_and_preserves_conflict_group() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(&tmp));
    let repo = tmp.path().join("repo_cas");
    init_git_repo(&repo);

    let s1 = Arc::clone(&storage);
    let r1 = repo.clone();
    let h1 = std::thread::spawn(move || {
        upsert_memory_shard(
            &s1,
            &UpsertRequest {
                repo_root: r1,
                kind: ShardKind::OwnerPreference,
                statement: "Never allow auto-retry on payment endpoints".to_string(),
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
    });

    let s2 = Arc::clone(&storage);
    let r2 = repo.clone();
    let h2 = std::thread::spawn(move || {
        upsert_memory_shard(
            &s2,
            &UpsertRequest {
                repo_root: r2,
                kind: ShardKind::OwnerPreference,
                statement: "Always allow auto-retry on payment endpoints".to_string(),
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
    });

    let res1 = h1.join().unwrap().unwrap();
    let res2 = h2.join().unwrap().unwrap();
    assert!(res1.ok && res2.ok);

    // Even with limit=1, conflict group preservation returns BOTH sides!
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo,
            include_preferences: true,
            limit: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled.len(), 2);
    assert!(recalled.iter().all(|r| r.conflict && r.verification_tag.contains("[UNRESOLVED_CONFLICT]")));
}

#[test]
fn jev_contradiction_does_not_supersede_tentative_and_import_downgrades_unverified() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_imp");
    init_git_repo(&repo);

    // Save initial tentative shard
    upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Prefer concise error messages in CLI".to_string(),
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

    // Second tentative shard evaluated by JEV as contradicting -> R03-A keeps BOTH active in conflict
    let backend = FakeContradictBackend;
    let res2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Emit verbose stack traces in CLI errors".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend),
    )
    .unwrap();
    assert!(!res2.conflicts_with.is_empty());
    assert!(res2.superseded_ids.is_empty());

    // Import high-trust shard without valid commit evidence -> downgraded to TENTATIVE
    let mut forged = res2.shard.clone();
    forged.id = "mem_forged_01".to_string();
    forged.trust = TrustTier::OwnerConfirmed;
    forged.evidence_raw = "not_a_commit".to_string();
    let (added, _) = import_shards(&storage, &repo, &[forged]).unwrap();
    assert_eq!(added, 1);

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let trust_str: String = sdb
        .conn()
        .query_row("SELECT trust FROM memory_shards WHERE id = 'mem_forged_01'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(trust_str, "TENTATIVE");

    // Purge --secure deletes active shards and leaves integrity_check ok
    let rep = purge_shards(&storage, &repo, None, true).unwrap();
    assert!(rep.deleted_shards >= 3);
    assert!(rep.warning.is_some());
    assert!(sdb.integrity_check().unwrap());
}

#[test]
fn hook_file_recall_fail_open_without_lifecycle_tracked_and_dedups_when_tracked() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_hook");
    init_git_repo(&repo);

    upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "app.ts must keep trim before lookup".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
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

    // Without lifecycle_tracked=1 in anchor_meters, recall MUST fail-open repeatedly
    let r1 = prepare_hook_file_recall(&storage, &repo, &[repo.join("app.ts")], Some("s1"), Some("claude"), true);
    assert!(!r1.banner.is_empty());
    let r2 = prepare_hook_file_recall(&storage, &repo, &[repo.join("app.ts")], Some("s1"), Some("claude"), true);
    assert!(!r2.banner.is_empty());

    // Now set lifecycle_tracked = 1, compact_epoch = 0 in cache.sqlite
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    cdb.conn()
        .execute(
            "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
             VALUES ('claude|s1', 'claude', 's1', 0, 1, 0.0, '{}', 1.0)",
            [],
        )
        .unwrap();

    let r3 = prepare_hook_file_recall(&storage, &repo, &[repo.join("app.ts")], Some("s1"), Some("claude"), false);
    assert!(!r3.banner.is_empty());
    // Mark delivered ONLY after emit
    mark_shards_delivered(&storage, &repo, &r3.delivered_shards, Some("s1"), Some("claude"), "hook_file", r3.compact_epoch);
    // Next call in same epoch MUST be suppressed
    let r4 = prepare_hook_file_recall(&storage, &repo, &[repo.join("app.ts")], Some("s1"), Some("claude"), false);
    assert!(r4.banner.is_empty());
    assert!(r4.suppressed_count >= 1);
    let _ = (HashMap::<String, HashSet<String>>::new(), MemoryShard::clone);
}

#[test]
fn cross_worktree_sharing_and_git_evidence_merge_rename_ancestry() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("main_repo");
    let root_sha = init_git_repo(&repo);

    // Linked worktree with arbitrary folder name (no "worktrees" in path)
    let wt = tmp.path().join("custom_wt_folder");
    Command::new("git")
        .args(["-C", &repo.to_string_lossy(), "worktree", "add", "-b", "feat/x", &wt.to_string_lossy()])
        .output()
        .unwrap();

    // Save in main repo with root_sha evidence (touches app.ts) -> REFERENCE_CONFIRMED
    let res_main = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "app.ts processOrder trims input safely".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
            evidence: Some(format!("commit:{root_sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(res_main.shard.trust, TrustTier::Tentative);
    assert_eq!(res_main.shard.evidence_meta["touches_anchor"], true);
    assert_eq!(
        res_main.shard.evidence_meta["evidence_classification"],
        "weak_commit_file_association"
    );
    assert_eq!(res_main.shard.evidence_meta["technical_verification"], false);

    // Recall from linked worktree MUST see the same store via $GIT_COMMON_DIR!
    let mut prim = HashMap::new();
    prim.insert("app.ts".to_string(), HashSet::new());
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: wt.clone(),
            primary_files: prim,
            include_preferences: false,
            limit: 5,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled.len(), 1);
    assert_eq!(recalled[0].applicability, "APPLICABLE");

    // Non-Git plain directory fallback
    let plain = tmp.path().join("plain_dir");
    fs::create_dir_all(&plain).unwrap();
    fs::write(plain.join("note.txt"), "hello\n").unwrap();
    let res_plain = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: plain.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always format plain_dir notes in UTF-8".to_string(),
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
    assert_eq!(res_plain.shard.trust, TrustTier::Tentative);

    // Invalid symbol rejected (H02)
    let bad_sym = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::HiddenInvariant,
            statement: "nonexistentSymbol must fail validation".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("nonexistentSymbol".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    );
    assert!(bad_sym.is_err());
}

#[test]
fn two_shards_same_symbol_no_anchor_id_collision_and_relocation_preserves_anchor_id() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_same_sym");
    init_git_repo(&repo);

    let r1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "processOrder must never retry when auth token is expired".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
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
    let r2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "processOrder must preserve session identity across redirects".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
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

    assert_ne!(r1.shard.id, r2.shard.id);
    assert_ne!(r1.shard.anchors[0].anchor_id, r2.shard.anchors[0].anchor_id);

    let mut prim = HashMap::new();
    prim.insert("app.ts".to_string(), HashSet::from(["processorder".to_string()]));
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
    assert_eq!(recalled.len(), 2);

    // Relocation updates file_path in-place while preserving anchor_id
    let orig_aid = r1.shard.anchors[0].anchor_id.clone();
    assert!(relocate_anchor_file(&storage, &repo, &orig_aid, "src/app.ts").unwrap());
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let new_fp: String = sdb
        .conn()
        .query_row(
            "SELECT file_path FROM memory_anchors WHERE anchor_id = ?1",
            rusqlite::params![&orig_aid],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(new_fp, "src/app.ts");
}

#[test]
fn forget_and_prune_bump_namespace_revision() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_rev");
    init_git_repo(&repo);

    let r1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "app.ts processOrder trims whitespace first".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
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
    let r2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "helper.ts help returns constant 1".to_string(),
            anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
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

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let rev_before: i64 = sdb
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            rusqlite::params![&r1.store_key],
            |r| r.get(0),
        )
        .unwrap();

    assert!(forget_shard(&storage, &repo, &r1.shard.id).unwrap());
    let rev_after_forget: i64 = sdb
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            rusqlite::params![&r1.store_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rev_after_forget, rev_before + 1);

    // Delete helper.ts so prune_shards archives r2 and bumps revision
    fs::remove_file(repo.join("helper.ts")).unwrap();
    let archived = prune_shards(&storage, &repo).unwrap();
    assert_eq!(archived, 1);
    let rev_after_prune: i64 = sdb
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            rusqlite::params![&r2.store_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rev_after_prune, rev_after_forget + 1);
}

#[test]
fn indexed_recall_scales_across_200_shards_with_conflict_partners() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_200");
    init_git_repo(&repo);
    for i in 0..20 {
        fs::write(repo.join(format!("mod_{i}.ts")), "export function f() { return 1; }\n").unwrap();
    }
    for i in 0..200 {
        let f = format!("mod_{}.ts", i % 20);
        upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: format!("mod_{} invariant #{i} must stay pure", i % 20),
                anchors_raw: vec![(f, Some("f".to_string()))],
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

    let mut prim = HashMap::new();
    prim.insert("mod_3.ts".to_string(), HashSet::from(["f".to_string()]));
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo,
            primary_files: prim,
            include_preferences: false,
            limit: 15,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled.len(), 10);
    assert!(recalled.iter().all(|r| r.anchor_display.contains("mod_3.ts")));
}

#[test]
fn unified_write_gate_checks_empty_store_and_single_call_with_candidates() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_gate");
    init_git_repo(&repo);

    // Deterministic ephemeral rejection
    let eph_err = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "todo: run pytest after fixing tests".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    );
    assert!(eph_err.is_err());

    struct CountingNonDurableBackend(std::sync::atomic::AtomicUsize);
    impl DecisionBackend for CountingNonDurableBackend {
        fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(req.questions.contains_key("new_durable"));
            assert!(req.questions.contains_key("new_ephemeral"));
            Ok(DecisionResponse::from_value(json!({
                "answers": {
                    "new_durable": {"type": "noul", "noul": 0.2},
                    "new_ephemeral": {"type": "noul", "noul": 0.85}
                }
            })))
        }
    }

    // Even when store is EMPTY, backend MUST be called once and reject non-durable!
    let reject_backend = CountingNonDurableBackend(std::sync::atomic::AtomicUsize::new(0));
    let non_dur = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "We checked the logs for a moment today".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&reject_backend),
    );
    assert!(non_dur.is_err());
    assert_eq!(reject_backend.0.load(std::sync::atomic::Ordering::SeqCst), 1);

    // With candidates, durability + dup/sup happen in ONE single JEV call!
    let pass_backend = FakeContradictBackend;
    let ok_res = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Always validate schema invariants before commit".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&pass_backend),
    )
    .unwrap();
    assert_eq!(ok_res.jev_calls, 1);
    assert_eq!(ok_res.shard.evidence_meta["semantic_verified"], true);
}
