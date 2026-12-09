use priornoesis_judgment::{DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
use priornoesis_memory::maintenance::forget_shard;
use priornoesis_memory::store::{
    upsert_memory_shard, upsert_memory_shard_with_telemetry, CasUpsertTelemetry, UpsertRequest,
};
use priornoesis_memory::{MemoryError, ShardKind, ShardScope, TrustTier};
use priornoesis_storage::{LockWaitBudget, StorageError, StorageManager, StoragePaths};
use priornoesis_symbol::LegacyV1Resolver;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;
use tempfile::TempDir;

fn setup_storage(tmp: &Path) -> StorageManager {
    let cfg_dir = tmp.join("cfg");
    let data_dir = tmp.join("data");
    let cache_dir = tmp.join("cache");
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

fn init_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "init", "-b", "main"])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "config", "user.name", "T"])
        .output()
        .unwrap();
    fs::write(
        dir.join("app.ts"),
        "export function processOrder(id: string) {\n  return id.trim();\n}\n",
    )
    .unwrap();
    fs::write(dir.join("helper.ts"), "export function help() { return 1; }\n").unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "add", "."])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "commit", "-m", "init"])
        .output()
        .unwrap();
    let out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct HookedBackend<F: Fn(usize, &DecisionRequest) -> Value + Send + Sync> {
    calls: AtomicUsize,
    hook: F,
}

impl<F: Fn(usize, &DecisionRequest) -> Value + Send + Sync> HookedBackend<F> {
    fn new(hook: F) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            hook,
        }
    }
}

impl<F: Fn(usize, &DecisionRequest) -> Value + Send + Sync> DecisionBackend for HookedBackend<F> {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(DecisionResponse::from_value((self.hook)(idx, req)))
    }
}

fn durable_accept_response() -> Value {
    json!({
        "answers": {
            "new_durable": {"type": "noul", "noul": 0.9},
            "new_ephemeral": {"type": "noul", "noul": 0.05}
        }
    })
}

#[test]
fn control_a_uncontended_unchanged_behavior() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_a");
    init_git_repo(&repo);

    let resolver = LegacyV1Resolver::new();
    let mut tel = CasUpsertTelemetry::default();
    let out = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Always enforce deterministic serialization order".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &resolver,
        Some(&mut tel),
    )
    .unwrap();

    assert!(out.ok);
    assert_eq!(out.action, "created");
    assert_eq!(out.cas_retries, 0);
    assert_eq!(tel.cas_retries, 0);
    assert_eq!(tel.revision_mismatches, 0);
    assert_eq!(tel.revalidation_attempts, 0);
    assert_eq!(tel.committed_rev, Some(1));
    assert_eq!(tel.snapshot_age_at_commit, Some(0));
}

#[test]
fn control_b_revision_mismatch_unchanged_inputs_reuses_eval() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_b");
    init_git_repo(&repo);

    let st_ref = &storage;
    let rp_ref = &repo;
    let backend = HookedBackend::new(|call_idx, _req| {
        if call_idx == 0 {
            // Peer writes to unrelated file `helper.ts`, bumping revision 0 -> 1 without changing `app.ts` scope
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts help must always stay side-effect free".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        durable_accept_response()
    });

    let resolver = LegacyV1Resolver::new();
    let mut tel = CasUpsertTelemetry::default();
    let out = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "app.ts processOrder must validate trimmed order ids".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend),
        &resolver,
        Some(&mut tel),
    )
    .unwrap();

    assert_eq!(out.cas_retries, 0, "Path 1 must commit on attempt 0");
    assert_eq!(out.jev_calls, 1);
    assert_eq!(tel.revision_mismatches, 1);
    assert_eq!(tel.revalidation_attempts, 1);
    assert_eq!(tel.revalidation_reused_unchanged, 1);
    assert_eq!(tel.committed_rev, Some(2));
    assert_eq!(tel.snapshot_age_at_commit, Some(1));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn control_c_negative_changed_inputs_rejects_stale_eval_and_anchor_mutation() {
    // Part 1: Concurrent opposing shard in SAME scope during backend.decide -> must NOT reuse stale eval
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_c1");
        init_git_repo(&repo);

        let st_ref = &storage;
        let rp_ref = &repo;
        let backend = HookedBackend::new(|call_idx, req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "Always allow empty orders in processOrder".to_string(),
                        anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                        evidence: Some("user_explicit".to_string()),
                        explicit_supersedes: vec![],
                        scope: Some(ShardScope::RevisionBound),
                        owner_confirmed: false,
                        trust_override: None,
                        skip_durability_gate: false,
                    },
                    None,
                )
                .unwrap();
                return durable_accept_response();
            }
            assert!(
                req.questions.contains_key("sup_0"),
                "Retry must re-evaluate against the newly visible concurrent shard"
            );
            json!({
                "answers": {
                    "dup_0": {"type": "noul", "noul": 0.05},
                    "sup_0": {"type": "noul", "noul": 0.90},
                    "new_durable": {"type": "noul", "noul": 0.9},
                    "new_ephemeral": {"type": "noul", "noul": 0.05}
                }
            })
        });

        let resolver = LegacyV1Resolver::new();
        let mut tel = CasUpsertTelemetry::default();
        let out = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Never allow empty orders in processOrder".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend),
            &resolver,
            Some(&mut tel),
        )
        .unwrap();

        assert_eq!(out.cas_retries, 1);
        assert_eq!(out.jev_calls, 2);
        assert_eq!(tel.revalidation_fallback_backend_changed, 1);
        assert_eq!(tel.revalidation_reused_unchanged, 0);
        assert!(!out.conflicts_with.is_empty(), "Opposing shard must trigger conflict");
    }

    // Part 2 (Negative control against incomplete 4-tuple signature):
    // Anchor fp_v1_legacy mutates in SQLite without changing (id, status, statement, trust).
    // Complete ShardDecisionInput MUST detect the change and reject reuse.
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_c2");
        init_git_repo(&repo);

        let seed = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "processOrder checks currency code on every request".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();

        let st_ref = &storage;
        let sid_ref = seed.shard.id.clone();
        let sk_ref = seed.store_key.clone();
        let backend = HookedBackend::new(move |call_idx, _req| {
            if call_idx == 0 {
                let sdb = st_ref.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
                sdb.conn()
                    .execute(
                        "UPDATE memory_anchors SET fp_v1_legacy = 'mutated_legacy_fp' WHERE shard_id = ?1",
                        rusqlite::params![&sid_ref],
                    )
                    .unwrap();
                sdb.conn()
                    .execute(
                        "UPDATE memory_store_revisions SET revision = revision + 1 WHERE store_key = ?1",
                        rusqlite::params![&sk_ref],
                    )
                    .unwrap();
                return json!({
                    "answers": {
                        "dup_0": {"type": "noul", "noul": 0.90},
                        "sup_0": {"type": "noul", "noul": 0.05},
                        "new_durable": {"type": "noul", "noul": 0.90},
                        "new_ephemeral": {"type": "noul", "noul": 0.05}
                    }
                });
            }
            json!({
                "answers": {
                    "dup_0": {"type": "noul", "noul": 0.05},
                    "sup_0": {"type": "noul", "noul": 0.05},
                    "new_durable": {"type": "noul", "noul": 0.90},
                    "new_ephemeral": {"type": "noul", "noul": 0.05}
                }
            })
        });

        let resolver = LegacyV1Resolver::new();
        let mut tel = CasUpsertTelemetry::default();
        let out = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo,
                kind: ShardKind::HiddenInvariant,
                statement: "processOrder checks currency code and locale on every request".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend),
            &resolver,
            Some(&mut tel),
        )
        .unwrap();

        assert_eq!(tel.revalidation_fallback_backend_changed, 1);
        assert_eq!(tel.revalidation_reused_unchanged, 0);
        assert_eq!(out.jev_calls, 2);
        assert_eq!(out.action, "created");
    }

    // Part 3: backend = None Path 2 local reevaluation detects concurrent opposing polarity
    {
        let tmp = TempDir::new().unwrap();
        let storage = Arc::new(setup_storage(tmp.path()));
        let repo = tmp.path().join("repo_c3");
        init_git_repo(&repo);
        let bar = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for tid in 0..8 {
            let st = Arc::clone(&storage);
            let rp = repo.clone();
            let b = Arc::clone(&bar);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut tel = CasUpsertTelemetry::default();
                let stmt = if tid % 2 == 0 {
                    format!("Never auto-retry payment request batch {tid} on timeout")
                } else {
                    "Always auto-retry payment request batch on timeout".to_string()
                };
                // Force identical normalized topic on pair (0,1)
                let stmt = if tid == 0 {
                    "Never auto-retry payment request batch on timeout".to_string()
                } else if tid == 1 {
                    "Always auto-retry payment request batch on timeout".to_string()
                } else {
                    stmt
                };
                let res = upsert_memory_shard_with_telemetry(
                    &st,
                    &UpsertRequest {
                        repo_root: rp,
                        kind: ShardKind::OwnerPreference,
                        statement: stmt,
                        anchors_raw: vec![],
                        evidence: Some("user_explicit".to_string()),
                        explicit_supersedes: vec![],
                        scope: Some(ShardScope::Repository),
                        owner_confirmed: false,
                        trust_override: None,
                        skip_durability_gate: false,
                    },
                    None,
                    &LegacyV1Resolver::new(),
                    Some(&mut tel),
                )
                .unwrap();
                (res, tel)
            }));
        }
        let mut local_reevals = 0u32;
        for h in handles {
            let (_, t) = h.join().unwrap();
            local_reevals += t.revalidation_local_reevaluated;
        }
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let conflict_rows: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_links WHERE link_type = 'conflicts_with'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(conflict_rows >= 2, "Path 2 must preserve conflict links ({conflict_rows})");
        assert!(sdb.integrity_check().unwrap());
        let _ = local_reevals;
    }
}

#[test]
fn control_d_fresh_state_mutation_no_lost_corroboration_or_stale_supersession() {
    // Part 1: Concurrent corroboration & trust rank preservation without lost count/version
    {
        let tmp = TempDir::new().unwrap();
        let storage = Arc::new(setup_storage(tmp.path()));
        let repo = tmp.path().join("repo_d1");
        init_git_repo(&repo);

        let r0 = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Keep database migrations forward-only and idempotent".to_string(),
                anchors_raw: vec![],
                evidence: Some("owner_confirmed".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: true,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
        assert_eq!(r0.shard.trust, TrustTier::Tentative);
        assert_eq!(r0.shard.evidence_meta["caller_asserted_owner_flag"], true);
        assert_eq!(r0.shard.evidence_meta["owner_provenance"], false);

        let bar = Arc::new(Barrier::new(4));
        let mut hs = Vec::new();
        for _ in 0..4 {
            let st = Arc::clone(&storage);
            let rp = repo.clone();
            let b = Arc::clone(&bar);
            hs.push(std::thread::spawn(move || {
                b.wait();
                upsert_memory_shard(
                    &st,
                    &UpsertRequest {
                        repo_root: rp,
                        kind: ShardKind::OwnerPreference,
                        statement: "Keep database migrations forward-only and idempotent".to_string(),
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
                .unwrap()
            }));
        }
        for h in hs {
            let outcome = h.join().unwrap();
            assert_eq!(outcome.action, "duplicate_idempotent");
        }
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let (cnt, ver, trust_s): (u32, u32, String) = sdb
            .conn()
            .query_row(
                "SELECT corroboration_count, version, trust FROM memory_shards WHERE id = ?1",
                rusqlite::params![&r0.shard.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(cnt, 1, "WP-MEM-02 duplicate writes must remain idempotent without inflating corroboration");
        assert_eq!(ver, 1, "WP-MEM-02 duplicate writes must preserve semantic version");
        assert_eq!(trust_s, "TENTATIVE", "WP-MEM-01 caller-asserted owner_confirmed must downgrade to TENTATIVE");
    }

    // Part 2: Concurrent forget_shard on explicit_supersedes target must NOT overwrite forgotten status
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_d2");
        init_git_repo(&repo);

        let target = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Legacy preference destined to be forgotten concurrently".to_string(),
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

        let st_ref = &storage;
        let rp_ref = &repo;
        let tid = target.shard.id.clone();
        let backend = HookedBackend::new(move |call_idx, _req| {
            if call_idx == 0 {
                assert!(forget_shard(st_ref, rp_ref, &tid).unwrap());
            }
            durable_accept_response()
        });

        let out = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Replacement preference that targets forgotten shard".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![target.shard.id.clone()],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend),
        )
        .unwrap();
        assert!(out.superseded_ids.is_empty());
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let status_after: String = sdb
            .conn()
            .query_row(
                "SELECT status FROM memory_shards WHERE id = ?1",
                rusqlite::params![&target.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status_after, "forgotten", "fresh-state check must not resurrect/supersede forgotten shard");
    }
}

#[test]
fn control_e_concurrent_identical_statements_repository_and_revision_bound() {
    // Repository identical statements
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(tmp.path()));
    let repo = tmp.path().join("repo_e");
    let sha = init_git_repo(&repo);

    let bar = Arc::new(Barrier::new(8));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let st = Arc::clone(&storage);
            let rp = repo.clone();
            let b = Arc::clone(&bar);
            std::thread::spawn(move || {
                b.wait();
                upsert_memory_shard(
                    &st,
                    &UpsertRequest {
                        repo_root: rp,
                        kind: ShardKind::OwnerPreference,
                        statement: "Always return structured JSON errors from CLI".to_string(),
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
                .unwrap()
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }

    // RevisionBound identical statements anchored to processOrder with commit evidence
    let bar2 = Arc::new(Barrier::new(6));
    let hs2: Vec<_> = (0..6)
        .map(|_| {
            let st = Arc::clone(&storage);
            let rp = repo.clone();
            let s = sha.clone();
            let b = Arc::clone(&bar2);
            std::thread::spawn(move || {
                b.wait();
                upsert_memory_shard(
                    &st,
                    &UpsertRequest {
                        repo_root: rp,
                        kind: ShardKind::HiddenInvariant,
                        statement: "processOrder trims identifier prior to billing lookup".to_string(),
                        anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                        evidence: Some(format!("commit:{s}")),
                        explicit_supersedes: vec![],
                        scope: Some(ShardScope::RevisionBound),
                        owner_confirmed: false,
                        trust_override: None,
                        skip_durability_gate: false,
                    },
                    None,
                )
                .unwrap()
            })
        })
        .collect();
    for h in hs2 {
        h.join().unwrap();
    }

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let total: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    let pref_corr: u32 = sdb
        .conn()
        .query_row(
            "SELECT corroboration_count FROM memory_shards WHERE kind = 'OWNER_PREFERENCE'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let rev_corr: u32 = sdb
        .conn()
        .query_row(
            "SELECT corroboration_count FROM memory_shards WHERE kind = 'HIDDEN_INVARIANT'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(pref_corr, 1);
    assert_eq!(rev_corr, 1);
}

#[test]
fn control_f_concurrent_distinct_statements_preserves_all_state() {
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(tmp.path()));
    let repo = tmp.path().join("repo_f");
    init_git_repo(&repo);
    let bar = Arc::new(Barrier::new(16));
    let hs: Vec<_> = (0..16)
        .map(|tid| {
            let st = Arc::clone(&storage);
            let rp = repo.clone();
            let b = Arc::clone(&bar);
            std::thread::spawn(move || {
                b.wait();
                for it in 0..5 {
                    let mut tel = CasUpsertTelemetry::default();
                    let out = upsert_memory_shard_with_telemetry(
                        &st,
                        &UpsertRequest {
                            repo_root: rp.clone(),
                            kind: ShardKind::OwnerPreference,
                            statement: format!("Control F thread {tid} iteration {it} invariant"),
                            anchors_raw: vec![],
                            evidence: Some("user_explicit".to_string()),
                            explicit_supersedes: vec![],
                            scope: Some(ShardScope::Repository),
                            owner_confirmed: false,
                            trust_override: None,
                            skip_durability_gate: false,
                        },
                        None,
                        &LegacyV1Resolver::new(),
                        Some(&mut tel),
                    )
                    .unwrap();
                    assert!(out.ok);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
    let cnt: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    let rev: i64 = sdb
        .conn()
        .query_row("SELECT revision FROM memory_store_revisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 80);
    assert_eq!(rev, 80);
}

#[test]
fn control_g_atomicity_rollback_on_mid_mutation_failure() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_g");
    init_git_repo(&repo);

    let s1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Original preference prior to mid-mutation trigger abort".to_string(),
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

    // Trigger aborts during memory_links INSERT AFTER memory_shards UPDATE+INSERT and memory_anchors INSERT have executed in tx
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    sdb.conn()
        .execute_batch(
            "CREATE TRIGGER abort_link_insert BEFORE INSERT ON memory_links
             BEGIN
                 SELECT RAISE(ABORT, 'injected_atomicity_failure');
             END;",
        )
        .unwrap();
    drop(sdb);

    let err = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Superseding preference that must abort cleanly on link insert".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![s1.shard.id.clone()],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(err, MemoryError::Sqlite(_)));

    let sdb2 = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb2.integrity_check().unwrap());
    let shard_cnt: i64 = sdb2
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    let link_cnt: i64 = sdb2
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
        .unwrap();
    let (status_s1, sup_by, rev): (String, Option<String>, i64) = sdb2
        .conn()
        .query_row(
            "SELECT ms.status, ms.superseded_by, r.revision
             FROM memory_shards ms
             JOIN memory_store_revisions r ON r.store_key = ms.store_key
             WHERE ms.id = ?1",
            rusqlite::params![&s1.shard.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(shard_cnt, 1);
    assert_eq!(link_cnt, 0);
    assert_eq!(status_s1, "active");
    assert!(sup_by.is_none());
    assert_eq!(rev, 1);
}

#[test]
fn control_h_adr005_no_write_lock_during_backend_and_cap_fallback() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_h");
    init_git_repo(&repo);

    // Seed 257 OwnerPreference shards (> MAX_IN_TX_REVALIDATION_CANDIDATES = 256)
    for i in 0..257 {
        upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: format!("Seeded owner preference number {i} exceeding cap"),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: true,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
    }

    let st_ref = &storage;
    let rp_ref = &repo;
    let backend = HookedBackend::new(|call_idx, _req| {
        // Probe SQLite write lock availability DURING DecisionBackend::decide on every attempt
        let mut probe_db = st_ref.open_state_db(LockWaitBudget::SilentHookMs(50)).unwrap();
        let tx = probe_db
            .conn_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .expect("ADR-005: no SQLite write lock may be held during DecisionBackend::decide");
        drop(tx);

        if call_idx == 0 {
            // Bump store revision on unrelated `helper.ts` while `same_scope` has 257 shards -> cap fallback!
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts unrelated bump triggers 256 cap fallback".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        json!({
            "answers": {
                "dup_0": {"type": "noul", "noul": 0.05},
                "sup_0": {"type": "noul", "noul": 0.05},
                "dup_1": {"type": "noul", "noul": 0.05},
                "sup_1": {"type": "noul", "noul": 0.05},
                "dup_2": {"type": "noul", "noul": 0.05},
                "sup_2": {"type": "noul", "noul": 0.05},
                "dup_3": {"type": "noul", "noul": 0.05},
                "sup_3": {"type": "noul", "noul": 0.05},
                "dup_4": {"type": "noul", "noul": 0.05},
                "sup_4": {"type": "noul", "noul": 0.05},
                "dup_5": {"type": "noul", "noul": 0.05},
                "sup_5": {"type": "noul", "noul": 0.05},
                "dup_6": {"type": "noul", "noul": 0.05},
                "sup_6": {"type": "noul", "noul": 0.05},
                "dup_7": {"type": "noul", "noul": 0.05},
                "sup_7": {"type": "noul", "noul": 0.05},
                "new_durable": {"type": "noul", "noul": 0.9},
                "new_ephemeral": {"type": "noul", "noul": 0.05}
            }
        })
    });

    let resolver = LegacyV1Resolver::new();
    let mut tel = CasUpsertTelemetry::default();
    let out = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Unique preference tested above MAX_IN_TX_REVALIDATION_CANDIDATES cap".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend),
        &resolver,
        Some(&mut tel),
    )
    .unwrap();

    assert_eq!(tel.revalidation_fallback_candidate_cap, 1);
    assert_eq!(out.cas_retries, 1);
    assert!(backend.calls.load(Ordering::SeqCst) >= 1);
}

#[test]
fn control_i_error_propagation_cas_conflict_exhausted() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_i");
    init_git_repo(&repo);

    let st_ref = &storage;
    let rp_ref = &repo;
    let backend = HookedBackend::new(|call_idx, _req| {
        // Always inject a new OwnerPreference shard in same_scope so every attempt sees changed inputs -> 16 CAS retries exhausted
        upsert_memory_shard(
            st_ref,
            &UpsertRequest {
                repo_root: rp_ref.clone(),
                kind: ShardKind::OwnerPreference,
                statement: format!("Interfering same-scope write round {call_idx} forcing exhaustion"),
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
        durable_accept_response()
    });

    let resolver = LegacyV1Resolver::new();
    let mut tel = CasUpsertTelemetry::default();
    let err = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Contender preference expected to hit MAX_CAS_RETRIES exhaustion".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend),
        &resolver,
        Some(&mut tel),
    )
    .unwrap_err();

    assert!(matches!(err, MemoryError::CasConflictExhausted));
    assert!(tel.exhausted);
    assert_eq!(tel.cas_retries, 15);
    assert_eq!(tel.jev_calls, 16);
    assert_eq!(tel.revalidation_fallback_backend_changed, 16);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 16);
}

fn validate_control_j_worker_outputs(
    outputs: &[(usize, bool, &str)],
) -> Result<std::collections::BTreeMap<usize, (String, String)>, String> {
    use std::collections::{BTreeMap, BTreeSet};

    if outputs.len() != 6 {
        return Err(format!("expected 6 worker outputs, got {}", outputs.len()));
    }
    let mut seen_indices = BTreeSet::new();
    let mut parsed_workers = BTreeMap::new();

    for &(expected_pidx, exit_ok, stdout) in outputs {
        if expected_pidx >= 6 {
            return Err(format!("invalid expected_pidx {expected_pidx}"));
        }
        if !seen_indices.insert(expected_pidx) {
            return Err(format!("duplicate expected_pidx {expected_pidx}"));
        }
        if !exit_ok {
            return Err(format!("worker pidx={expected_pidx} exited non-zero"));
        }

        let mut running_1_count = 0usize;
        let mut test_line_count = 0usize;
        let mut worker_ok = false;
        let mut summary_count = 0usize;
        let mut summary_ok = false;
        let mut witnesses: Vec<(usize, String, String)> = Vec::new();

        for raw_ln in stdout.lines() {
            let ln = raw_ln.trim();
            if ln.is_empty() {
                continue;
            }
            if ln == "running 1 test" {
                running_1_count += 1;
            } else if ln.starts_with("running ") && ln.ends_with(" tests") {
                return Err(format!(
                    "worker pidx={expected_pidx} unexpected running suite header: {ln}"
                ));
            }
            if ln.starts_with("test ") && ln.contains(" ... ") {
                test_line_count += 1;
                if ln == "test d1_control_j_worker ... ok" {
                    worker_ok = true;
                } else {
                    return Err(format!(
                        "worker pidx={expected_pidx} unexpected test line: {ln}"
                    ));
                }
            }
            if ln.starts_with("test result:") {
                summary_count += 1;
                if ln.starts_with(
                    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 16 filtered out;",
                ) {
                    summary_ok = true;
                } else {
                    return Err(format!(
                        "worker pidx={expected_pidx} invalid child summary: {ln}"
                    ));
                }
            }
            if let Some(rest) = ln.strip_prefix("JEV_D1_CTRL_J_WORKER_COMPLETE ") {
                let mut w_pidx: Option<usize> = None;
                let mut w_action: Option<String> = None;
                let mut w_shard: Option<String> = None;
                for tok in rest.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("pidx=") {
                        w_pidx = v.parse::<usize>().ok();
                    } else if let Some(v) = tok.strip_prefix("action=") {
                        w_action = Some(v.to_string());
                    } else if let Some(v) = tok.strip_prefix("shard_id=") {
                        w_shard = Some(v.to_string());
                    }
                }
                match (w_pidx, w_action, w_shard) {
                    (Some(p), Some(act), Some(sid))
                        if (act == "created" || act == "duplicate_idempotent")
                            && sid.starts_with("mem_") =>
                    {
                        witnesses.push((p, act, sid));
                    }
                    _ => {
                        return Err(format!(
                            "worker pidx={expected_pidx} malformed completion witness: {ln}"
                        ))
                    }
                }
            }
        }

        if running_1_count != 1 {
            return Err(format!(
                "worker pidx={expected_pidx} running_1_count={running_1_count}"
            ));
        }
        if test_line_count != 1 || !worker_ok {
            return Err(format!(
                "worker pidx={expected_pidx} missing exact d1_control_j_worker ok line"
            ));
        }
        if summary_count != 1 || !summary_ok {
            return Err(format!(
                "worker pidx={expected_pidx} missing exact single child test summary"
            ));
        }
        if witnesses.len() != 1 {
            return Err(format!(
                "worker pidx={expected_pidx} witness_count={} != 1",
                witnesses.len()
            ));
        }
        let (wp, act, sid) = witnesses.into_iter().next().unwrap();
        if wp != expected_pidx {
            return Err(format!(
                "worker pidx={expected_pidx} witness pidx={wp} mismatch"
            ));
        }
        parsed_workers.insert(expected_pidx, (act, sid));
    }

    if seen_indices.len() != 6 {
        return Err("missing worker indices".to_string());
    }
    let mut distinct_ids = BTreeSet::new();
    for p in [0usize, 1, 4, 5] {
        let (act, sid) = parsed_workers
            .get(&p)
            .ok_or_else(|| format!("missing p={p}"))?;
        if act != "created" {
            return Err(format!("p={p} expected action=created, got {act}"));
        }
        if !distinct_ids.insert(sid.clone()) {
            return Err(format!("p={p} collided shard_id={sid}"));
        }
    }
    let (a2, s2) = parsed_workers.get(&2).ok_or("missing p=2")?;
    let (a3, s3) = parsed_workers.get(&3).ok_or("missing p=3")?;
    if s2 != s3 || distinct_ids.contains(s2) {
        return Err(format!("p=2/3 must share distinct invariant shard_id ({s2} vs {s3})"));
    }
    let mut pair_actions = vec![a2.as_str(), a3.as_str()];
    pair_actions.sort();
    if pair_actions != ["created", "duplicate_idempotent"] {
        return Err(format!(
            "p=2/3 actions must be unordered [created, duplicate_idempotent], got {pair_actions:?}"
        ));
    }

    Ok(parsed_workers)
}

fn assert_control_j_output_oracle_fixtures() {
    let mk = |pidx: usize, act: &str, sid: &str| {
        format!(
            "\nrunning 1 test\ntest d1_control_j_worker ... ok\nJEV_D1_CTRL_J_WORKER_COMPLETE pidx={pidx} action={act} shard_id={sid}\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 16 filtered out; finished in 0.01s\n"
        )
    };
    let base_ok = vec![
        mk(0, "created", "mem_0000000000"),
        mk(1, "created", "mem_1111111111"),
        mk(2, "created", "mem_2222222222"),
        mk(3, "duplicate_idempotent", "mem_2222222222"),
        mk(4, "created", "mem_4444444444"),
        mk(5, "created", "mem_5555555555"),
    ];
    let refs_pos1: Vec<(usize, bool, &str)> = base_ok
        .iter()
        .enumerate()
        .map(|(i, s)| (i, true, s.as_str()))
        .collect();
    assert!(validate_control_j_worker_outputs(&refs_pos1).is_ok());

    let mut pos2 = base_ok.clone();
    pos2[2] = mk(2, "duplicate_idempotent", "mem_3333333333");
    pos2[3] = mk(3, "created", "mem_3333333333");
    let refs_pos2: Vec<(usize, bool, &str)> = pos2
        .iter()
        .enumerate()
        .map(|(i, s)| (i, true, s.as_str()))
        .collect();
    assert!(validate_control_j_worker_outputs(&refs_pos2).is_ok());

    // NEG-01: missing worker
    assert!(validate_control_j_worker_outputs(&refs_pos1[..5]).is_err());

    // NEG-02: zero-test child exit 0
    let mut neg2 = base_ok.clone();
    neg2[3] = "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.00s\n".to_string();
    let refs_neg2: Vec<(usize, bool, &str)> = neg2.iter().enumerate().map(|(i, s)| (i, true, s.as_str())).collect();
    assert!(validate_control_j_worker_outputs(&refs_neg2).is_err());

    // NEG-03: wrong worker identity
    let mut neg3 = base_ok.clone();
    neg3[3] = "\nrunning 1 test\ntest other_worker_name ... ok\nJEV_D1_CTRL_J_WORKER_COMPLETE pidx=3 action=duplicate_idempotent shard_id=mem_2222222222\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 16 filtered out; finished in 0.01s\n".to_string();
    let refs_neg3: Vec<(usize, bool, &str)> = neg3.iter().enumerate().map(|(i, s)| (i, true, s.as_str())).collect();
    assert!(validate_control_j_worker_outputs(&refs_neg3).is_err());

    // NEG-04: duplicate completion witness
    let mut neg4 = base_ok.clone();
    neg4[3] = "\nrunning 1 test\ntest d1_control_j_worker ... ok\nJEV_D1_CTRL_J_WORKER_COMPLETE pidx=3 action=duplicate_idempotent shard_id=mem_2222222222\nJEV_D1_CTRL_J_WORKER_COMPLETE pidx=3 action=duplicate_idempotent shard_id=mem_2222222222\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 16 filtered out; finished in 0.01s\n".to_string();
    let refs_neg4: Vec<(usize, bool, &str)> = neg4.iter().enumerate().map(|(i, s)| (i, true, s.as_str())).collect();
    assert!(validate_control_j_worker_outputs(&refs_neg4).is_err());

    // NEG-05: failed child exit
    let mut refs_neg5 = refs_pos1.clone();
    refs_neg5[5].1 = false;
    assert!(validate_control_j_worker_outputs(&refs_neg5).is_err());

    // NEG-06: wrong pidx in witness
    let mut neg6 = base_ok.clone();
    neg6[3] = mk(2, "duplicate_idempotent", "mem_2222222222");
    let refs_neg6: Vec<(usize, bool, &str)> = neg6.iter().enumerate().map(|(i, s)| (i, true, s.as_str())).collect();
    assert!(validate_control_j_worker_outputs(&refs_neg6).is_err());

    // NEG-07: missing witness
    let mut neg7 = base_ok;
    neg7[3] = "\nrunning 1 test\ntest d1_control_j_worker ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 16 filtered out; finished in 0.01s\n".to_string();
    let refs_neg7: Vec<(usize, bool, &str)> = neg7.iter().enumerate().map(|(i, s)| (i, true, s.as_str())).collect();
    assert!(validate_control_j_worker_outputs(&refs_neg7).is_err());
}

#[test]
fn control_j_cross_process_distinct_identical_and_conflicting_upserts() {
    assert_control_j_output_oracle_fixtures();

    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_j");
    init_git_repo(&repo);
    let exe = std::env::current_exe().unwrap();

    // Spawn 6 independent child processes hitting the exact same store_key:
    // p=0,1: distinct OwnerPreference
    // p=2,3: identical HiddenInvariant on app.ts -> WP-MEM-02 duplicate_idempotent
    // p=4,5: opposing polarity OwnerPreference ("Never ..." vs "Always ...") -> conflict group
    let mut children = Vec::new();
    for p in 0..6 {
        let ch = Command::new(&exe)
            .env("JEV_D1_CTRL_J_BASE", tmp.path())
            .env("JEV_D1_CTRL_J_REPO", &repo)
            .env("JEV_D1_CTRL_J_PIDX", p.to_string())
            .args(["--exact", "d1_control_j_worker", "--ignored", "--nocapture"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        children.push(ch);
    }
    let mut owned_outputs: Vec<(usize, bool, String)> = Vec::with_capacity(6);
    for (p, ch) in children.into_iter().enumerate() {
        let out = ch.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "child {p} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        owned_outputs.push((
            p,
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ));
    }
    let borrowed: Vec<(usize, bool, &str)> = owned_outputs
        .iter()
        .map(|(p, ok, s)| (*p, *ok, s.as_str()))
        .collect();
    validate_control_j_worker_outputs(&borrowed).expect("all 6 worker outputs must be independently validated");

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
    let total: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(total, 5, "2 distinct + 1 corroborated + 2 conflicting = 5 shards");
    let hi_corr: u32 = sdb
        .conn()
        .query_row(
            "SELECT corroboration_count FROM memory_shards WHERE kind = 'HIDDEN_INVARIANT'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hi_corr, 1);
    let conflicts: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_links WHERE link_type = 'conflicts_with'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(conflicts, 2);
    let rev: i64 = sdb
        .conn()
        .query_row("SELECT revision FROM memory_store_revisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rev, 5, "5 mutating writes commit monotonically (duplicate_idempotent mutates 0 rows)");
}

#[test]
#[ignore]
fn d1_control_j_worker() {
    let base = PathBuf::from(std::env::var("JEV_D1_CTRL_J_BASE").unwrap());
    let repo = PathBuf::from(std::env::var("JEV_D1_CTRL_J_REPO").unwrap());
    let pidx: usize = std::env::var("JEV_D1_CTRL_J_PIDX").unwrap().parse().unwrap();
    let storage = setup_storage(&base);
    let req = match pidx {
        0 | 1 => UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: format!("Cross-process distinct rule number {pidx} stored safely"),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        2 | 3 => UpsertRequest {
            repo_root: repo,
            kind: ShardKind::HiddenInvariant,
            statement: "Cross-process identical invariant on processOrder".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        4 => UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Never cache signed customer credentials on disk".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        _ => UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Always cache signed customer credentials on disk".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
    };
    let out = upsert_memory_shard(&storage, &req, None).unwrap();
    println!(
        "JEV_D1_CTRL_J_WORKER_COMPLETE pidx={} action={} shard_id={}",
        pidx, out.action, out.shard.id
    );
}

// ---------------- D1-M01 Bounded Materialization Controls A-D ----------------

#[test]
fn control_m01_a_same_scope_shard_cap_at_and_over_boundary() {
    // Part 1: Unanchored OWNER_PREFERENCE at-cap (256) vs over-cap (257)
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_m01_a1");
        init_git_repo(&repo);
        let resolver = LegacyV1Resolver::new();

        for i in 0..256 {
            upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: repo.clone(),
                    kind: ShardKind::OwnerPreference,
                    statement: format!("Owner rule seed entry number {i:03} stays durable"),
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

        // At-cap = 256 active OWNER_PREFERENCE shards; peer writes unrelated helper.ts shard during decide
        let st_ref = &storage;
        let rp_ref = &repo;
        let at_cap_backend = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "helper.ts unrelated write bumps revision only 1".to_string(),
                        anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });

        let mut tel_at = CasUpsertTelemetry::default();
        let out_at = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "At-cap 256 preference commits inside revalidation path".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&at_cap_backend),
            &resolver,
            Some(&mut tel_at),
        )
        .unwrap();

        assert_eq!(out_at.cas_retries, 0);
        assert_eq!(tel_at.revalidation_attempts, 1);
        assert_eq!(tel_at.revalidation_reused_unchanged, 1);
        assert_eq!(tel_at.revalidation_fallback_candidate_cap, 0);
        assert_eq!(tel_at.committed_rev, Some(258));

        // Now active OWNER_PREFERENCE == 257 (> 256 cap); peer writes unrelated helper.ts shard during decide
        let over_cap_backend = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "helper.ts unrelated write bumps revision only 2".to_string(),
                        anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });

        let mut tel_over = CasUpsertTelemetry::default();
        let out_over = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Over-cap 257 preference fails closed and retries cleanly".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&over_cap_backend),
            &resolver,
            Some(&mut tel_over),
        )
        .unwrap();

        assert_eq!(tel_over.revalidation_fallback_candidate_cap, 1);
        assert_eq!(out_over.cas_retries, 1);
        assert_eq!(tel_over.committed_rev, Some(260));
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert!(sdb.integrity_check().unwrap());
        let rev: i64 = sdb
            .conn()
            .query_row("SELECT revision FROM memory_store_revisions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rev, 260);
    }

    // Part 2: Anchored file_path at-cap (256) vs over-cap (257)
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_m01_a2");
        init_git_repo(&repo);
        let resolver = LegacyV1Resolver::new();

        for i in 0..256 {
            upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: repo.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: format!("Anchored app.ts invariant number {i:03} verified"),
                    anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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

        let st_ref = &storage;
        let rp_ref = &repo;
        let backend_at = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "helper.ts disjoint file write triggers mismatch at 256".to_string(),
                        anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });

        let mut tel_at = CasUpsertTelemetry::default();
        let out_at = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "At-cap 256 anchored shard succeeds in-tx".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend_at),
            &resolver,
            Some(&mut tel_at),
        )
        .unwrap();
        assert_eq!(out_at.cas_retries, 0);
        assert_eq!(tel_at.revalidation_reused_unchanged, 1);
        assert_eq!(tel_at.revalidation_fallback_candidate_cap, 0);

        // Now active anchored app.ts == 257 (> 256 cap)
        let backend_over = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "helper.ts disjoint file write triggers mismatch at 257".to_string(),
                        anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });
        let mut tel_over = CasUpsertTelemetry::default();
        let out_over = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Over-cap 257 anchored shard fails closed and retries".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend_over),
            &resolver,
            Some(&mut tel_over),
        )
        .unwrap();
        assert_eq!(tel_over.revalidation_fallback_candidate_cap, 1);
        assert_eq!(out_over.cas_retries, 1);
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert!(sdb.integrity_check().unwrap());
    }
}

#[test]
fn control_m01_b_combined_explicit_supersedes_cap_at_and_over_boundary() {
    // Part 1: 250 active app.ts shards + 6 active disjoint OwnerPreference targets = 256 at-cap
    // (with 300 duplicate raw explicit_supersedes entries verifying pre-loop dedup).
    // Then 251 + 6 = 257 over-cap fails closed and commits all 6 targets on retry.
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_m01_b1");
        init_git_repo(&repo);
        let resolver = LegacyV1Resolver::new();

        for i in 0..250 {
            upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: repo.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: format!("Anchored app.ts combined test shard {i:03} rule"),
                    anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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

        let mut sup_ids = Vec::new();
        for i in 0..6 {
            let s = upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: repo.clone(),
                    kind: ShardKind::OwnerPreference,
                    statement: format!("Disjoint owner target shard {i} for explicit supersedes"),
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
            sup_ids.push(s.shard.id);
        }

        // Duplicate raw IDs 50x each (300 raw -> 6 unique via pre-loop dedup)
        let mut raw_duped_sup = Vec::with_capacity(300);
        for _ in 0..50 {
            raw_duped_sup.extend(sup_ids.iter().cloned());
        }

        let st_ref = &storage;
        let rp_ref = &repo;
        let backend_at = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "helper.ts unrelated peer write 1 bumps rev".to_string(),
                        anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });

        let mut tel_at = CasUpsertTelemetry::default();
        let out_at = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Combined 250+6=256 explicit_supersedes succeeds in-tx".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: raw_duped_sup,
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend_at),
            &resolver,
            Some(&mut tel_at),
        )
        .unwrap();

        assert_eq!(out_at.cas_retries, 0);
        assert_eq!(tel_at.revalidation_reused_unchanged, 1);
        assert_eq!(tel_at.revalidation_fallback_candidate_cap, 0);
        assert_eq!(out_at.supersedes_candidates.len(), 6);
        for expected in &sup_ids {
            assert!(out_at.supersedes_candidates.contains(expected));
        }

        // Now active app.ts == 251 -> combined 251 + 6 == 257 > 256 -> fails closed cleanly
        let backend_over = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "helper.ts unrelated peer write 2 bumps rev".to_string(),
                        anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });

        let mut tel_over = CasUpsertTelemetry::default();
        let out_over = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: "Combined 251+6=257 explicit_supersedes fails closed and preserves all 6".to_string(),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: sup_ids.clone(),
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend_over),
            &resolver,
            Some(&mut tel_over),
        )
        .unwrap();

        assert_eq!(tel_over.revalidation_fallback_candidate_cap, 1);
        assert_eq!(out_over.cas_retries, 1);
        assert_eq!(out_over.supersedes_candidates.len(), 6);
        for expected in &sup_ids {
            assert!(out_over.supersedes_candidates.contains(expected));
        }
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert!(sdb.integrity_check().unwrap());
        let sc_links: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_links WHERE link_type = 'supersedes_candidate'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sc_links, 12, "6 from attempt 1 + 6 from retry, zero duplicate/partial links");
    }

    // Part 2: 257 unique explicit_supersedes with same_scope=0 triggers pre-query bound & preserves all 257
    {
        let tmp = TempDir::new().unwrap();
        let storage = setup_storage(tmp.path());
        let repo = tmp.path().join("repo_m01_b2");
        init_git_repo(&repo);
        let resolver = LegacyV1Resolver::new();

        let mut sup_ids = Vec::with_capacity(257);
        for i in 0..257 {
            let s = upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: repo.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: format!("helper.ts distinct supersede target {i:03} verified"),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
                    explicit_supersedes: vec![],
                    scope: Some(ShardScope::RevisionBound),
                    owner_confirmed: false,
                    trust_override: None,
                    skip_durability_gate: false,
                },
                None,
            )
            .unwrap();
            sup_ids.push(s.shard.id);
        }

        let st_ref = &storage;
        let rp_ref = &repo;
        let backend = HookedBackend::new(|call_idx, _req| {
            if call_idx == 0 {
                upsert_memory_shard(
                    st_ref,
                    &UpsertRequest {
                        repo_root: rp_ref.clone(),
                        kind: ShardKind::HiddenInvariant,
                        statement: "app.ts unrelated write forces mismatch before 257 check".to_string(),
                        anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                        evidence: Some("user_explicit".to_string()),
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
            durable_accept_response()
        });

        let mut tel = CasUpsertTelemetry::default();
        let out = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "OwnerPreference with 257 unique explicit_supersedes fails closed then commits all".to_string(),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: sup_ids,
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            Some(&backend),
            &resolver,
            Some(&mut tel),
        )
        .unwrap();

        assert_eq!(tel.revalidation_fallback_candidate_cap, 1);
        assert_eq!(out.cas_retries, 1);
        assert_eq!(out.supersedes_candidates.len(), 257);
    }
}

#[test]
fn control_m01_c_existing_anchor_hydration_cap_at_and_over_boundary() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_m01_c");
    init_git_repo(&repo);
    let resolver = LegacyV1Resolver::new();

    let mut shard_ids = Vec::new();
    for i in 0..16 {
        let out = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: format!("Anchored shard {i:02} carries 64 anchor rows total"),
                anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
        shard_ids.push(out.shard.id);
    }

    // Insert 63 extra anchors per shard -> 16 * 64 = 1024 existing anchors total (shards=16 <= 256)
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let tx = sdb.conn().unchecked_transaction().unwrap();
        for (si, sid) in shard_ids.iter().enumerate() {
            for aidx in 1..64 {
                tx.execute(
                    "INSERT INTO memory_anchors
                     (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state)
                     VALUES (?1, ?2, ?3, 'app.ts', 'processOrder', ?4, NULL, ?5, NULL, 'ANCHOR_UNCHANGED')",
                    rusqlite::params![
                        format!("anc_m01c_{si:02}_{aidx:03}"),
                        sid,
                        aidx as i64,
                        format!("app.ts::processOrder#sym_{aidx}"),
                        format!("fp_{si}_{aidx}"),
                    ],
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }

    let st_ref = &storage;
    let rp_ref = &repo;
    let backend_at = HookedBackend::new(|call_idx, _req| {
        if call_idx == 0 {
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts peer write 1 during anchor at-cap 1024 test".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        durable_accept_response()
    });

    let mut tel_at = CasUpsertTelemetry::default();
    let out_at = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "At-cap 1024 existing anchors revalidates cleanly in-tx".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend_at),
        &resolver,
        Some(&mut tel_at),
    )
    .unwrap();
    assert_eq!(out_at.cas_retries, 0);
    assert_eq!(tel_at.revalidation_reused_unchanged, 1);
    assert_eq!(tel_at.revalidation_fallback_candidate_cap, 0);

    // Previous write added 1 app.ts anchor -> now 1025 existing app.ts anchors (> 1024 cap)
    let backend_over = HookedBackend::new(|call_idx, _req| {
        if call_idx == 0 {
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts peer write 2 during anchor over-cap 1025 test".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        durable_accept_response()
    });

    let mut tel_over = CasUpsertTelemetry::default();
    let out_over = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Over-cap 1025 existing anchors fails closed and retries cleanly".to_string(),
            anchors_raw: vec![("app.ts".to_string(), Some("processOrder".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend_over),
        &resolver,
        Some(&mut tel_over),
    )
    .unwrap();
    assert_eq!(tel_over.revalidation_fallback_candidate_cap, 1);
    assert_eq!(out_over.cas_retries, 1);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
    let total_app_anchors: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_anchors WHERE file_path = 'app.ts'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_app_anchors, 1026);
}

#[test]
fn control_m01_d_corroboration_link_hydration_cap_and_output_fidelity() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_m01_d");
    init_git_repo(&repo);
    let resolver = LegacyV1Resolver::new();

    let target = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Enforce deterministic transaction boundaries for shard links".to_string(),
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
    let target_id = target.shard.id.clone();

    // Seed 1025 archived partner shards (satisfy FK without polluting active same_scope) + 1024 mixed links in reverse order
    let mut expected_conflicts = Vec::new();
    let mut expected_sup_cands = Vec::new();
    let mut expected_sup = Vec::new();
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let tx = sdb.conn().unchecked_transaction().unwrap();
        let mut partner_ids = Vec::with_capacity(1025);
        for i in 0..1025 {
            let pid = format!("mem_partner_{i:04}");
            tx.execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES (?1, ?2, 'OWNER_PREFERENCE', ?3, 'repository', 'TENTATIVE', 'archived', 'seed', '{}', 1, 1, 1.0, 1.0)",
                rusqlite::params![&pid, &target.store_key, format!("Archived partner {i:04} placeholder statement")],
            )
            .unwrap();
            partner_ids.push(pid);
        }
        for i in (0..1024).rev() {
            let ltype = match i % 3 {
                0 => "conflicts_with",
                1 => "supersedes_candidate",
                _ => "superseded_by",
            };
            tx.execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES (?1, ?2, ?3)",
                rusqlite::params![&target_id, &partner_ids[i], ltype],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        for (i, pid) in partner_ids.iter().enumerate().take(1024) {
            match i % 3 {
                0 => expected_conflicts.push(pid.clone()),
                1 => expected_sup_cands.push(pid.clone()),
                _ => expected_sup.push(pid.clone()),
            }
        }
    }

    // 1. At-cap (1024 links): corroboration under revision mismatch succeeds in-tx with exact sorted vectors
    let st_ref = &storage;
    let rp_ref = &repo;
    let backend_at = HookedBackend::new(|call_idx, req| {
        if call_idx == 0 {
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts unrelated peer write 1 during link at-cap test".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        assert!(req.questions.contains_key("dup_0"));
        json!({
            "answers": {
                "dup_0": {"type": "noul", "noul": 0.95},
                "sup_0": {"type": "noul", "noul": 0.05},
                "new_durable": {"type": "noul", "noul": 0.95},
                "new_ephemeral": {"type": "noul", "noul": 0.05}
            }
        })
    });

    let mut tel_at = CasUpsertTelemetry::default();
    let out_at = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Enforce deterministic transaction boundaries for shard links cleanly".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend_at),
        &resolver,
        Some(&mut tel_at),
    )
    .unwrap();

    assert_eq!(out_at.action, "duplicate_idempotent");
    assert_eq!(out_at.cas_retries, 0);
    assert_eq!(tel_at.revalidation_reused_unchanged, 1);
    assert_eq!(tel_at.revalidation_fallback_candidate_cap, 0);
    assert_eq!(out_at.shard.corroboration_count, 1);
    assert_eq!(out_at.shard.version, 1);
    assert_eq!(out_at.shard.conflicts_with, expected_conflicts);
    assert_eq!(out_at.shard.supersedes_candidates, expected_sup_cands);
    assert_eq!(out_at.shard.supersedes, expected_sup);

    // 2. Over-cap (1025 links): corroboration under revision mismatch fails closed BEFORE mutation
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES (?1, 'mem_partner_1024', 'conflicts_with')",
                rusqlite::params![&target_id],
            )
            .unwrap();
    }
    expected_conflicts.push("mem_partner_1024".to_string());

    let backend_over = HookedBackend::new(|call_idx, _req| {
        if call_idx == 0 {
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts unrelated peer write 2 during link over-cap test".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        json!({
            "answers": {
                "dup_0": {"type": "noul", "noul": 0.95},
                "sup_0": {"type": "noul", "noul": 0.05},
                "new_durable": {"type": "noul", "noul": 0.95},
                "new_ephemeral": {"type": "noul", "noul": 0.05}
            }
        })
    });

    let mut tel_over = CasUpsertTelemetry::default();
    let out_over = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Enforce deterministic transaction boundaries for shard links reliably".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend_over),
        &resolver,
        Some(&mut tel_over),
    )
    .unwrap();

    assert_eq!(out_over.action, "duplicate_idempotent");
    assert_eq!(tel_over.revalidation_fallback_candidate_cap, 1);
    assert_eq!(out_over.cas_retries, 1);
    assert_eq!(out_over.shard.corroboration_count, 1, "idempotent duplicate preserves corroboration_count == 1");
    assert_eq!(out_over.shard.version, 1, "idempotent duplicate preserves semantic version == 1");
    assert_eq!(out_over.shard.conflicts_with, expected_conflicts);
    assert_eq!(out_over.shard.supersedes_candidates, expected_sup_cands);
    assert_eq!(out_over.shard.supersedes, expected_sup);

    // 3. Distinct 'created' upsert with 1025 links on same_scope shard skips bulk links & commits in-tx
    let backend_create = HookedBackend::new(|call_idx, _req| {
        if call_idx == 0 {
            upsert_memory_shard(
                st_ref,
                &UpsertRequest {
                    repo_root: rp_ref.clone(),
                    kind: ShardKind::HiddenInvariant,
                    statement: "helper.ts unrelated peer write 3 during link-skip create test".to_string(),
                    anchors_raw: vec![("helper.ts".to_string(), Some("help".to_string()))],
                    evidence: Some("user_explicit".to_string()),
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
        durable_accept_response()
    });

    let mut tel_create = CasUpsertTelemetry::default();
    let out_create = upsert_memory_shard_with_telemetry(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Completely orthogonal billing timeout policy works with 1025 peer links".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&backend_create),
        &resolver,
        Some(&mut tel_create),
    )
    .unwrap();

    assert_eq!(out_create.action, "created");
    assert_eq!(out_create.cas_retries, 0);
    assert_eq!(tel_create.revalidation_reused_unchanged, 1);
    assert_eq!(tel_create.revalidation_fallback_candidate_cap, 0);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
    let rev: i64 = sdb
        .conn()
        .query_row("SELECT revision FROM memory_store_revisions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rev, 5, "1 seed + 3 peer + 1 created = 5 exact revisions (duplicate_idempotent mutates 0 rows)");
}

// ---------------- Candidate 4-Workload Diagnostic ----------------

#[derive(Clone, Debug)]
struct DiagMetric {
    worker_id: usize,
    iter: usize,
    ok: bool,
    exhausted: bool,
    busy_failed: bool,
    other_error: Option<String>,
    telemetry: CasUpsertTelemetry,
    latency_us: u64,
    store_key: String,
}

fn classify_diag_err(e: &MemoryError) -> (bool, bool, Option<String>) {
    match e {
        MemoryError::CasConflictExhausted => (true, false, None),
        MemoryError::Storage(StorageError::BusyTimeout { .. }) => (false, true, Some(e.to_string())),
        other => (false, false, Some(other.to_string())),
    }
}

fn summarize_diag(metrics: &[DiagMetric], storage: &StorageManager) -> Value {
    let offered = metrics.len();
    let succeeded = metrics.iter().filter(|m| m.ok).count();
    let exhausted = metrics.iter().filter(|m| m.exhausted).count();
    let busy_failed = metrics.iter().filter(|m| m.busy_failed).count();
    let other_failed = metrics
        .iter()
        .filter(|m| !m.ok && !m.exhausted && !m.busy_failed)
        .count();

    let mut retry_hist: BTreeMap<u32, usize> = BTreeMap::new();
    let mut total_retries: u64 = 0;
    let mut max_retries: u32 = 0;
    let mut total_mismatches: u64 = 0;
    let mut total_reval_attempts: u64 = 0;
    let mut total_reval_reused: u64 = 0;
    let mut total_reval_local: u64 = 0;
    let mut total_reval_fallbacks: u64 = 0;
    let mut max_snapshot_age: i64 = 0;
    let mut max_latency_us: u64 = 0;
    let mut total_latency_us: u128 = 0;
    let mut per_request = Vec::with_capacity(metrics.len());

    for m in metrics {
        *retry_hist.entry(m.telemetry.cas_retries).or_insert(0) += 1;
        total_retries += m.telemetry.cas_retries as u64;
        max_retries = max_retries.max(m.telemetry.cas_retries);
        total_mismatches += m.telemetry.revision_mismatches as u64;
        total_reval_attempts += m.telemetry.revalidation_attempts as u64;
        total_reval_reused += m.telemetry.revalidation_reused_unchanged as u64;
        total_reval_local += m.telemetry.revalidation_local_reevaluated as u64;
        total_reval_fallbacks += (m.telemetry.revalidation_fallback_backend_changed
            + m.telemetry.revalidation_fallback_uncached_ancestry
            + m.telemetry.revalidation_fallback_candidate_cap) as u64;
        if let Some(age) = m.telemetry.snapshot_age_at_commit {
            max_snapshot_age = max_snapshot_age.max(age);
        }
        max_latency_us = max_latency_us.max(m.latency_us);
        total_latency_us += m.latency_us as u128;
        per_request.push(json!({
            "worker": m.worker_id,
            "iter": m.iter,
            "ok": m.ok,
            "exhausted": m.exhausted,
            "busy_failed": m.busy_failed,
            "cas_retries": m.telemetry.cas_retries,
            "revision_mismatches": m.telemetry.revision_mismatches,
            "revalidation_attempts": m.telemetry.revalidation_attempts,
            "revalidation_reused_unchanged": m.telemetry.revalidation_reused_unchanged,
            "revalidation_local_reevaluated": m.telemetry.revalidation_local_reevaluated,
            "snapshot_age_at_commit": m.telemetry.snapshot_age_at_commit,
            "latency_us": m.latency_us,
            "store_key": m.store_key,
            "other_error": m.other_error,
        }));
    }

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let integrity_ok = sdb.integrity_check().unwrap();
    let persisted_shards: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    let mut rev_stmt = sdb
        .conn()
        .prepare("SELECT store_key, revision FROM memory_store_revisions ORDER BY store_key ASC")
        .unwrap();
    let revisions: Vec<Value> = rev_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .unwrap()
        .map(|res| {
            let (sk, rv) = res.unwrap();
            json!({"store_key": sk, "revision": rv})
        })
        .collect();

    let mean_latency_ms = if offered > 0 {
        (total_latency_us as f64) / (offered as f64) / 1000.0
    } else {
        0.0
    };

    json!({
        "offered": offered,
        "succeeded": succeeded,
        "exhausted": exhausted,
        "busy_failed": busy_failed,
        "other_failed": other_failed,
        "total_cas_retries": total_retries,
        "max_cas_retries": max_retries,
        "total_revision_mismatches": total_mismatches,
        "total_revalidation_attempts": total_reval_attempts,
        "total_revalidation_reused_unchanged": total_reval_reused,
        "total_revalidation_local_reevaluated": total_reval_local,
        "total_revalidation_fallbacks": total_reval_fallbacks,
        "max_snapshot_age": max_snapshot_age,
        "retry_histogram": retry_hist,
        "mean_latency_ms": mean_latency_ms,
        "max_latency_ms": (max_latency_us as f64) / 1000.0,
        "integrity_ok": integrity_ok,
        "persisted_shards": persisted_shards,
        "store_revisions": revisions,
        "per_request": per_request,
    })
}

fn diag_w1_16t_5_same_store() -> Value {
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(tmp.path()));
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let barrier = Arc::new(Barrier::new(16));
    let mut hs = Vec::new();
    for tid in 0..16 {
        let st = Arc::clone(&storage);
        let rp = repo.clone();
        let bar = Arc::clone(&barrier);
        hs.push(std::thread::spawn(move || {
            let mut out = Vec::with_capacity(5);
            let resolver = LegacyV1Resolver::new();
            bar.wait();
            for iter in 0..5 {
                let mut tel = CasUpsertTelemetry::default();
                let t0 = Instant::now();
                let res = upsert_memory_shard_with_telemetry(
                    &st,
                    &UpsertRequest {
                        repo_root: rp.clone(),
                        kind: ShardKind::OwnerPreference,
                        statement: format!("Candidate W1 thread {tid} iteration {iter} invariant"),
                        anchors_raw: vec![],
                        evidence: Some("user_explicit".to_string()),
                        explicit_supersedes: vec![],
                        scope: Some(ShardScope::Repository),
                        owner_confirmed: false,
                        trust_override: None,
                        skip_durability_gate: false,
                    },
                    None,
                    &resolver,
                    Some(&mut tel),
                );
                let lat = t0.elapsed().as_micros() as u64;
                match res {
                    Ok(o) => out.push(DiagMetric {
                        worker_id: tid,
                        iter,
                        ok: true,
                        exhausted: false,
                        busy_failed: false,
                        other_error: None,
                        telemetry: tel,
                        latency_us: lat,
                        store_key: o.store_key,
                    }),
                    Err(e) => {
                        let (ex, busy, other) = classify_diag_err(&e);
                        out.push(DiagMetric {
                            worker_id: tid,
                            iter,
                            ok: false,
                            exhausted: ex,
                            busy_failed: busy,
                            other_error: other,
                            telemetry: tel,
                            latency_us: lat,
                            store_key: String::new(),
                        });
                    }
                }
            }
            out
        }));
    }
    let mut all = Vec::with_capacity(80);
    for h in hs {
        all.extend(h.join().unwrap());
    }
    summarize_diag(&all, &storage)
}

fn diag_w2_6procs_5_same_store() -> Value {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let exe = std::env::current_exe().unwrap();

    let mut children = Vec::new();
    for p in 0..6 {
        let ch = Command::new(&exe)
            .env("JEV_D1_CAND_BASE", tmp.path())
            .env("JEV_D1_CAND_REPO", &repo)
            .env("JEV_D1_CAND_PIDX", p.to_string())
            .args(["--exact", "d1_candidate_mp_worker", "--ignored", "--nocapture"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        children.push(ch);
    }

    let mut all = Vec::with_capacity(30);
    for (p, ch) in children.into_iter().enumerate() {
        let out = ch.wait_with_output().unwrap();
        assert!(out.status.success(), "worker {p} failed: {}", String::from_utf8_lossy(&out.stderr));
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines() {
            if let Some((_, rest)) = line.split_once("REQ_JSON:") {
                let v: Value = serde_json::from_str(rest).unwrap();
                let tel: CasUpsertTelemetry = serde_json::from_value(v["telemetry"].clone()).unwrap();
                all.push(DiagMetric {
                    worker_id: v["worker"].as_u64().unwrap() as usize,
                    iter: v["iter"].as_u64().unwrap() as usize,
                    ok: v["ok"].as_bool().unwrap(),
                    exhausted: v["exhausted"].as_bool().unwrap(),
                    busy_failed: v["busy_failed"].as_bool().unwrap(),
                    other_error: v["other_error"].as_str().map(|s| s.to_string()),
                    telemetry: tel,
                    latency_us: v["latency_us"].as_u64().unwrap(),
                    store_key: v["store_key"].as_str().unwrap_or("").to_string(),
                });
            }
        }
    }
    summarize_diag(&all, &storage)
}

fn diag_w3_uncontended() -> Value {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let resolver = LegacyV1Resolver::new();
    let mut all = Vec::with_capacity(20);
    for iter in 0..20 {
        let mut tel = CasUpsertTelemetry::default();
        let t0 = Instant::now();
        let res = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: format!("Candidate W3 uncontended sequential item {iter}"),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
            Some(&mut tel),
        );
        let lat = t0.elapsed().as_micros() as u64;
        match res {
            Ok(o) => all.push(DiagMetric {
                worker_id: 0,
                iter,
                ok: true,
                exhausted: false,
                busy_failed: false,
                other_error: None,
                telemetry: tel,
                latency_us: lat,
                store_key: o.store_key,
            }),
            Err(e) => {
                let (ex, busy, other) = classify_diag_err(&e);
                all.push(DiagMetric {
                    worker_id: 0,
                    iter,
                    ok: false,
                    exhausted: ex,
                    busy_failed: busy,
                    other_error: other,
                    telemetry: tel,
                    latency_us: lat,
                    store_key: String::new(),
                });
            }
        }
    }
    summarize_diag(&all, &storage)
}

fn diag_w4_distinct_store_keys() -> Value {
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(tmp.path()));
    let repos: Vec<PathBuf> = (0..4)
        .map(|k| {
            let p = tmp.path().join(format!("repo_{k}"));
            init_git_repo(&p);
            p
        })
        .collect();
    let barrier = Arc::new(Barrier::new(16));
    let mut hs = Vec::new();
    for tid in 0..16 {
        let st = Arc::clone(&storage);
        let rp = repos[tid % 4].clone();
        let bar = Arc::clone(&barrier);
        hs.push(std::thread::spawn(move || {
            let mut out = Vec::with_capacity(5);
            let resolver = LegacyV1Resolver::new();
            bar.wait();
            for iter in 0..5 {
                let mut tel = CasUpsertTelemetry::default();
                let t0 = Instant::now();
                let res = upsert_memory_shard_with_telemetry(
                    &st,
                    &UpsertRequest {
                        repo_root: rp.clone(),
                        kind: ShardKind::OwnerPreference,
                        statement: format!("Candidate W4 thread {tid} store {} iter {iter} check", tid % 4),
                        anchors_raw: vec![],
                        evidence: Some("user_explicit".to_string()),
                        explicit_supersedes: vec![],
                        scope: Some(ShardScope::Repository),
                        owner_confirmed: false,
                        trust_override: None,
                        skip_durability_gate: false,
                    },
                    None,
                    &resolver,
                    Some(&mut tel),
                );
                let lat = t0.elapsed().as_micros() as u64;
                match res {
                    Ok(o) => out.push(DiagMetric {
                        worker_id: tid,
                        iter,
                        ok: true,
                        exhausted: false,
                        busy_failed: false,
                        other_error: None,
                        telemetry: tel,
                        latency_us: lat,
                        store_key: o.store_key,
                    }),
                    Err(e) => {
                        let (ex, busy, other) = classify_diag_err(&e);
                        out.push(DiagMetric {
                            worker_id: tid,
                            iter,
                            ok: false,
                            exhausted: ex,
                            busy_failed: busy,
                            other_error: other,
                            telemetry: tel,
                            latency_us: lat,
                            store_key: String::new(),
                        });
                    }
                }
            }
            out
        }));
    }
    let mut all = Vec::with_capacity(80);
    for h in hs {
        all.extend(h.join().unwrap());
    }
    summarize_diag(&all, &storage)
}

#[test]
#[ignore]
fn d1_candidate_mp_worker() {
    let base = PathBuf::from(std::env::var("JEV_D1_CAND_BASE").unwrap());
    let repo = PathBuf::from(std::env::var("JEV_D1_CAND_REPO").unwrap());
    let pidx: usize = std::env::var("JEV_D1_CAND_PIDX").unwrap().parse().unwrap();
    let storage = setup_storage(&base);
    let resolver = LegacyV1Resolver::new();
    for iter in 0..5 {
        let mut tel = CasUpsertTelemetry::default();
        let t0 = Instant::now();
        let res = upsert_memory_shard_with_telemetry(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: format!("Candidate W2 proc {pidx} iteration {iter} invariant"),
                anchors_raw: vec![],
                evidence: Some("user_explicit".to_string()),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
            &resolver,
            Some(&mut tel),
        );
        let lat = t0.elapsed().as_micros() as u64;
        let line = match res {
            Ok(o) => json!({
                "worker": pidx, "iter": iter, "ok": true, "exhausted": false,
                "busy_failed": false, "other_error": null,
                "telemetry": tel, "latency_us": lat, "store_key": o.store_key,
            }),
            Err(e) => {
                let (ex, busy, other) = classify_diag_err(&e);
                json!({
                    "worker": pidx, "iter": iter, "ok": false, "exhausted": ex,
                    "busy_failed": busy, "other_error": other,
                    "telemetry": tel, "latency_us": lat, "store_key": "",
                })
            }
        };
        println!("\nREQ_JSON:{line}");
    }
}

#[test]
#[ignore]
fn d1_candidate_4workload_diag() {
    let mut w1 = Vec::new();
    for r in 1..=5 {
        w1.push(json!({"run": r, "summary": diag_w1_16t_5_same_store()}));
    }
    let mut w2 = Vec::new();
    for r in 1..=3 {
        w2.push(json!({"run": r, "summary": diag_w2_6procs_5_same_store()}));
    }
    let w3 = vec![json!({"run": 1, "summary": diag_w3_uncontended()})];
    let mut w4 = Vec::new();
    for r in 1..=3 {
        w4.push(json!({"run": r, "summary": diag_w4_distinct_store_keys()}));
    }
    let report = json!({
        "phase": "candidate_phase2d_d1",
        "W1_16t_5_same_store": w1,
        "W2_6proc_5_same_store": w2,
        "W3_1t_20_uncontended": w3,
        "W4_16t_5_4_distinct_stores": w4,
    });
    println!("\nDIAG_JSON_BEGIN");
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    println!("DIAG_JSON_END");
}
