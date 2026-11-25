use crate::write_gate::{
    anchors_compatible_for_corroboration, assign_anchor_ids, build_validated_anchors_with_resolver,
    classify_evidence, evaluate_supersedes_and_duplicates, is_ephemeral_statement,
    SemanticEvaluation,
};
use crate::{
    MemoryAnchor, MemoryError, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier,
    MAX_STATEMENT_CHARS,
};
use jev_core::git::{git_snapshot, resolve_store_context};
use jev_core::now_unix_secs;
use jev_judgment::DecisionBackend;
use jev_storage::{LockWaitBudget, StateDb, StorageManager};
use jev_symbol::{AnchorResolver, AnchorState, LegacyV1Resolver};
use rusqlite::{params, params_from_iter, Connection, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_CAS_RETRIES: usize = 16;
const MAX_BUSY_RETRIES: usize = 8;
static NEXT_SHARD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct UpsertRequest {
    pub repo_root: PathBuf,
    pub kind: ShardKind,
    pub statement: String,
    pub anchors_raw: Vec<(String, Option<String>)>,
    pub evidence: Option<String>,
    pub explicit_supersedes: Vec<String>,
    pub scope: Option<ShardScope>,
    pub owner_confirmed: bool,
    pub trust_override: Option<TrustTier>,
    pub skip_durability_gate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertOutcome {
    pub ok: bool,
    pub action: String,
    pub shard: MemoryShard,
    pub superseded_ids: Vec<String>,
    pub supersedes_candidates: Vec<String>,
    pub conflicts_with: Vec<String>,
    pub store_key: String,
    pub code_root: String,
    #[serde(default)]
    pub cas_retries: u32,
    #[serde(default)]
    pub jev_calls: u32,
}

pub fn load_store_shards(conn: &Connection, store_key: &str) -> Result<Vec<MemoryShard>, MemoryError> {
    let mut stmt = conn.prepare(
        "SELECT id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at
         FROM memory_shards WHERE store_key = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(params![store_key], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, u32>(11)?,
            r.get::<_, u32>(12)?,
            r.get::<_, Option<String>>(13)?,
            r.get::<_, f64>(14)?,
            r.get::<_, f64>(15)?,
        ))
    })?;

    let mut shards = Vec::new();
    let mut idx_by_id = HashMap::new();
    for row in rows {
        let (
            id,
            sk,
            kind_s,
            statement,
            scope_s,
            trust_s,
            status_s,
            source_commit,
            recorded_branch,
            ev_raw,
            ev_meta_s,
            corr_cnt,
            version,
            superseded_by,
            created_at,
            updated_at,
        ) = row?;
        idx_by_id.insert(id.clone(), shards.len());
        shards.push(MemoryShard {
            id,
            store_key: sk,
            kind: ShardKind::parse_strict(&kind_s).unwrap_or(ShardKind::HiddenInvariant),
            statement,
            scope: ShardScope::parse_strict(&scope_s).unwrap_or(ShardScope::Repository),
            trust: TrustTier::parse_lossy(&trust_s),
            status: ShardStatus::parse_lossy(&status_s),
            source_commit,
            recorded_branch,
            evidence_raw: ev_raw.unwrap_or_else(|| "unspecified".to_string()),
            evidence_meta: serde_json::from_str(&ev_meta_s).unwrap_or(Value::Object(Default::default())),
            corroboration_count: corr_cnt,
            version,
            superseded_by,
            created_at,
            updated_at,
            anchors: Vec::new(),
            conflicts_with: Vec::new(),
            supersedes_candidates: Vec::new(),
            supersedes: Vec::new(),
        });
    }

    if shards.is_empty() {
        return Ok(shards);
    }

    let mut astmt = conn.prepare(
        "SELECT ma.anchor_id, ma.shard_id, ma.file_path, ma.symbol_name, ma.canonical_key,
                ma.signature_hash, ma.fp_v1_legacy, ma.fp_v2_ast, ma.last_state
         FROM memory_anchors ma
         JOIN memory_shards ms ON ms.id = ma.shard_id
         WHERE ms.store_key = ?1
         ORDER BY ma.shard_id, ma.anchor_idx ASC",
    )?;
    let arows = astmt.query_map(params![store_key], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, String>(8)?,
        ))
    })?;
    for arow in arows {
        let (aid, sid, fp, sym, ckey, shash, fp1, fp2, lstate) = arow?;
        if let Some(&idx) = idx_by_id.get(&sid) {
            let state = serde_json::from_str(&format!("\"{lstate}\""))
                .unwrap_or(AnchorState::AnchorUnchanged);
            shards[idx].anchors.push(MemoryAnchor {
                anchor_id: aid,
                file_path: fp,
                symbol_name: sym,
                canonical_key: ckey,
                signature_hash: shash,
                fp_v1_legacy: fp1,
                fp_v2_ast: fp2,
                last_state: state,
            });
        }
    }

    let mut lstmt = conn.prepare(
        "SELECT ml.src_shard_id, ml.dst_shard_id, ml.link_type
         FROM memory_links ml
         JOIN memory_shards ms ON ms.id = ml.src_shard_id
         WHERE ms.store_key = ?1",
    )?;
    let lrows = lstmt.query_map(params![store_key], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for lrow in lrows {
        let (src, dst, ltype) = lrow?;
        if let Some(&idx) = idx_by_id.get(&src) {
            match ltype.as_str() {
                "conflicts_with" => shards[idx].conflicts_with.push(dst),
                "supersedes_candidate" => shards[idx].supersedes_candidates.push(dst),
                "superseded_by" => shards[idx].supersedes.push(dst),
                _ => {}
            }
        }
    }

    Ok(shards)
}

/// Indexed recall candidate loader: avoids O(N) full-store scan by filtering on `idx_mem_anchor_file`
/// and `idx_mem_store_status` in SQLite, then expanding 1-hop active link partners.
pub fn load_recall_candidate_shards(
    conn: &Connection,
    store_key: &str,
    candidate_files: &HashSet<String>,
    include_preferences: bool,
) -> Result<Vec<MemoryShard>, MemoryError> {
    let mut matched_ids: HashSet<String> = HashSet::new();

    if !candidate_files.is_empty() {
        let files_vec: Vec<String> = candidate_files.iter().cloned().collect();
        for chunk in files_vec.chunks(200) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT DISTINCT s.id
                 FROM memory_shards s
                 JOIN memory_anchors a ON a.shard_id = s.id
                 WHERE s.store_key = ?1 AND s.status = 'active' AND a.file_path IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut bind_vals: Vec<String> = Vec::with_capacity(chunk.len() + 1);
            bind_vals.push(store_key.to_string());
            bind_vals.extend(chunk.iter().cloned());
            let rows = stmt.query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))?;
            for r in rows {
                matched_ids.insert(r?);
            }
        }
    }

    if include_preferences {
        let mut stmt = conn.prepare(
            "SELECT id FROM memory_shards
             WHERE store_key = ?1 AND status = 'active' AND kind = 'OWNER_PREFERENCE'",
        )?;
        let rows = stmt.query_map(params![store_key], |r| r.get::<_, String>(0))?;
        for r in rows {
            matched_ids.insert(r?);
        }
    }

    if matched_ids.is_empty() {
        return Ok(Vec::new());
    }

    // Expand 1-hop active link partners so conflict groups and supersedes_candidates stay complete.
    let seed_vec: Vec<String> = matched_ids.iter().cloned().collect();
    for chunk in seed_vec.chunks(200) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql_dst = format!(
            "SELECT ml.dst_shard_id
             FROM memory_links ml
             JOIN memory_shards ms ON ms.id = ml.dst_shard_id
             WHERE ms.store_key = ?1 AND ms.status = 'active'
               AND ml.link_type IN ('conflicts_with', 'supersedes_candidate')
               AND ml.src_shard_id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql_dst)?;
        let mut bind_vals: Vec<String> = Vec::with_capacity(chunk.len() + 1);
        bind_vals.push(store_key.to_string());
        bind_vals.extend(chunk.iter().cloned());
        let rows = stmt.query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))?;
        for r in rows {
            matched_ids.insert(r?);
        }

        let sql_src = format!(
            "SELECT ml.src_shard_id
             FROM memory_links ml
             JOIN memory_shards ms ON ms.id = ml.src_shard_id
             WHERE ms.store_key = ?1 AND ms.status = 'active'
               AND ml.link_type IN ('conflicts_with', 'supersedes_candidate')
               AND ml.dst_shard_id IN ({placeholders})"
        );
        let mut stmt2 = conn.prepare(&sql_src)?;
        let rows2 = stmt2.query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))?;
        for r in rows2 {
            matched_ids.insert(r?);
        }
    }

    let id_vec: Vec<String> = matched_ids.into_iter().collect();
    let mut shards = Vec::new();
    let mut idx_by_id = HashMap::new();

    for chunk in id_vec.chunks(200) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                    evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at
             FROM memory_shards WHERE id IN ({placeholders}) ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(chunk.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, u32>(11)?,
                r.get::<_, u32>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, f64>(14)?,
                r.get::<_, f64>(15)?,
            ))
        })?;
        for row in rows {
            let (
                id,
                sk,
                kind_s,
                statement,
                scope_s,
                trust_s,
                status_s,
                source_commit,
                recorded_branch,
                ev_raw,
                ev_meta_s,
                corr_cnt,
                version,
                superseded_by,
                created_at,
                updated_at,
            ) = row?;
            idx_by_id.insert(id.clone(), shards.len());
            shards.push(MemoryShard {
                id,
                store_key: sk,
                kind: ShardKind::parse_strict(&kind_s).unwrap_or(ShardKind::HiddenInvariant),
                statement,
                scope: ShardScope::parse_strict(&scope_s).unwrap_or(ShardScope::Repository),
                trust: TrustTier::parse_lossy(&trust_s),
                status: ShardStatus::parse_lossy(&status_s),
                source_commit,
                recorded_branch,
                evidence_raw: ev_raw.unwrap_or_else(|| "unspecified".to_string()),
                evidence_meta: serde_json::from_str(&ev_meta_s).unwrap_or(Value::Object(Default::default())),
                corroboration_count: corr_cnt,
                version,
                superseded_by,
                created_at,
                updated_at,
                anchors: Vec::new(),
                conflicts_with: Vec::new(),
                supersedes_candidates: Vec::new(),
                supersedes: Vec::new(),
            });
        }

        let asql = format!(
            "SELECT anchor_id, shard_id, file_path, symbol_name, canonical_key,
                    signature_hash, fp_v1_legacy, fp_v2_ast, last_state
             FROM memory_anchors WHERE shard_id IN ({placeholders}) ORDER BY shard_id, anchor_idx ASC"
        );
        let mut astmt = conn.prepare(&asql)?;
        let arows = astmt.query_map(params_from_iter(chunk.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        for arow in arows {
            let (aid, sid, fp, sym, ckey, shash, fp1, fp2, lstate) = arow?;
            if let Some(&idx) = idx_by_id.get(&sid) {
                let state = serde_json::from_str(&format!("\"{lstate}\""))
                    .unwrap_or(AnchorState::AnchorUnchanged);
                shards[idx].anchors.push(MemoryAnchor {
                    anchor_id: aid,
                    file_path: fp,
                    symbol_name: sym,
                    canonical_key: ckey,
                    signature_hash: shash,
                    fp_v1_legacy: fp1,
                    fp_v2_ast: fp2,
                    last_state: state,
                });
            }
        }

        let lsql = format!(
            "SELECT src_shard_id, dst_shard_id, link_type
             FROM memory_links WHERE src_shard_id IN ({placeholders})"
        );
        let mut lstmt = conn.prepare(&lsql)?;
        let lrows = lstmt.query_map(params_from_iter(chunk.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for lrow in lrows {
            let (src, dst, ltype) = lrow?;
            if let Some(&idx) = idx_by_id.get(&src) {
                match ltype.as_str() {
                    "conflicts_with" => shards[idx].conflicts_with.push(dst),
                    "supersedes_candidate" => shards[idx].supersedes_candidates.push(dst),
                    "superseded_by" => shards[idx].supersedes.push(dst),
                    _ => {}
                }
            }
        }
    }

    Ok(shards)
}

/// Shared namespace mutation wrapper guaranteeing every state change bumps `memory_store_revisions` (P0-06).
pub(crate) fn with_namespace_write_tx<T, F>(
    sdb: &mut StateDb,
    store_key: &str,
    mut f: F,
) -> Result<T, MemoryError>
where
    F: FnMut(&Transaction<'_>, f64) -> Result<(T, bool), MemoryError>,
{
    let budget_ms = sdb.budget_ms();
    for attempt in 0..MAX_BUSY_RETRIES {
        let now = now_unix_secs();
        let tx = match sdb
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(t) => t,
            Err(e) => {
                let se = jev_storage::StorageError::map_sqlite(e, budget_ms);
                if se.is_busy() && attempt + 1 < MAX_BUSY_RETRIES {
                    let jitter = ((std::process::id() as u64).wrapping_add(attempt as u64)) % 7;
                    std::thread::sleep(std::time::Duration::from_millis((2u64 << attempt.min(4)) + jitter));
                    continue;
                }
                return Err(se.into());
            }
        };
        let (out, mutated) = f(&tx, now)?;
        if mutated {
            bump_revision(&tx, store_key, now)?;
        }
        tx.commit()?;
        return Ok(out);
    }
    Err(MemoryError::CasConflictExhausted)
}

/// Optimistic Namespace Revision CAS upsert (ADR-005): JEV evaluation runs OUTSIDE DB locks!
pub fn upsert_memory_shard(
    storage: &StorageManager,
    req: &UpsertRequest,
    backend: Option<&dyn DecisionBackend>,
) -> Result<UpsertOutcome, MemoryError> {
    let resolver = LegacyV1Resolver::new();
    upsert_memory_shard_with_resolver(storage, req, backend, &resolver)
}

pub fn upsert_memory_shard_with_resolver(
    storage: &StorageManager,
    req: &UpsertRequest,
    backend: Option<&dyn DecisionBackend>,
    resolver: &dyn AnchorResolver,
) -> Result<UpsertOutcome, MemoryError> {
    let clean_stmt: String = req.statement.split_whitespace().collect::<Vec<_>>().join(" ");
    let stmt_len = clean_stmt.chars().count();
    if !(12..=MAX_STATEMENT_CHARS).contains(&stmt_len) {
        return Err(MemoryError::InvalidInput(format!(
            "Statement must be 12..{MAX_STATEMENT_CHARS} characters (got {stmt_len})."
        )));
    }
    if !req.owner_confirmed && is_ephemeral_statement(&clean_stmt) {
        return Err(MemoryError::InvalidInput(
            "Statement rejected by unified write gate: ephemeral task/action item.".to_string(),
        ));
    }

    let store_ctx = resolve_store_context(&req.repo_root);
    let (eff_root, built_anchors) = build_validated_anchors_with_resolver(
        &store_ctx.effective_code_root,
        &store_ctx.store_key,
        &req.anchors_raw,
        resolver,
    )?;
    for anc in &built_anchors {
        if let Some(ref fp2) = anc.fp_v2_ast {
            if !resolver.is_ast_v2_compatible(fp2) {
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing to persist incompatible AST-v2 fingerprint '{fp2}'."
                )));
            }
        }
    }

    if matches!(req.kind, ShardKind::HiddenInvariant | ShardKind::CostlyDeadEnd)
        && built_anchors.is_empty()
    {
        return Err(MemoryError::InvalidInput(format!(
            "{} requires at least one `--file` anchor so it can wake up on code contact.",
            req.kind.as_str()
        )));
    }

    let eff_scope = req.scope.unwrap_or(if built_anchors.is_empty() {
        ShardScope::Repository
    } else {
        ShardScope::RevisionBound
    });

    let target_files: HashSet<String> = built_anchors.iter().map(|a| a.file_path.clone()).collect();
    let (mut trust, ev_meta) = classify_evidence(
        &eff_root,
        req.evidence.as_deref(),
        &target_files,
        req.owner_confirmed,
    );
    if let Some(ov) = req.trust_override {
        trust = ov;
    }

    let snap = git_snapshot(&eff_root, false);
    let source_commit = (!snap.head_full_sha.is_empty()).then_some(snap.head_full_sha);
    let recorded_branch = (!snap.branch.is_empty()).then_some(snap.branch);

    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let check_durability = !req.owner_confirmed && !req.skip_durability_gate;
    let mut prev_scope_sig: Option<Vec<(String, String, String, String)>> = None;
    let mut prev_eval: Option<SemanticEvaluation> = None;
    let mut total_jev_calls = 0u32;

    for cas_attempt in 0..MAX_CAS_RETRIES {
        // Phase A: Single read snapshot transaction (dropped BEFORE any JEV HTTP call!)
        let (expected_rev, shards) = {
            let rtx = sdb
                .conn_mut()
                .transaction_with_behavior(TransactionBehavior::Deferred)?;
            let rev: i64 = rtx
                .query_row(
                    "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                    params![&store_ctx.store_key],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let loaded = load_store_shards(&rtx, &store_ctx.store_key)?;
            drop(rtx);
            (rev, loaded)
        };

        let same_scope: Vec<MemoryShard> = shards
            .iter()
            .filter(|s| {
                s.status == ShardStatus::Active
                    && ((target_files.is_empty() && s.kind == ShardKind::OwnerPreference)
                        || s.anchors.iter().any(|a| target_files.contains(&a.file_path)))
            })
            .cloned()
            .collect();

        let same_scope_sig: Vec<(String, String, String, String)> = same_scope
            .iter()
            .map(|s| {
                (
                    s.id.clone(),
                    s.status.as_str().to_string(),
                    s.statement.clone(),
                    s.trust.as_str().to_string(),
                )
            })
            .collect();

        let dup_eligible_ids: HashSet<String> = same_scope
            .iter()
            .filter(|s| {
                anchors_compatible_for_corroboration(
                    s,
                    &built_anchors,
                    eff_scope,
                    &eff_root,
                    source_commit.as_deref(),
                )
            })
            .map(|s| s.id.clone())
            .collect();

        // Phase B: Lock-free JEV evaluation OUTSIDE any SQLite transaction; reuse if same_scope unchanged!
        let eval = if prev_scope_sig.as_ref() == Some(&same_scope_sig) {
            prev_eval.clone().expect("prev_eval set when sig matches")
        } else {
            let fresh = evaluate_supersedes_and_duplicates(
                &clean_stmt,
                req.kind,
                &same_scope,
                &eff_root,
                backend,
                &dup_eligible_ids,
                check_durability,
            );
            total_jev_calls += fresh.jev_calls;
            prev_scope_sig = Some(same_scope_sig);
            prev_eval = Some(fresh.clone());
            fresh
        };

        if eval.rejected_non_durable {
            return Err(MemoryError::InvalidInput(
                "Statement rejected by JEV unified write gate (non-durable or ephemeral)."
                    .to_string(),
            ));
        }

        let mut ev_meta_final = ev_meta.clone();
        if let Some(obj) = ev_meta_final.as_object_mut() {
            obj.insert(
                "semantic_verified".to_string(),
                serde_json::Value::Bool(eval.semantic_verified),
            );
        }

        let mut sup_set: HashSet<String> = req.explicit_supersedes.iter().cloned().collect();
        for sid in &eval.sup_ids {
            sup_set.insert(sid.clone());
        }

        // Phase C: Optimistic CAS commit (`BEGIN IMMEDIATE`, separating SQLITE_BUSY from CAS revision mismatch)
        let now = now_unix_secs();
        let budget_ms = sdb.budget_ms();
        let mut cas_conflict = false;
        let mut committed_outcome: Option<UpsertOutcome> = None;

        for busy_try in 0..MAX_BUSY_RETRIES {
            let tx = match sdb
                .conn_mut()
                .transaction_with_behavior(TransactionBehavior::Immediate)
            {
                Ok(t) => t,
                Err(e) => {
                    let se = jev_storage::StorageError::map_sqlite(e, budget_ms);
                    if se.is_busy() && busy_try + 1 < MAX_BUSY_RETRIES {
                        let jitter = ((std::process::id() as u64)
                            .wrapping_add(busy_try as u64)
                            .wrapping_add(cas_attempt as u64))
                            % 9;
                        std::thread::sleep(std::time::Duration::from_millis(
                            (2u64 << busy_try.min(4)) + jitter,
                        ));
                        continue;
                    }
                    return Err(se.into());
                }
            };

            tx.execute(
                "INSERT OR IGNORE INTO memory_store_revisions (store_key, revision, updated_at)
                 VALUES (?1, 0, ?2)",
                params![&store_ctx.store_key, now],
            )?;
            let current_rev: i64 = tx.query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&store_ctx.store_key],
                |r| r.get(0),
            )?;
            if current_rev != expected_rev {
                drop(tx);
                cas_conflict = true;
                break;
            }

            // Handle corroboration if exact/semantic duplicate without supersession or conflict
            if let Some(ref dup_id) = eval.dup_id {
                if sup_set.is_empty() && !eval.conflict_ids.contains(dup_id) {
                    if let Some(mut existing) = shards.iter().find(|s| &s.id == dup_id).cloned() {
                        existing.corroboration_count += 1;
                        existing.updated_at = now;
                        existing.version += 1;
                        // H01: NEVER upgrade trust merely from duplicate content; only if incoming evidence strictly outranks
                        if trust.authority_rank() > existing.trust.authority_rank() {
                            existing.trust = trust;
                            existing.evidence_raw = req
                                .evidence
                                .as_deref()
                                .unwrap_or("unspecified")
                                .trim()
                                .to_string();
                            existing.evidence_meta = ev_meta_final.clone();
                        }
                        let ev_meta_s = serde_json::to_string(&existing.evidence_meta)?;
                        tx.execute(
                            "UPDATE memory_shards
                             SET corroboration_count = ?2, updated_at = ?3, version = ?4,
                                 trust = ?5, evidence_raw = ?6, evidence_meta_json = ?7
                             WHERE id = ?1",
                            params![
                                &existing.id,
                                existing.corroboration_count,
                                existing.updated_at,
                                existing.version,
                                existing.trust.as_str(),
                                &existing.evidence_raw,
                                ev_meta_s,
                            ],
                        )?;
                        bump_revision(&tx, &store_ctx.store_key, now)?;
                        tx.commit()?;
                        committed_outcome = Some(UpsertOutcome {
                            ok: true,
                            action: "corroborated".to_string(),
                            shard: existing,
                            superseded_ids: Vec::new(),
                            supersedes_candidates: Vec::new(),
                            conflicts_with: Vec::new(),
                            store_key: store_ctx.store_key.clone(),
                            code_root: eff_root.to_string_lossy().into_owned(),
                            cas_retries: cas_attempt as u32,
                            jev_calls: total_jev_calls,
                        });
                        break;
                    }
                }
            }

            let seq = NEXT_SHARD_SEQ.fetch_add(1, Ordering::Relaxed);
            let seed = format!(
                "{}|{}|{}|{}|{seq}",
                req.kind.as_str(),
                clean_stmt,
                now,
                std::process::id()
            );
            let new_id = format!(
                "mem_{}",
                hex::encode(&blake3::hash(seed.as_bytes()).as_bytes()[..5])
            );

            let mut final_anchors = built_anchors.clone();
            assign_anchor_ids(&new_id, &store_ctx.store_key, &mut final_anchors);

            let mut applied_sup = Vec::new();
            let mut sup_candidates = Vec::new();
            let mut conflicts_with = eval.conflict_ids.clone();
            let mut deferred_conflict_links: Vec<(String, String)> = Vec::new();

            for s in &shards {
                if s.status != ShardStatus::Active {
                    continue;
                }
                if conflicts_with.contains(&s.id) {
                    deferred_conflict_links.push((s.id.clone(), new_id.clone()));
                    deferred_conflict_links.push((new_id.clone(), s.id.clone()));
                }
                if !sup_set.contains(&s.id) {
                    continue;
                }
                // R2-20: Lower-authority shard cannot supersede higher-authority shard
                if trust.authority_rank() < s.trust.authority_rank() {
                    if !conflicts_with.contains(&s.id) {
                        conflicts_with.push(s.id.clone());
                    }
                    deferred_conflict_links.push((s.id.clone(), new_id.clone()));
                    deferred_conflict_links.push((new_id.clone(), s.id.clone()));
                    continue;
                }
                // R03: Conflict without owner authority keeps BOTH active
                if conflicts_with.contains(&s.id) && trust != TrustTier::OwnerConfirmed {
                    deferred_conflict_links.push((s.id.clone(), new_id.clone()));
                    deferred_conflict_links.push((new_id.clone(), s.id.clone()));
                    continue;
                }
                // H07: Only globally supersede when BOTH are repository-wide
                if eff_scope == ShardScope::Repository && s.scope == ShardScope::Repository {
                    if conflicts_with.contains(&s.id) && trust == TrustTier::OwnerConfirmed {
                        conflicts_with.retain(|cid| cid != &s.id);
                        deferred_conflict_links.retain(|(a, b)| !((a == &s.id && b == &new_id) || (a == &new_id && b == &s.id)));
                    }
                    tx.execute(
                        "UPDATE memory_shards SET status = 'superseded', superseded_by = ?2, updated_at = ?3
                         WHERE id = ?1",
                        params![&s.id, &new_id, now],
                    )?;
                    applied_sup.push(s.id.clone());
                } else if !sup_candidates.contains(&s.id) {
                    sup_candidates.push(s.id.clone());
                }
            }

            let ev_raw = req
                .evidence
                .as_deref()
                .unwrap_or("unspecified")
                .trim()
                .to_string();
            let ev_meta_s = serde_json::to_string(&ev_meta_final)?;

            tx.execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                  evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?9, ?10, 1, 1, NULL, ?11, ?11)",
                params![
                    &new_id,
                    &store_ctx.store_key,
                    req.kind.as_str(),
                    &clean_stmt,
                    eff_scope.as_str(),
                    trust.as_str(),
                    &source_commit,
                    &recorded_branch,
                    &ev_raw,
                    &ev_meta_s,
                    now,
                ],
            )?;

            for (idx, anc) in final_anchors.iter().enumerate() {
                tx.execute(
                    "INSERT INTO memory_anchors
                     (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'ANCHOR_UNCHANGED')",
                    params![
                        &anc.anchor_id,
                        &new_id,
                        idx as i64,
                        &anc.file_path,
                        &anc.symbol_name,
                        &anc.canonical_key,
                        &anc.signature_hash,
                        &anc.fp_v1_legacy,
                        &anc.fp_v2_ast,
                    ],
                )?;
            }

            for (src, dst) in deferred_conflict_links {
                insert_link(&tx, &src, &dst, "conflicts_with")?;
            }
            for cid in &conflicts_with {
                insert_link(&tx, &new_id, cid, "conflicts_with")?;
                insert_link(&tx, cid, &new_id, "conflicts_with")?;
            }
            for scid in &sup_candidates {
                insert_link(&tx, &new_id, scid, "supersedes_candidate")?;
            }
            for sid in &applied_sup {
                insert_link(&tx, &new_id, sid, "superseded_by")?;
            }

            bump_revision(&tx, &store_ctx.store_key, now)?;
            tx.commit()?;

            let shard = MemoryShard {
                id: new_id,
                store_key: store_ctx.store_key.clone(),
                kind: req.kind,
                statement: clean_stmt.clone(),
                scope: eff_scope,
                trust,
                status: ShardStatus::Active,
                source_commit: source_commit.clone(),
                recorded_branch: recorded_branch.clone(),
                evidence_raw: ev_raw,
                evidence_meta: ev_meta_final,
                corroboration_count: 1,
                version: 1,
                superseded_by: None,
                created_at: now,
                updated_at: now,
                anchors: final_anchors,
                conflicts_with,
                supersedes_candidates: sup_candidates.clone(),
                supersedes: applied_sup.clone(),
            };

            let conflicts_ret = shard.conflicts_with.clone();
            committed_outcome = Some(UpsertOutcome {
                ok: true,
                action: "created".to_string(),
                shard,
                superseded_ids: applied_sup,
                supersedes_candidates: sup_candidates,
                conflicts_with: conflicts_ret,
                store_key: store_ctx.store_key.clone(),
                code_root: eff_root.to_string_lossy().into_owned(),
                cas_retries: cas_attempt as u32,
                jev_calls: total_jev_calls,
            });
            break;
        }

        if let Some(outcome) = committed_outcome {
            return Ok(outcome);
        }
        if cas_conflict {
            let jitter = ((std::process::id() as u64).wrapping_add(cas_attempt as u64)) % 7;
            std::thread::sleep(std::time::Duration::from_millis(
                (1u64 << cas_attempt.min(4)) + jitter,
            ));
            continue;
        }
        return Err(MemoryError::CasConflictExhausted);
    }

    Err(MemoryError::CasConflictExhausted)
}

fn insert_link(
    tx: &rusqlite::Transaction<'_>,
    src: &str,
    dst: &str,
    link_type: &str,
) -> Result<(), rusqlite::Error> {
    if src == dst {
        return Ok(());
    }
    tx.execute(
        "INSERT OR IGNORE INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES (?1, ?2, ?3)",
        params![src, dst, link_type],
    )?;
    Ok(())
}

pub fn bump_revision(
    tx: &rusqlite::Transaction<'_>,
    store_key: &str,
    now: f64,
) -> Result<(), rusqlite::Error> {
    tx.execute(
        "INSERT INTO memory_store_revisions (store_key, revision, updated_at)
         VALUES (?1, 1, ?2)
         ON CONFLICT(store_key) DO UPDATE SET revision = revision + 1, updated_at = ?2",
        params![store_key, now],
    )?;
    Ok(())
}
