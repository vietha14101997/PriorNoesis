use crate::write_gate::{
    anchors_compatible_with_ancestry_cache, assign_anchor_ids, build_validated_anchors_with_resolver,
    classify_evidence, evaluate_local_only_in_tx, evaluate_supersedes_and_duplicates,
    normalize_and_validate_statement, validate_anchor_durability_fields,
    validate_kind_anchor_requirement, SemanticEvaluation,
};
use crate::{
    MemoryAnchor, MemoryError, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier,
};
use priornoesis_core::git::{git_snapshot, resolve_store_context};
use priornoesis_core::now_unix_secs;
use priornoesis_judgment::DecisionBackend;
use priornoesis_storage::{
    LockWaitBudget, QueryWorkError, ReadOnlyStateDb, ReadOnlyStateOpen, ReadOnlyUnavailableReason,
    SqliteQueryWorkGuard, StateDb, StorageError, StorageManager,
};
use priornoesis_symbol::{AnchorResolver, AnchorState, LegacyV1Resolver};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{
    params, params_from_iter, Connection, OptionalExtension, Transaction, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

const MAX_CAS_RETRIES: usize = 16;
const MAX_BUSY_RETRIES: usize = 8;
const MAX_IN_TX_REVALIDATION_CANDIDATES: usize = 256;
const MAX_IN_TX_REVALIDATION_ANCHORS: usize = 1024;
const MAX_IN_TX_REVALIDATION_LINKS: usize = 1024;
pub const MAX_EVIDENCE_OBSERVATIONS: usize = 16;
static NEXT_SHARD_SEQ: AtomicU64 = AtomicU64::new(1);

fn has_negative_l5_authority_markers(shard: &MemoryShard) -> bool {
    let meta = shard.evidence_meta.as_object();
    if meta
        .and_then(|m| m.get("caller_asserted_owner_flag"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return true;
    }
    if meta
        .and_then(|m| m.get("technical_verification"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        return true;
    }
    if meta
        .and_then(|m| m.get("evidence_classification"))
        .and_then(Value::as_str)
        == Some("weak_commit_file_association")
    {
        return true;
    }
    false
}

/// Phase 3-L5 + MEMORY-02A (`WP-MEM-01`/`03` + legacy protection): only shards backed by
/// verified L5 provenance/verification hold elevated consumer retrieval authority.
/// Unauthenticated legacy `OWNER_CONFIRMED` / `REFERENCE_CONFIRMED` rows, unreplayed legacy
/// `EVIDENCE_VERIFIED` claims, and caller-asserted/weak-commit rows evaluate conservatively
/// as unverified `Tentative`.
pub fn has_verified_l5_authority(shard: &MemoryShard) -> bool {
    if has_negative_l5_authority_markers(shard) {
        return false;
    }
    let meta = shard.evidence_meta.as_object();
    match shard.trust {
        TrustTier::Tentative | TrustTier::EvidenceVerified => false,
        TrustTier::OwnerConfirmed => {
            meta.and_then(|m| m.get("verified_owner_provenance"))
                .and_then(Value::as_bool)
                == Some(true)
        }
        TrustTier::ReferenceConfirmed => {
            meta.and_then(|m| m.get("technical_verification"))
                .and_then(Value::as_bool)
                == Some(true)
        }
    }
}

/// Preserves pre-MEMORY-02A durable mutation/supersession protection and explicit
/// maintenance prune retention without granting elevated retrieval authority:
/// returns `true` for shards with verified L5 authority OR legacy `EVIDENCE_VERIFIED`
/// records carrying non-empty `evidence_raw` (without negative L5 provenance markers).
pub fn has_legacy_protected_authority(shard: &MemoryShard) -> bool {
    if has_verified_l5_authority(shard) {
        return true;
    }
    if has_negative_l5_authority_markers(shard) {
        return false;
    }
    shard.trust == TrustTier::EvidenceVerified && !shard.evidence_raw.trim().is_empty()
}

fn compute_observation_key(
    evidence_raw: &str,
    source_commit: Option<&str>,
    provenance_class: &str,
) -> String {
    priornoesis_core::framed_blake3_hex(&[
        (b"DOMAIN", b"jev_mem_obs_v1"),
        (b"EVIDENCE", evidence_raw.trim().as_bytes()),
        (b"COMMIT", source_commit.unwrap_or("").as_bytes()),
        (b"CLASS", provenance_class.as_bytes()),
    ])
}

fn append_audit_observation_bounded(meta: &mut Value, obs_key: &str) -> bool {
    if !meta.is_object() {
        *meta = Value::Object(Default::default());
    }
    let obj = meta.as_object_mut().expect("object guaranteed");
    let mut obs_list: Vec<Value> = obj
        .get("evidence_observations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if obs_list.iter().any(|v| v.as_str() == Some(obs_key)) {
        return false;
    }
    if obs_list.len() < MAX_EVIDENCE_OBSERVATIONS {
        obs_list.push(Value::String(obs_key.to_string()));
        obj.insert("evidence_observations".to_string(), Value::Array(obs_list));
        true
    } else if obj
        .get("evidence_observations_truncated")
        .and_then(Value::as_bool)
        != Some(true)
    {
        obj.insert("evidence_observations_truncated".to_string(), Value::Bool(true));
        true
    } else {
        false
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DistillReplayProvenance {
    pub capsule_digest: String,
    pub wrapper_checkpoint_id: Option<String>,
    pub wrapper_save_nonce: Option<String>,
}

fn compute_distill_replay_key(
    prov: &DistillReplayProvenance,
    evidence_raw: &str,
    kind: ShardKind,
    clean_stmt: &str,
    scope: ShardScope,
    anchors: &[MemoryAnchor],
) -> String {
    let mut anc_pairs: Vec<(&str, &str)> = anchors
        .iter()
        .map(|a| {
            (
                a.file_path.as_str(),
                a.symbol_name.as_deref().unwrap_or(""),
            )
        })
        .collect();
    anc_pairs.sort();
    anc_pairs.dedup();
    let mut hasher = blake3::Hasher::new();
    let mut feed = |tag: &[u8], val: &[u8]| {
        hasher.update(&(tag.len() as u64).to_le_bytes());
        hasher.update(tag);
        hasher.update(&(val.len() as u64).to_le_bytes());
        hasher.update(val);
    };
    feed(b"DOMAIN", b"jev_distill_replay_v1");
    feed(b"CAPSULE", prov.capsule_digest.as_bytes());
    feed(
        b"CHK_ID",
        prov.wrapper_checkpoint_id.as_deref().unwrap_or("").as_bytes(),
    );
    feed(
        b"SAVE_NONCE",
        prov.wrapper_save_nonce.as_deref().unwrap_or("").as_bytes(),
    );
    feed(b"EVIDENCE", evidence_raw.trim().as_bytes());
    feed(b"KIND", kind.as_str().as_bytes());
    feed(b"STMT", clean_stmt.as_bytes());
    feed(b"SCOPE", scope.as_str().as_bytes());
    feed(b"ANC_COUNT", &(anc_pairs.len() as u64).to_le_bytes());
    for (fp, sym) in anc_pairs {
        feed(b"ANC_FILE", fp.as_bytes());
        feed(b"ANC_SYM", sym.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn append_distill_replay_key_bounded(
    meta: &mut Value,
    store_key: &str,
    capsule_digest: &str,
    replay_key: &str,
) -> bool {
    if !meta.is_object() {
        *meta = Value::Object(Default::default());
    }
    let obj = meta.as_object_mut().expect("object guaranteed");
    let has_matching_local_prov = obj.get("distill_replay_provenance").and_then(Value::as_str)
        == Some("local_v1")
        && obj.get("distill_replay_store_key").and_then(Value::as_str) == Some(store_key);

    if !has_matching_local_prov {
        obj.insert(
            "distill_replay_provenance".to_string(),
            Value::String("local_v1".to_string()),
        );
        obj.insert(
            "distill_replay_store_key".to_string(),
            Value::String(store_key.to_string()),
        );
        obj.insert(
            "distill_source_capsule_blake3".to_string(),
            Value::String(capsule_digest.to_string()),
        );
        obj.insert(
            "distill_replay_key".to_string(),
            Value::String(replay_key.to_string()),
        );
        obj.insert(
            "distill_replay_keys".to_string(),
            Value::Array(vec![Value::String(replay_key.to_string())]),
        );
        obj.remove("distill_replay_keys_truncated");
        return true;
    }

    let mut changed = false;
    if !obj.contains_key("distill_source_capsule_blake3") {
        obj.insert(
            "distill_source_capsule_blake3".to_string(),
            Value::String(capsule_digest.to_string()),
        );
        changed = true;
    }
    if obj.get("distill_replay_key").and_then(Value::as_str).is_none() {
        obj.insert(
            "distill_replay_key".to_string(),
            Value::String(replay_key.to_string()),
        );
        changed = true;
    }
    let mut keys_list: Vec<Value> = obj
        .get("distill_replay_keys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !keys_list.iter().any(|v| v.as_str() == Some(replay_key)) {
        if keys_list.len() < MAX_EVIDENCE_OBSERVATIONS {
            keys_list.push(Value::String(replay_key.to_string()));
            obj.insert("distill_replay_keys".to_string(), Value::Array(keys_list));
            changed = true;
        } else if obj
            .get("distill_replay_keys_truncated")
            .and_then(Value::as_bool)
            != Some(true)
        {
            obj.insert(
                "distill_replay_keys_truncated".to_string(),
                Value::Bool(true),
            );
            changed = true;
        }
    }
    changed
}

fn meta_has_local_distill_replay_key(
    meta: &Value,
    store_key: &str,
    replay_key: &str,
) -> (bool, bool) {
    if !is_valid_blake3_hex(replay_key) {
        return (false, false);
    }
    let Some(obj) = meta.as_object() else {
        return (false, false);
    };
    if obj.get("distill_replay_provenance").and_then(Value::as_str) != Some("local_v1") {
        return (false, false);
    }
    if obj.get("distill_replay_store_key").and_then(Value::as_str) != Some(store_key) {
        return (false, false);
    }
    let truncated = obj
        .get("distill_replay_keys_truncated")
        .and_then(Value::as_bool)
        == Some(true);
    let primary_match = obj
        .get("distill_replay_key")
        .and_then(Value::as_str)
        .is_some_and(|k| is_valid_blake3_hex(k) && k == replay_key);
    if primary_match {
        return (true, truncated);
    }
    let list_match = obj
        .get("distill_replay_keys")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|k| is_valid_blake3_hex(k) && k == replay_key)
        });
    (list_match, truncated)
}

fn find_forgotten_distill_replay_in_tx(
    conn: &Connection,
    store_key: &str,
    kind: ShardKind,
    replay_key: &str,
) -> Result<(Option<MemoryShard>, bool), MemoryError> {
    let mut stmt = conn.prepare(
        "SELECT id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by,
                created_at, updated_at
         FROM memory_shards
         WHERE store_key = ?1 AND status = 'forgotten' AND kind = ?2
         ORDER BY updated_at DESC, rowid DESC",
    )?;
    let rows = stmt.query_map(params![store_key, kind.as_str()], |r| {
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

    let mut matched: Option<MemoryShard> = None;
    let mut any_truncated = false;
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
        let ev_meta: Value =
            serde_json::from_str(&ev_meta_s).unwrap_or(Value::Object(Default::default()));
        let (has_match, row_trunc) =
            meta_has_local_distill_replay_key(&ev_meta, store_key, replay_key);
        any_truncated |= row_trunc;
        if has_match {
            matched = Some(MemoryShard {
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
                evidence_meta: ev_meta,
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
            break;
        }
    }
    drop(stmt);

    let Some(mut shard) = matched else {
        return Ok((None, any_truncated));
    };
    let mut astmt = conn.prepare(
        "SELECT anchor_id, file_path, symbol_name, canonical_key,
                signature_hash, fp_v1_legacy, fp_v2_ast, last_state
         FROM memory_anchors WHERE shard_id = ?1 ORDER BY anchor_idx ASC",
    )?;
    let arows = astmt.query_map(params![&shard.id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;
    for arow in arows {
        let (aid, fp, sym, ckey, shash, fp1, fp2, lstate) = arow?;
        let state =
            serde_json::from_str(&format!("\"{lstate}\"")).unwrap_or(AnchorState::AnchorUnchanged);
        shard.anchors.push(MemoryAnchor {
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
    Ok((Some(shard), any_truncated))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CasUpsertTelemetry {
    pub cas_retries: u32,
    pub jev_calls: u32,
    pub revision_mismatches: u32,
    pub busy_retries: u32,
    pub busy_failed: bool,
    pub exhausted: bool,
    pub revalidation_attempts: u32,
    pub revalidation_reused_unchanged: u32,
    pub revalidation_local_reevaluated: u32,
    pub revalidation_fallback_backend_changed: u32,
    pub revalidation_fallback_uncached_ancestry: u32,
    pub revalidation_fallback_candidate_cap: u32,
    pub initial_expected_rev: i64,
    pub committed_rev: Option<i64>,
    pub snapshot_age_at_commit: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AnchorDecisionInput {
    file_path: String,
    symbol_name: Option<String>,
    canonical_key: Option<String>,
    signature_hash: Option<String>,
    fp_v1_legacy: Option<String>,
    fp_v2_ast: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShardDecisionInput {
    id: String,
    kind: ShardKind,
    status: ShardStatus,
    statement: String,
    scope: ShardScope,
    trust: TrustTier,
    source_commit: Option<String>,
    anchors: Vec<AnchorDecisionInput>,
}

fn build_scope_decision_inputs(same_scope: &[MemoryShard]) -> Vec<ShardDecisionInput> {
    same_scope
        .iter()
        .map(|s| ShardDecisionInput {
            id: s.id.clone(),
            kind: s.kind,
            status: s.status,
            statement: s.statement.clone(),
            scope: s.scope,
            trust: s.trust,
            source_commit: s.source_commit.clone(),
            anchors: s
                .anchors
                .iter()
                .map(|a| AnchorDecisionInput {
                    file_path: a.file_path.clone(),
                    symbol_name: a.symbol_name.clone(),
                    canonical_key: a.canonical_key.clone(),
                    signature_hash: a.signature_hash.clone(),
                    fp_v1_legacy: a.fp_v1_legacy.clone(),
                    fp_v2_ast: a.fp_v2_ast.clone(),
                })
                .collect(),
        })
        .collect()
}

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
    #[serde(default)]
    pub forgotten_replay_history_truncated: bool,
}

pub fn load_store_shards(conn: &Connection, store_key: &str) -> Result<Vec<MemoryShard>, MemoryError> {
    let mut stmt = conn.prepare(
        "SELECT id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at
         FROM memory_shards WHERE store_key = ?1 ORDER BY created_at ASC, rowid ASC",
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
    load_shards_by_ids(conn, store_key, &id_vec)
}

pub(crate) fn load_shards_by_ids(
    conn: &Connection,
    store_key: &str,
    id_vec: &[String],
) -> Result<Vec<MemoryShard>, MemoryError> {
    if id_vec.is_empty() {
        return Ok(Vec::new());
    }
    let mut shards = Vec::new();
    let mut idx_by_id = HashMap::new();

    for chunk in id_vec.chunks(200) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                    evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at
             FROM memory_shards WHERE store_key = ?1 AND id IN ({placeholders}) ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut bind_vals: Vec<String> = Vec::with_capacity(chunk.len() + 1);
        bind_vals.push(store_key.to_string());
        bind_vals.extend(chunk.iter().cloned());
        let rows = stmt.query_map(params_from_iter(bind_vals.iter()), |r| {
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

        let a_placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let asql = format!(
            "SELECT anchor_id, shard_id, file_path, symbol_name, canonical_key,
                    signature_hash, fp_v1_legacy, fp_v2_ast, last_state
             FROM memory_anchors WHERE shard_id IN ({a_placeholders}) ORDER BY shard_id, anchor_idx ASC"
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
             FROM memory_links WHERE src_shard_id IN ({a_placeholders})"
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

#[derive(Debug)]
struct RelevantUpsertShards {
    same_scope: Vec<MemoryShard>,
    mutation_shards: Vec<MemoryShard>,
}

/// Indexed, bounded loader for active `same_scope` shards and active `explicit_supersedes`
/// targets within `store_key`, avoiding O(N) full-store scans inside `BEGIN IMMEDIATE`.
/// When `in_tx_bounded` is true, bounds distinct selected shards (`<= 256` including active
/// `explicit_supersedes`), bounds hydrated anchors (`<= 1024`), skips bulk `memory_links`
/// loading (deferred to bounded corroboration hydration), and fails closed with `Ok(None)`
/// as soon as any cap is exceeded.
fn load_relevant_upsert_shards(
    conn: &Connection,
    store_key: &str,
    target_files_vec: &[String],
    explicit_supersedes_vec: &[String],
    in_tx_bounded: bool,
) -> Result<Option<RelevantUpsertShards>, MemoryError> {
    if in_tx_bounded
        && (target_files_vec.len() > MAX_IN_TX_REVALIDATION_CANDIDATES
            || explicit_supersedes_vec.len() > MAX_IN_TX_REVALIDATION_CANDIDATES)
    {
        return Ok(None);
    }

    let mut same_scope_ids: HashSet<String> = HashSet::new();

    if target_files_vec.is_empty() {
        if in_tx_bounded {
            let limit_val = (MAX_IN_TX_REVALIDATION_CANDIDATES + 1) as i64;
            let mut stmt = conn.prepare(
                "SELECT id FROM memory_shards
                 WHERE store_key = ?1 AND status = 'active' AND kind = 'OWNER_PREFERENCE'
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![store_key, limit_val], |r| r.get::<_, String>(0))?;
            for r in rows {
                same_scope_ids.insert(r?);
                if same_scope_ids.len() > MAX_IN_TX_REVALIDATION_CANDIDATES {
                    return Ok(None);
                }
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id FROM memory_shards
                 WHERE store_key = ?1 AND status = 'active' AND kind = 'OWNER_PREFERENCE'",
            )?;
            let rows = stmt.query_map(params![store_key], |r| r.get::<_, String>(0))?;
            for r in rows {
                same_scope_ids.insert(r?);
            }
        }
    } else {
        let scope_limit_val = (MAX_IN_TX_REVALIDATION_CANDIDATES + 1) as i64;
        for chunk in target_files_vec.chunks(200) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let limit_clause = if in_tx_bounded {
                format!(" LIMIT ?{}", chunk.len() + 2)
            } else {
                String::new()
            };
            let sql = format!(
                "SELECT DISTINCT s.id
                 FROM memory_shards s
                 JOIN memory_anchors a ON a.shard_id = s.id
                 WHERE s.store_key = ?1 AND s.status = 'active' AND a.file_path IN ({placeholders}){limit_clause}"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut params_vec: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 2);
            params_vec.push(&store_key);
            for fp in chunk {
                params_vec.push(fp);
            }
            if in_tx_bounded {
                params_vec.push(&scope_limit_val);
            }
            let rows = stmt.query_map(params_from_iter(params_vec), |r| r.get::<_, String>(0))?;
            for r in rows {
                same_scope_ids.insert(r?);
                if in_tx_bounded && same_scope_ids.len() > MAX_IN_TX_REVALIDATION_CANDIDATES {
                    return Ok(None);
                }
            }
        }
    }

    let mut all_ids: HashSet<String> = same_scope_ids.clone();
    if !explicit_supersedes_vec.is_empty() {
        let sup_limit_val = (MAX_IN_TX_REVALIDATION_CANDIDATES + 1) as i64;
        for chunk in explicit_supersedes_vec.chunks(200) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let limit_clause = if in_tx_bounded {
                format!(" LIMIT ?{}", chunk.len() + 2)
            } else {
                String::new()
            };
            let sql = format!(
                "SELECT id FROM memory_shards
                 WHERE store_key = ?1 AND status = 'active' AND id IN ({placeholders}){limit_clause}"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut params_vec: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 2);
            params_vec.push(&store_key);
            for sid in chunk {
                params_vec.push(sid);
            }
            if in_tx_bounded {
                params_vec.push(&sup_limit_val);
            }
            let rows = stmt.query_map(params_from_iter(params_vec), |r| r.get::<_, String>(0))?;
            for r in rows {
                all_ids.insert(r?);
                if in_tx_bounded && all_ids.len() > MAX_IN_TX_REVALIDATION_CANDIDATES {
                    return Ok(None);
                }
            }
        }
    }

    if all_ids.is_empty() {
        return Ok(Some(RelevantUpsertShards {
            same_scope: Vec::new(),
            mutation_shards: Vec::new(),
        }));
    }

    let mut id_vec: Vec<String> = all_ids.into_iter().collect();
    id_vec.sort();

    let mut raw_shards: Vec<(i64, MemoryShard)> = Vec::with_capacity(id_vec.len());
    for chunk in id_vec.chunks(200) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT rowid, id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                    evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at
             FROM memory_shards WHERE id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(chunk.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, u32>(12)?,
                r.get::<_, u32>(13)?,
                r.get::<_, Option<String>>(14)?,
                r.get::<_, f64>(15)?,
                r.get::<_, f64>(16)?,
            ))
        })?;
        for row in rows {
            let (
                rowid,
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
            raw_shards.push((
                rowid,
                MemoryShard {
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
                    evidence_meta: serde_json::from_str(&ev_meta_s)
                        .unwrap_or(Value::Object(Default::default())),
                    corroboration_count: corr_cnt,
                    version,
                    superseded_by,
                    created_at,
                    updated_at,
                    anchors: Vec::new(),
                    conflicts_with: Vec::new(),
                    supersedes_candidates: Vec::new(),
                    supersedes: Vec::new(),
                },
            ));
        }
    }

    raw_shards.sort_by(|(ra, a), (rb, b)| {
        a.created_at
            .total_cmp(&b.created_at)
            .then_with(|| ra.cmp(rb))
    });
    let mut mutation_shards: Vec<MemoryShard> = raw_shards.into_iter().map(|(_, s)| s).collect();
    let mut idx_by_id: HashMap<String, usize> = HashMap::with_capacity(mutation_shards.len());
    for (idx, s) in mutation_shards.iter().enumerate() {
        idx_by_id.insert(s.id.clone(), idx);
    }

    let mut hydrated_anchors = 0usize;
    for chunk in id_vec.chunks(200) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let anchor_limit_val =
            (MAX_IN_TX_REVALIDATION_ANCHORS.saturating_sub(hydrated_anchors) + 1) as i64;
        let anchor_limit_clause = if in_tx_bounded {
            format!(" LIMIT ?{}", chunk.len() + 1)
        } else {
            String::new()
        };
        let asql = format!(
            "SELECT anchor_id, shard_id, file_path, symbol_name, canonical_key,
                    signature_hash, fp_v1_legacy, fp_v2_ast, last_state
             FROM memory_anchors WHERE shard_id IN ({placeholders})
             ORDER BY shard_id, anchor_idx ASC{anchor_limit_clause}"
        );
        let mut astmt = conn.prepare(&asql)?;
        let mut aparams: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 1);
        for sid in chunk {
            aparams.push(sid);
        }
        if in_tx_bounded {
            aparams.push(&anchor_limit_val);
        }
        let arows = astmt.query_map(params_from_iter(aparams), |r| {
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
            hydrated_anchors += 1;
            if in_tx_bounded && hydrated_anchors > MAX_IN_TX_REVALIDATION_ANCHORS {
                return Ok(None);
            }
            if let Some(&idx) = idx_by_id.get(&sid) {
                let state = serde_json::from_str(&format!("\"{lstate}\""))
                    .unwrap_or(AnchorState::AnchorUnchanged);
                mutation_shards[idx].anchors.push(MemoryAnchor {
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

        if !in_tx_bounded {
            let lsql = format!(
                "SELECT src_shard_id, dst_shard_id, link_type
                 FROM memory_links WHERE src_shard_id IN ({placeholders})
                 ORDER BY src_shard_id ASC, dst_shard_id ASC, link_type ASC"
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
                        "conflicts_with" => mutation_shards[idx].conflicts_with.push(dst),
                        "supersedes_candidate" => mutation_shards[idx].supersedes_candidates.push(dst),
                        "superseded_by" => mutation_shards[idx].supersedes.push(dst),
                        _ => {}
                    }
                }
            }
        }
    }

    let same_scope: Vec<MemoryShard> = mutation_shards
        .iter()
        .filter(|s| same_scope_ids.contains(&s.id))
        .cloned()
        .collect();

    Ok(Some(RelevantUpsertShards {
        same_scope,
        mutation_shards,
    }))
}

/// Bounded link loader for the returned corroborated shard during in-tx revalidation.
/// Uses `LIMIT (max_links + 1)` and returns `Ok(false)` prior to any mutation if exceeded.
fn hydrate_shard_links_bounded(
    conn: &Connection,
    shard: &mut MemoryShard,
    max_links: usize,
) -> Result<bool, MemoryError> {
    shard.conflicts_with.clear();
    shard.supersedes_candidates.clear();
    shard.supersedes.clear();
    let limit_val = (max_links + 1) as i64;
    let mut stmt = conn.prepare(
        "SELECT dst_shard_id, link_type
         FROM memory_links
         WHERE src_shard_id = ?1
         ORDER BY dst_shard_id ASC, link_type ASC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![&shard.id, limit_val], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut seen = 0usize;
    for row in rows {
        let (dst, ltype) = row?;
        seen += 1;
        if seen > max_links {
            return Ok(false);
        }
        match ltype.as_str() {
            "conflicts_with" => shard.conflicts_with.push(dst),
            "supersedes_candidate" => shard.supersedes_candidates.push(dst),
            "superseded_by" => shard.supersedes.push(dst),
            _ => {}
        }
    }
    Ok(true)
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
                let se = priornoesis_storage::StorageError::map_sqlite(e, budget_ms);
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
    upsert_memory_shard_with_telemetry(storage, req, backend, resolver, None)
}

pub fn upsert_memory_shard_with_telemetry(
    storage: &StorageManager,
    req: &UpsertRequest,
    backend: Option<&dyn DecisionBackend>,
    resolver: &dyn AnchorResolver,
    telemetry_out: Option<&mut CasUpsertTelemetry>,
) -> Result<UpsertOutcome, MemoryError> {
    let mut telemetry = CasUpsertTelemetry::default();
    let res = upsert_memory_shard_inner(
        storage,
        req,
        backend,
        resolver,
        &mut telemetry,
        false,
        None,
    );
    if res.is_ok() {
        telemetry.jev_calls = res.as_ref().map(|o| o.jev_calls).unwrap_or(telemetry.jev_calls);
    }
    if let Some(slot) = telemetry_out {
        *slot = telemetry;
    }
    res
}

pub(crate) fn upsert_memory_shard_from_distill(
    storage: &StorageManager,
    req: &UpsertRequest,
    backend: Option<&dyn DecisionBackend>,
    resolver: &dyn AnchorResolver,
    distill_verified: bool,
    distill_prov: Option<&DistillReplayProvenance>,
) -> Result<UpsertOutcome, MemoryError> {
    let mut telemetry = CasUpsertTelemetry::default();
    upsert_memory_shard_inner(
        storage,
        req,
        backend,
        resolver,
        &mut telemetry,
        distill_verified,
        distill_prov,
    )
}

fn upsert_memory_shard_inner(
    storage: &StorageManager,
    req: &UpsertRequest,
    backend: Option<&dyn DecisionBackend>,
    resolver: &dyn AnchorResolver,
    telemetry: &mut CasUpsertTelemetry,
    allow_distill_prevetted_durability: bool,
    distill_prov: Option<&DistillReplayProvenance>,
) -> Result<UpsertOutcome, MemoryError> {
    // WP-MEM-01: Unified statement validation (12..=MAX_STATEMENT_CHARS, non-ephemeral, no NUL).
    let clean_stmt = normalize_and_validate_statement(&req.statement)?;

    let store_ctx = resolve_store_context(&req.repo_root);
    let (eff_root, built_anchors) = build_validated_anchors_with_resolver(
        &store_ctx.effective_code_root,
        &store_ctx.store_key,
        &req.anchors_raw,
        resolver,
    )?;
    for anc in &built_anchors {
        validate_anchor_durability_fields(
            &format!("anchor for '{}'", anc.file_path),
            anc.signature_hash.as_deref(),
            anc.canonical_key.as_deref(),
            anc.fp_v2_ast.as_deref(),
            resolver,
        )?;
    }

    validate_kind_anchor_requirement(req.kind, built_anchors.len())?;

    let eff_scope = req.scope.unwrap_or(if built_anchors.is_empty() {
        ShardScope::Repository
    } else {
        ShardScope::RevisionBound
    });

    let target_files: HashSet<String> = built_anchors.iter().map(|a| a.file_path.clone()).collect();
    let mut target_files_vec: Vec<String> = target_files.iter().cloned().collect();
    target_files_vec.sort();
    let mut explicit_supersedes_vec: Vec<String> = req.explicit_supersedes.clone();
    explicit_supersedes_vec.sort();
    explicit_supersedes_vec.dedup();
    let (mut trust, mut ev_meta) = classify_evidence(
        &eff_root,
        req.evidence.as_deref(),
        &target_files,
        req.owner_confirmed,
    );
    // WP-MEM-01: Caller `trust_override` may ONLY preserve/downgrade to Tentative, never escalate.
    if let Some(ov) = req.trust_override {
        if ov == TrustTier::Tentative {
            trust = TrustTier::Tentative;
        } else if let Some(obj) = ev_meta.as_object_mut() {
            obj.insert("trust_override_denied".to_string(), Value::Bool(true));
        }
    }

    let snap = git_snapshot(&eff_root, false);
    let source_commit = (!snap.head_full_sha.is_empty()).then_some(snap.head_full_sha);
    let recorded_branch = (!snap.branch.is_empty()).then_some(snap.branch);

    let incoming_ev_raw = req
        .evidence
        .as_deref()
        .unwrap_or("unspecified")
        .trim()
        .to_string();
    let incoming_prov_class = ev_meta
        .get("evidence_classification")
        .and_then(Value::as_str)
        .unwrap_or_else(|| trust.as_str())
        .to_string();
    let incoming_commit_for_obs = ev_meta
        .get("commit_oid")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| source_commit.clone());
    let incoming_obs_key = compute_observation_key(
        &incoming_ev_raw,
        incoming_commit_for_obs.as_deref(),
        &incoming_prov_class,
    );
    append_audit_observation_bounded(&mut ev_meta, &incoming_obs_key);
    let incoming_distill_replay: Option<(String, String)> = distill_prov.map(|prov| {
        let rk = compute_distill_replay_key(
            prov,
            &incoming_ev_raw,
            req.kind,
            &clean_stmt,
            eff_scope,
            &built_anchors,
        );
        append_distill_replay_key_bounded(&mut ev_meta, &store_ctx.store_key, &prov.capsule_digest, &rk);
        (prov.capsule_digest.clone(), rk)
    });

    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    // WP-MEM-01: Neither `owner_confirmed` nor public `skip_durability_gate` can skip JEV durability.
    let check_durability = !(allow_distill_prevetted_durability && req.skip_durability_gate);
    let mut prev_scope_inputs: Option<Vec<ShardDecisionInput>> = None;
    let mut prev_eval: Option<SemanticEvaluation> = None;
    let mut ancestry_cache: HashMap<String, bool> = HashMap::new();
    let mut initial_expected_rev: Option<i64> = None;

    for cas_attempt in 0..MAX_CAS_RETRIES {
        telemetry.cas_retries = cas_attempt as u32;

        // Phase A: Single read snapshot transaction (dropped BEFORE any JEV HTTP call!)
        let (expected_rev, loaded_relevant) = {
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
            let loaded = load_relevant_upsert_shards(
                &rtx,
                &store_ctx.store_key,
                &target_files_vec,
                &explicit_supersedes_vec,
                false,
            )?
            .expect("uncapped Phase-A load");
            drop(rtx);
            (rev, loaded)
        };
        if initial_expected_rev.is_none() {
            initial_expected_rev = Some(expected_rev);
            telemetry.initial_expected_rev = expected_rev;
        }

        let phase_a_inputs = build_scope_decision_inputs(&loaded_relevant.same_scope);

        let dup_eligible_ids: HashSet<String> = loaded_relevant
            .same_scope
            .iter()
            .filter(|s| {
                anchors_compatible_with_ancestry_cache(
                    s,
                    &built_anchors,
                    eff_scope,
                    &eff_root,
                    source_commit.as_deref(),
                    &mut ancestry_cache,
                )
            })
            .map(|s| s.id.clone())
            .collect();

        // Phase B: Lock-free JEV evaluation OUTSIDE any SQLite transaction; reuse if decision inputs unchanged!
        let eval = if prev_scope_inputs.as_ref() == Some(&phase_a_inputs) {
            prev_eval.clone().expect("prev_eval set when decision inputs match")
        } else {
            let fresh = evaluate_supersedes_and_duplicates(
                &clean_stmt,
                req.kind,
                &loaded_relevant.same_scope,
                &eff_root,
                backend,
                &dup_eligible_ids,
                check_durability,
            );
            telemetry.jev_calls += fresh.jev_calls;
            prev_scope_inputs = Some(phase_a_inputs.clone());
            prev_eval = Some(fresh.clone());
            fresh
        };

        if eval.rejected_non_durable {
            return Err(MemoryError::InvalidInput(
                "Statement rejected by JEV unified write gate (non-durable or ephemeral)."
                    .to_string(),
            ));
        }

        let mut base_ev_meta_final = ev_meta.clone();
        if let Some(obj) = base_ev_meta_final.as_object_mut() {
            obj.insert(
                "semantic_verified".to_string(),
                serde_json::Value::Bool(eval.semantic_verified),
            );
        }

        let mut base_sup_set: HashSet<String> = explicit_supersedes_vec.iter().cloned().collect();
        for sid in &eval.sup_ids {
            base_sup_set.insert(sid.clone());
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
                    let se = priornoesis_storage::StorageError::map_sqlite(e, budget_ms);
                    if se.is_busy() && busy_try + 1 < MAX_BUSY_RETRIES {
                        telemetry.busy_retries += 1;
                        let jitter = ((std::process::id() as u64)
                            .wrapping_add(busy_try as u64)
                            .wrapping_add(cas_attempt as u64))
                            % 9;
                        std::thread::sleep(std::time::Duration::from_millis(
                            (2u64 << busy_try.min(4)) + jitter,
                        ));
                        continue;
                    }
                    if se.is_busy() {
                        telemetry.busy_failed = true;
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

            let (
                active_eval,
                active_ev_meta_final,
                active_sup_set,
                active_mutation_shards,
                revalidated_in_tx,
            ) = if current_rev == expected_rev {
                (
                    eval.clone(),
                    base_ev_meta_final.clone(),
                    base_sup_set.clone(),
                    loaded_relevant.mutation_shards.clone(),
                    false,
                )
            } else {
                telemetry.revision_mismatches += 1;
                telemetry.revalidation_attempts += 1;

                let Some(fresh_relevant) = load_relevant_upsert_shards(
                    &tx,
                    &store_ctx.store_key,
                    &target_files_vec,
                    &explicit_supersedes_vec,
                    true,
                )?
                else {
                    telemetry.revalidation_fallback_candidate_cap += 1;
                    drop(tx);
                    cas_conflict = true;
                    break;
                };

                let fresh_inputs = build_scope_decision_inputs(&fresh_relevant.same_scope);
                if fresh_inputs == phase_a_inputs {
                    // Path 1: All decision inputs in same_scope are demonstrably identical;
                    // safely reuse Phase B evaluation against fresh authoritative rows.
                    telemetry.revalidation_reused_unchanged += 1;
                    (
                        eval.clone(),
                        base_ev_meta_final.clone(),
                        base_sup_set.clone(),
                        fresh_relevant.mutation_shards,
                        true,
                    )
                } else if backend.is_none() {
                    // Path 2: Bounded pure in-memory local reevaluation (zero backend/network/Git).
                    let Some(fresh_local_eval) = evaluate_local_only_in_tx(
                        &clean_stmt,
                        &fresh_relevant.same_scope,
                        &built_anchors,
                        eff_scope,
                        source_commit.as_deref(),
                        &ancestry_cache,
                    ) else {
                        telemetry.revalidation_fallback_uncached_ancestry += 1;
                        drop(tx);
                        cas_conflict = true;
                        break;
                    };
                    telemetry.revalidation_local_reevaluated += 1;

                    let mut fresh_ev_meta = ev_meta.clone();
                    if let Some(obj) = fresh_ev_meta.as_object_mut() {
                        obj.insert(
                            "semantic_verified".to_string(),
                            serde_json::Value::Bool(fresh_local_eval.semantic_verified),
                        );
                    }
                    let mut fresh_sup_set: HashSet<String> =
                        explicit_supersedes_vec.iter().cloned().collect();
                    for sid in &fresh_local_eval.sup_ids {
                        fresh_sup_set.insert(sid.clone());
                    }
                    (
                        fresh_local_eval,
                        fresh_ev_meta,
                        fresh_sup_set,
                        fresh_relevant.mutation_shards,
                        true,
                    )
                } else {
                    // Decision inputs changed and external backend evaluation is required:
                    // never invoke DecisionBackend inside BEGIN IMMEDIATE (ADR-005).
                    telemetry.revalidation_fallback_backend_changed += 1;
                    drop(tx);
                    cas_conflict = true;
                    break;
                }
            };

            // WP-MEM-02 / L5-FINAL-06: Strict duplicate idempotence + bounded audit-observation append.
            if let Some(ref dup_id) = active_eval.dup_id {
                if active_sup_set.is_empty() && !active_eval.conflict_ids.contains(dup_id) {
                    if let Some(mut existing) = active_mutation_shards
                        .iter()
                        .find(|s| &s.id == dup_id && s.status == ShardStatus::Active)
                        .cloned()
                    {
                        if revalidated_in_tx
                            && !hydrate_shard_links_bounded(
                                &tx,
                                &mut existing,
                                MAX_IN_TX_REVALIDATION_LINKS,
                            )?
                        {
                            telemetry.revalidation_fallback_candidate_cap += 1;
                            drop(tx);
                            cas_conflict = true;
                            break;
                        }
                        // Mutate `evidence_meta_json` ONLY when a novel observation arrives
                        // (frozen at MAX_EVIDENCE_OBSERVATIONS = 16 without eviction); preserve
                        // corroboration_count, updated_at, version, trust, and evidence_raw unchanged.
                        let obs_mutated =
                            append_audit_observation_bounded(&mut existing.evidence_meta, &incoming_obs_key);
                        let replay_mutated = incoming_distill_replay
                            .as_ref()
                            .is_some_and(|(cap_d, rk)| {
                                append_distill_replay_key_bounded(
                                    &mut existing.evidence_meta,
                                    &store_ctx.store_key,
                                    cap_d,
                                    rk,
                                )
                            });
                        let meta_mutated = obs_mutated || replay_mutated;
                        if meta_mutated {
                            let ev_meta_s = serde_json::to_string(&existing.evidence_meta)?;
                            tx.execute(
                                "UPDATE memory_shards SET evidence_meta_json = ?2 WHERE id = ?1",
                                params![&existing.id, ev_meta_s],
                            )?;
                            bump_revision(&tx, &store_ctx.store_key, now)?;
                            tx.commit()?;
                            telemetry.committed_rev = Some(current_rev + 1);
                        } else {
                            drop(tx);
                            telemetry.committed_rev = Some(current_rev);
                        }
                        telemetry.snapshot_age_at_commit =
                            Some(current_rev - telemetry.initial_expected_rev);
                        committed_outcome = Some(UpsertOutcome {
                            ok: true,
                            action: "duplicate_idempotent".to_string(),
                            shard: existing,
                            superseded_ids: Vec::new(),
                            supersedes_candidates: Vec::new(),
                            conflicts_with: Vec::new(),
                            store_key: store_ctx.store_key.clone(),
                            code_root: eff_root.to_string_lossy().into_owned(),
                            cas_retries: cas_attempt as u32,
                            jev_calls: telemetry.jev_calls,
                            forgotten_replay_history_truncated: false,
                        });
                        break;
                    }
                }
            }

            let mut any_forgotten_replay_history_truncated = false;
            if let Some((_, ref replay_key)) = incoming_distill_replay {
                let (forgotten_opt, hist_trunc) = find_forgotten_distill_replay_in_tx(
                    &tx,
                    &store_ctx.store_key,
                    req.kind,
                    replay_key,
                )?;
                any_forgotten_replay_history_truncated = hist_trunc;
                if let Some(forgotten_match) = forgotten_opt {
                    drop(tx);
                    telemetry.committed_rev = Some(current_rev);
                    telemetry.snapshot_age_at_commit =
                        Some(current_rev - telemetry.initial_expected_rev);
                    committed_outcome = Some(UpsertOutcome {
                        ok: true,
                        action: "skipped_forgotten_replay".to_string(),
                        shard: forgotten_match,
                        superseded_ids: Vec::new(),
                        supersedes_candidates: Vec::new(),
                        conflicts_with: Vec::new(),
                        store_key: store_ctx.store_key.clone(),
                        code_root: eff_root.to_string_lossy().into_owned(),
                        cas_retries: cas_attempt as u32,
                        jev_calls: telemetry.jev_calls,
                        forgotten_replay_history_truncated: false,
                    });
                    break;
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
            let mut conflicts_with = active_eval.conflict_ids.clone();
            let mut deferred_conflict_links: Vec<(String, String)> = Vec::new();
            let incoming_has_verified_owner = trust == TrustTier::OwnerConfirmed
                && active_ev_meta_final
                    .get("verified_owner_provenance")
                    .and_then(Value::as_bool)
                    == Some(true);

            for s in &active_mutation_shards {
                if s.status != ShardStatus::Active {
                    continue;
                }
                if conflicts_with.contains(&s.id) {
                    deferred_conflict_links.push((s.id.clone(), new_id.clone()));
                    deferred_conflict_links.push((new_id.clone(), s.id.clone()));
                }
                if !active_sup_set.contains(&s.id) {
                    continue;
                }
                // R2-20 & L5/MEMORY-02A Legacy Protection: Do not allow unverified legacy OWNER_CONFIRMED /
                // REFERENCE_CONFIRMED rows to assert priority over incoming writes, while preserving
                // mutation/supersession protection for legacy EVIDENCE_VERIFIED rows carrying evidence.
                let s_eff_rank = if has_legacy_protected_authority(s) {
                    s.trust.authority_rank()
                } else {
                    TrustTier::Tentative.authority_rank()
                };
                if trust.authority_rank() < s_eff_rank {
                    if !conflicts_with.contains(&s.id) {
                        conflicts_with.push(s.id.clone());
                    }
                    deferred_conflict_links.push((s.id.clone(), new_id.clone()));
                    deferred_conflict_links.push((new_id.clone(), s.id.clone()));
                    continue;
                }
                // R03 & WP-MEM-01: Conflict without verified owner authority keeps BOTH active
                if conflicts_with.contains(&s.id) && !incoming_has_verified_owner {
                    deferred_conflict_links.push((s.id.clone(), new_id.clone()));
                    deferred_conflict_links.push((new_id.clone(), s.id.clone()));
                    continue;
                }
                // H07: Only globally supersede when BOTH are repository-wide
                if eff_scope == ShardScope::Repository && s.scope == ShardScope::Repository {
                    if conflicts_with.contains(&s.id) && incoming_has_verified_owner {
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
            let ev_meta_s = serde_json::to_string(&active_ev_meta_final)?;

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
            telemetry.committed_rev = Some(current_rev + 1);
            telemetry.snapshot_age_at_commit = Some(current_rev - telemetry.initial_expected_rev);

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
                evidence_meta: active_ev_meta_final,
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
                jev_calls: telemetry.jev_calls,
                forgotten_replay_history_truncated: any_forgotten_replay_history_truncated,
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
        telemetry.exhausted = true;
        return Err(MemoryError::CasConflictExhausted);
    }

    telemetry.exhausted = true;
    Err(MemoryError::CasConflictExhausted)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedReadOnlyMemoryBudgets {
    pub max_candidate_files: usize,
    pub max_candidate_path_bytes: usize,
    pub max_sql_shard_rows: usize,
    pub max_statement_bytes: usize,
    pub max_evidence_raw_bytes: usize,
    pub max_evidence_meta_bytes: usize,
    pub max_identity_field_bytes: usize,
    pub max_anchor_field_bytes: usize,
    pub max_anchors_per_shard: usize,
    pub max_total_anchors_loaded: usize,
    pub max_links_per_shard: usize,
    pub max_total_links_loaded: usize,
    pub max_conflict_partners_per_shard: usize,
    pub max_intermediate_memory_retained_bytes: usize,
    pub sqlite_query_work_timeout_ms: u64,
}

impl Default for BoundedReadOnlyMemoryBudgets {
    fn default() -> Self {
        Self {
            max_candidate_files: 32,
            max_candidate_path_bytes: 8_192,
            max_sql_shard_rows: 64,
            max_statement_bytes: 1_024,
            max_evidence_raw_bytes: 1_024,
            max_evidence_meta_bytes: 4_096,
            max_identity_field_bytes: 256,
            max_anchor_field_bytes: 1_024,
            max_anchors_per_shard: 8,
            max_total_anchors_loaded: 192,
            max_links_per_shard: 16,
            max_total_links_loaded: 256,
            max_conflict_partners_per_shard: 4,
            max_intermediate_memory_retained_bytes: 262_144,
            sqlite_query_work_timeout_ms: 250,
        }
    }
}

#[derive(Debug, Error)]
pub enum BoundedReadOnlyLoadError {
    #[error("invalid read-only memory budget '{field}': actual={actual} not in [{min}, {max}]")]
    InvalidBudget {
        field: &'static str,
        actual: usize,
        min: usize,
        max: usize,
    },
    #[error("SQLite query work budget exceeded")]
    QueryWorkBudgetExceeded,
    #[error("SQLite busy timeout exceeded: {0}")]
    BusyTimeout(String),
    #[error("intermediate memory retained byte budget exceeded: actual={actual} > limit={limit}")]
    IntermediateByteBudgetExceeded { actual: usize, limit: usize },
    #[error("SQLite error during bounded read-only load: {0}")]
    Sqlite(rusqlite::Error),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

impl BoundedReadOnlyMemoryBudgets {
    pub fn validate(&self) -> Result<(), BoundedReadOnlyLoadError> {
        let checks = [
            ("max_candidate_files", self.max_candidate_files, 1, 128),
            ("max_candidate_path_bytes", self.max_candidate_path_bytes, 64, 32_768),
            ("max_sql_shard_rows", self.max_sql_shard_rows, 1, 256),
            ("max_statement_bytes", self.max_statement_bytes, 64, 4_096),
            ("max_evidence_raw_bytes", self.max_evidence_raw_bytes, 64, 4_096),
            ("max_evidence_meta_bytes", self.max_evidence_meta_bytes, 128, 16_384),
            ("max_identity_field_bytes", self.max_identity_field_bytes, 32, 1_024),
            ("max_anchor_field_bytes", self.max_anchor_field_bytes, 64, 4_096),
            ("max_anchors_per_shard", self.max_anchors_per_shard, 1, 32),
            ("max_total_anchors_loaded", self.max_total_anchors_loaded, 1, 768),
            ("max_links_per_shard", self.max_links_per_shard, 0, 64),
            ("max_total_links_loaded", self.max_total_links_loaded, 0, 1_024),
            ("max_conflict_partners_per_shard", self.max_conflict_partners_per_shard, 0, 8),
            (
                "max_intermediate_memory_retained_bytes",
                self.max_intermediate_memory_retained_bytes,
                1_024,
                1_048_576,
            ),
            (
                "sqlite_query_work_timeout_ms",
                self.sqlite_query_work_timeout_ms as usize,
                10,
                2_000,
            ),
        ];
        for (field, actual, min, max) in checks {
            if actual < min || actual > max {
                return Err(BoundedReadOnlyLoadError::InvalidBudget {
                    field,
                    actual,
                    min,
                    max,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedMemoryLink {
    pub src_shard_id: String,
    pub dst_shard_id: String,
    pub link_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictPartnerSummary {
    pub partner_id: String,
    pub kind_raw: String,
    pub trust_raw: String,
    pub status_raw: String,
    pub statement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedShardRaw {
    pub shard: MemoryShard,
    pub kind_raw: String,
    pub scope_raw: String,
    pub trust_raw: String,
    pub status_raw: String,
    pub evidence_meta_json: String,
    pub evidence_meta_parse_error: bool,
    pub links: Vec<LoadedMemoryLink>,
    pub conflict_partner_summaries: Vec<ConflictPartnerSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedMemoryLoadDiagnostics {
    pub candidates_truncated_pre_query: bool,
    pub shard_rows_truncated: bool,
    pub relevant_rows_skipped_by_byte_or_malformed_filter: bool,
    pub per_shard_anchors_truncated: bool,
    pub total_anchors_truncated: bool,
    pub relevant_anchors_skipped_by_byte_or_malformed_filter: bool,
    pub per_shard_links_truncated: bool,
    pub total_links_truncated: bool,
    pub relevant_links_skipped_by_byte_or_malformed_filter: bool,
    pub conflict_partners_truncated: bool,
    pub truncated_by_budget_or_malformed: bool,
    pub intermediate_bytes_used: usize,
}

/// Explicit read-only observation of a repository namespace's `memory_store_revisions` state.
/// Distinct from guessing `0` when the revision row or database is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MemoryRevisionObservation {
    StoreAbsent,
    RevisionRowAbsent {
        #[serde(default)]
        namespace_has_shards: bool,
    },
    Present {
        revision: i64,
    },
    Unestablished,
}

impl MemoryRevisionObservation {
    pub fn unestablished() -> Self {
        Self::Unestablished
    }
}

pub const MAX_FRESHNESS_DIGEST_SHARDS: usize = 4_096;
pub const MAX_FRESHNESS_DIGEST_ANCHORS: usize = 16_384;
pub const MAX_FRESHNESS_DIGEST_LINKS: usize = 16_384;
pub const MAX_FRESHNESS_DIGEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_FRESHNESS_ID_FIELD_BYTES: usize = 1_024;
pub const MAX_FRESHNESS_STATEMENT_BYTES: usize = 16_384;
pub const MAX_FRESHNESS_EVIDENCE_RAW_BYTES: usize = 16_384;
pub const MAX_FRESHNESS_EVIDENCE_META_BYTES: usize = 65_536;
pub const MAX_FRESHNESS_ANCHOR_FIELD_BYTES: usize = 16_384;
pub const MEMORY_STATE_FINGERPRINT_PREFIX: &str = "nsfp-v1:";

/// Work and bounded-materialization instrumentation for `nsfp-v1:` snapshot fingerprint checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessFingerprintWorkStats {
    pub fingerprint_passes_started: usize,
    pub precheck_rows_inspected: usize,
    pub precheck_rejected: bool,
    pub payload_rows_fetched: usize,
    pub payload_text_bytes_loaded: usize,
}

thread_local! {
    static THREAD_FINGERPRINT_WORK_STATS: RefCell<FreshnessFingerprintWorkStats> =
        RefCell::new(FreshnessFingerprintWorkStats::default());
    static THREAD_FINGERPRINT_PRECHECK_REJECTIONS: RefCell<usize> = const { RefCell::new(0) };
}

pub fn reset_thread_fingerprint_work_stats() {
    THREAD_FINGERPRINT_WORK_STATS.with(|cell| {
        *cell.borrow_mut() = FreshnessFingerprintWorkStats::default();
    });
    THREAD_FINGERPRINT_PRECHECK_REJECTIONS.with(|cell| {
        *cell.borrow_mut() = 0;
    });
}

pub fn read_thread_fingerprint_work_stats() -> FreshnessFingerprintWorkStats {
    THREAD_FINGERPRINT_WORK_STATS.with(|cell| *cell.borrow())
}

fn read_thread_fingerprint_rejection_count() -> usize {
    THREAD_FINGERPRINT_PRECHECK_REJECTIONS.with(|cell| *cell.borrow())
}

fn record_thread_fingerprint_work(stats: &FreshnessFingerprintWorkStats) {
    THREAD_FINGERPRINT_WORK_STATS.with(|cell| {
        let mut s = cell.borrow_mut();
        s.fingerprint_passes_started = s
            .fingerprint_passes_started
            .saturating_add(stats.fingerprint_passes_started);
        s.precheck_rows_inspected = s
            .precheck_rows_inspected
            .saturating_add(stats.precheck_rows_inspected);
        s.precheck_rejected |= stats.precheck_rejected;
        s.payload_rows_fetched = s
            .payload_rows_fetched
            .saturating_add(stats.payload_rows_fetched);
        s.payload_text_bytes_loaded = s
            .payload_text_bytes_loaded
            .saturating_add(stats.payload_text_bytes_loaded);
    });
    if stats.precheck_rejected {
        THREAD_FINGERPRINT_PRECHECK_REJECTIONS.with(|cell| {
            let mut cnt = cell.borrow_mut();
            *cnt = cnt.saturating_add(1);
        });
    }
}

/// Bounded snapshot-consistent Memory freshness observation binding both integer revision
/// and cryptographic namespace state fingerprint (`nsfp-v1:<64 hex>`) across database generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryFreshnessObservation {
    pub revision: MemoryRevisionObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_fingerprint: Option<String>,
}

/// Result of a strictly read-only namespace freshness lookup (`locate` / `locate expand`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryFreshnessReadResult {
    Observed(MemoryFreshnessObservation),
    Unavailable {
        reason: ReadOnlyUnavailableReason,
        detail: String,
    },
    Error(String),
}

/// Result of a strictly read-only namespace revision lookup (`locate expand` freshness).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryRevisionReadResult {
    Observed(MemoryRevisionObservation),
    Unavailable {
        reason: ReadOnlyUnavailableReason,
        detail: String,
    },
    Error(String),
}

struct ReadTxGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> ReadTxGuard<'a> {
    fn begin_if_autocommit(
        conn: &'a Connection,
        guard: &SqliteQueryWorkGuard,
    ) -> Result<Self, BoundedReadOnlyLoadError> {
        if conn.is_autocommit() {
            check_guard(guard)?;
            conn.execute_batch("BEGIN DEFERRED;")
                .map_err(map_ro_sqlite_err)?;
            Ok(Self { conn, active: true })
        } else {
            Ok(Self {
                conn,
                active: false,
            })
        }
    }
}

impl Drop for ReadTxGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

fn feed_framed_bytes(
    hasher: &mut blake3::Hasher,
    used: &mut usize,
    bytes: &[u8],
) -> Result<(), ()> {
    let add = 8usize.saturating_add(bytes.len());
    let next = used.checked_add(add).ok_or(())?;
    if next > MAX_FRESHNESS_DIGEST_BYTES {
        return Err(());
    }
    *used = next;
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    Ok(())
}

fn feed_framed_tag(hasher: &mut blake3::Hasher, used: &mut usize, tag: u8) -> Result<(), ()> {
    let next = used.checked_add(1).ok_or(())?;
    if next > MAX_FRESHNESS_DIGEST_BYTES {
        return Err(());
    }
    *used = next;
    hasher.update(&[tag]);
    Ok(())
}

fn feed_valref_req_text(
    hasher: &mut blake3::Hasher,
    used: &mut usize,
    text_bytes_loaded: &mut usize,
    val: ValueRef<'_>,
) -> Result<(), ()> {
    match val {
        ValueRef::Text(bytes) if !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() => {
            *text_bytes_loaded = text_bytes_loaded.saturating_add(bytes.len());
            feed_framed_tag(hasher, used, 1)?;
            feed_framed_bytes(hasher, used, bytes)
        }
        _ => Err(()),
    }
}

fn feed_valref_opt_text(
    hasher: &mut blake3::Hasher,
    used: &mut usize,
    text_bytes_loaded: &mut usize,
    val: ValueRef<'_>,
) -> Result<(), ()> {
    match val {
        ValueRef::Null => feed_framed_tag(hasher, used, 0),
        ValueRef::Text(bytes) if !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() => {
            *text_bytes_loaded = text_bytes_loaded.saturating_add(bytes.len());
            feed_framed_tag(hasher, used, 1)?;
            feed_framed_bytes(hasher, used, bytes)
        }
        _ => Err(()),
    }
}

fn feed_valref_int(
    hasher: &mut blake3::Hasher,
    used: &mut usize,
    val: ValueRef<'_>,
) -> Result<(), ()> {
    match val {
        ValueRef::Integer(n) => {
            feed_framed_tag(hasher, used, 2)?;
            feed_framed_bytes(hasher, used, &n.to_le_bytes())
        }
        _ => Err(()),
    }
}

fn feed_valref_float_bits(
    hasher: &mut blake3::Hasher,
    used: &mut usize,
    val: ValueRef<'_>,
) -> Result<(), ()> {
    let f = match val {
        ValueRef::Real(v) if v.is_finite() => v,
        ValueRef::Integer(n) => n as f64,
        _ => return Err(()),
    };
    let norm = if f == 0.0 { 0.0 } else { f };
    feed_framed_tag(hasher, used, 3)?;
    feed_framed_bytes(hasher, used, &norm.to_bits().to_le_bytes())
}

fn canonical_f64_bits_from_sql(val: &SqlValue) -> Option<u64> {
    let f = match val {
        SqlValue::Real(v) if v.is_finite() => *v,
        SqlValue::Integer(n) => *n as f64,
        _ => return None,
    };
    let norm = if f == 0.0 { 0.0 } else { f };
    Some(norm.to_bits())
}

fn precheck_req_len_expr(col: &str, cap_param: usize) -> String {
    format!(
        "CASE WHEN typeof({col}) = 'text' AND LENGTH(CAST({col} AS BLOB)) <= ?{cap_param} \
         AND INSTR(CAST({col} AS BLOB), X'00') = 0 THEN LENGTH(CAST({col} AS BLOB)) ELSE -1 END"
    )
}

fn precheck_opt_len_expr(col: &str, cap_param: usize) -> String {
    format!(
        "CASE WHEN {col} IS NULL THEN -2 WHEN typeof({col}) = 'text' \
         AND LENGTH(CAST({col} AS BLOB)) <= ?{cap_param} \
         AND INSTR(CAST({col} AS BLOB), X'00') = 0 THEN LENGTH(CAST({col} AS BLOB)) ELSE -1 END"
    )
}

fn charge_precheck_bytes(used: &mut usize, add: usize) -> bool {
    let Some(next) = used.checked_add(add) else {
        return false;
    };
    if next > MAX_FRESHNESS_DIGEST_BYTES {
        return false;
    }
    *used = next;
    true
}

fn charge_precheck_req_text(used: &mut usize, len_or_err: i64, max_cap: usize) -> bool {
    if len_or_err < 0 || (len_or_err as usize) > max_cap {
        return false;
    }
    charge_precheck_bytes(used, 9 + (len_or_err as usize))
}

fn charge_precheck_opt_text(used: &mut usize, len_or_err: i64, max_cap: usize) -> bool {
    if len_or_err == -2 {
        return charge_precheck_bytes(used, 1);
    }
    if len_or_err < 0 || (len_or_err as usize) > max_cap {
        return false;
    }
    charge_precheck_bytes(used, 9 + (len_or_err as usize))
}

fn valref_is_finite_float(val: ValueRef<'_>) -> bool {
    match val {
        ValueRef::Real(v) => v.is_finite(),
        ValueRef::Integer(_) => true,
        _ => false,
    }
}

fn compute_namespace_state_fingerprint_in_tx(
    conn: &Connection,
    guard: &SqliteQueryWorkGuard,
    store_key: &str,
    revision: i64,
    rev_updated_at_bits: u64,
) -> Result<Option<String>, BoundedReadOnlyLoadError> {
    let mut stats = FreshnessFingerprintWorkStats {
        fingerprint_passes_started: 1,
        ..Default::default()
    };

    // Pass 1: Zero-payload SQL scalar pre-check (validates field caps, NULs, scalar types,
    // row counts, and 8 MiB aggregate framed budget BEFORE streaming variable-length payloads).
    let mut precheck_used: usize = 0;
    if !charge_precheck_bytes(&mut precheck_used, 8 + 22)
        || !charge_precheck_bytes(&mut precheck_used, 8 + store_key.len())
        || !charge_precheck_bytes(&mut precheck_used, 8 + 8)
        || !charge_precheck_bytes(&mut precheck_used, 8 + 8)
        || !charge_precheck_bytes(&mut precheck_used, 8 + 8)
    {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    check_guard(guard)?;
    let has_schema_mig: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
            [],
            |r| r.get(0),
        )
        .map_err(map_ro_sqlite_err)?;
    if has_schema_mig == 1 {
        check_guard(guard)?;
        let mut sm_pre_stmt = conn
            .prepare("SELECT typeof(version), version, applied_at FROM schema_migrations ORDER BY version ASC LIMIT 65")
            .map_err(map_ro_sqlite_err)?;
        check_guard(guard)?;
        let mut sm_rows = sm_pre_stmt.query([]).map_err(map_ro_sqlite_err)?;
        let mut sm_cnt = 0usize;
        while let Some(r) = sm_rows.next().map_err(map_ro_sqlite_err)? {
            check_guard(guard)?;
            sm_cnt += 1;
            if sm_cnt > 64
                || r.get::<_, String>(0).map_err(map_ro_sqlite_err)? != "integer"
                || !valref_is_finite_float(r.get_ref(2).map_err(map_ro_sqlite_err)?)
                || !charge_precheck_bytes(&mut precheck_used, 34)
            {
                stats.precheck_rejected = true;
                record_thread_fingerprint_work(&stats);
                return Ok(None);
            }
            stats.precheck_rows_inspected += 1;
        }
        if !charge_precheck_bytes(&mut precheck_used, 16) {
            stats.precheck_rejected = true;
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }

    // Pass 1 Section 1: SHARDS metadata lengths only (no String allocation)
    check_guard(guard)?;
    if !charge_precheck_bytes(&mut precheck_used, 8 + b"SHARDS".len()) {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }
    let shard_limit = (MAX_FRESHNESS_DIGEST_SHARDS + 1) as i64;
    let shard_pre_sql = format!(
        "SELECT {id}, {kind}, {stmt}, {scope}, {trust}, {status}, {sc}, {rb}, {evr}, {evm}, \
         CASE WHEN typeof(corroboration_count) = 'integer' THEN 1 ELSE 0 END, \
         CASE WHEN typeof(version) = 'integer' THEN 1 ELSE 0 END, \
         {sup}, created_at, updated_at \
         FROM memory_shards WHERE store_key = ?1 ORDER BY id ASC LIMIT ?2",
        id = precheck_req_len_expr("id", 3),
        kind = precheck_req_len_expr("kind", 3),
        stmt = precheck_req_len_expr("statement", 4),
        scope = precheck_req_len_expr("scope", 3),
        trust = precheck_req_len_expr("trust", 3),
        status = precheck_req_len_expr("status", 3),
        sc = precheck_opt_len_expr("source_commit", 3),
        rb = precheck_opt_len_expr("recorded_branch", 3),
        evr = precheck_opt_len_expr("evidence_raw", 5),
        evm = precheck_req_len_expr("evidence_meta_json", 6),
        sup = precheck_opt_len_expr("superseded_by", 3),
    );
    let mut sh_pre_stmt = conn.prepare(&shard_pre_sql).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut sh_pre_rows = sh_pre_stmt
        .query(params![
            store_key,
            shard_limit,
            MAX_FRESHNESS_ID_FIELD_BYTES as i64,
            MAX_FRESHNESS_STATEMENT_BYTES as i64,
            MAX_FRESHNESS_EVIDENCE_RAW_BYTES as i64,
            MAX_FRESHNESS_EVIDENCE_META_BYTES as i64,
        ])
        .map_err(map_ro_sqlite_err)?;
    let mut sh_pre_cnt = 0usize;
    while let Some(r) = sh_pre_rows.next().map_err(map_ro_sqlite_err)? {
        if sh_pre_cnt % 64 == 0 {
            check_guard(guard)?;
        }
        sh_pre_cnt += 1;
        stats.precheck_rows_inspected += 1;
        let ok = sh_pre_cnt <= MAX_FRESHNESS_DIGEST_SHARDS
            && charge_precheck_req_text(&mut precheck_used, r.get(0).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(1).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(2).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_STATEMENT_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(3).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(4).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(5).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(6).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(7).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(8).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_EVIDENCE_RAW_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(9).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_EVIDENCE_META_BYTES)
            && r.get::<_, i64>(10).map_err(map_ro_sqlite_err)? == 1
            && charge_precheck_bytes(&mut precheck_used, 17)
            && r.get::<_, i64>(11).map_err(map_ro_sqlite_err)? == 1
            && charge_precheck_bytes(&mut precheck_used, 17)
            && charge_precheck_opt_text(&mut precheck_used, r.get(12).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && valref_is_finite_float(r.get_ref(13).map_err(map_ro_sqlite_err)?)
            && charge_precheck_bytes(&mut precheck_used, 17)
            && valref_is_finite_float(r.get_ref(14).map_err(map_ro_sqlite_err)?)
            && charge_precheck_bytes(&mut precheck_used, 17);
        if !ok {
            stats.precheck_rejected = true;
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }
    drop(sh_pre_rows);
    drop(sh_pre_stmt);
    if !charge_precheck_bytes(&mut precheck_used, 16) {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    // Pass 1 Section 2: ANCHORS metadata lengths only
    check_guard(guard)?;
    if !charge_precheck_bytes(&mut precheck_used, 8 + b"ANCHORS".len()) {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }
    let anc_limit = (MAX_FRESHNESS_DIGEST_ANCHORS + 1) as i64;
    let anc_pre_sql = format!(
        "SELECT {sid}, CASE WHEN typeof(ma.anchor_idx) = 'integer' THEN 1 ELSE 0 END, \
         {aid}, {fp}, {sym}, {ck}, {sig}, {fp1}, {fp2}, {ls} \
         FROM memory_anchors ma JOIN memory_shards ms ON ms.id = ma.shard_id \
         WHERE ms.store_key = ?1 ORDER BY ma.shard_id ASC, ma.anchor_idx ASC, ma.anchor_id ASC LIMIT ?2",
        sid = precheck_req_len_expr("ma.shard_id", 3),
        aid = precheck_req_len_expr("ma.anchor_id", 3),
        fp = precheck_req_len_expr("ma.file_path", 4),
        sym = precheck_opt_len_expr("ma.symbol_name", 4),
        ck = precheck_opt_len_expr("ma.canonical_key", 4),
        sig = precheck_opt_len_expr("ma.signature_hash", 4),
        fp1 = precheck_opt_len_expr("ma.fp_v1_legacy", 4),
        fp2 = precheck_opt_len_expr("ma.fp_v2_ast", 4),
        ls = precheck_req_len_expr("ma.last_state", 3),
    );
    let mut anc_pre_stmt = conn.prepare(&anc_pre_sql).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut anc_pre_rows = anc_pre_stmt
        .query(params![
            store_key,
            anc_limit,
            MAX_FRESHNESS_ID_FIELD_BYTES as i64,
            MAX_FRESHNESS_ANCHOR_FIELD_BYTES as i64,
        ])
        .map_err(map_ro_sqlite_err)?;
    let mut anc_pre_cnt = 0usize;
    while let Some(r) = anc_pre_rows.next().map_err(map_ro_sqlite_err)? {
        if anc_pre_cnt % 64 == 0 {
            check_guard(guard)?;
        }
        anc_pre_cnt += 1;
        stats.precheck_rows_inspected += 1;
        let ok = anc_pre_cnt <= MAX_FRESHNESS_DIGEST_ANCHORS
            && charge_precheck_req_text(&mut precheck_used, r.get(0).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && r.get::<_, i64>(1).map_err(map_ro_sqlite_err)? == 1
            && charge_precheck_bytes(&mut precheck_used, 17)
            && charge_precheck_req_text(&mut precheck_used, r.get(2).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(3).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ANCHOR_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(4).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ANCHOR_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(5).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ANCHOR_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(6).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ANCHOR_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(7).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ANCHOR_FIELD_BYTES)
            && charge_precheck_opt_text(&mut precheck_used, r.get(8).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ANCHOR_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(9).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES);
        if !ok {
            stats.precheck_rejected = true;
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }
    drop(anc_pre_rows);
    drop(anc_pre_stmt);
    if !charge_precheck_bytes(&mut precheck_used, 16) {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    // Pass 1 Section 3: LINKS metadata lengths only
    check_guard(guard)?;
    if !charge_precheck_bytes(&mut precheck_used, 8 + b"LINKS".len()) {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }
    let lnk_limit = (MAX_FRESHNESS_DIGEST_LINKS + 1) as i64;
    let lnk_pre_sql = format!(
        "SELECT {src}, {dst}, {lt} \
         FROM memory_links ml JOIN memory_shards ms ON ms.id = ml.src_shard_id \
         WHERE ms.store_key = ?1 ORDER BY ml.src_shard_id ASC, ml.dst_shard_id ASC, ml.link_type ASC LIMIT ?2",
        src = precheck_req_len_expr("ml.src_shard_id", 3),
        dst = precheck_req_len_expr("ml.dst_shard_id", 3),
        lt = precheck_req_len_expr("ml.link_type", 3),
    );
    let mut lnk_pre_stmt = conn.prepare(&lnk_pre_sql).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut lnk_pre_rows = lnk_pre_stmt
        .query(params![store_key, lnk_limit, MAX_FRESHNESS_ID_FIELD_BYTES as i64])
        .map_err(map_ro_sqlite_err)?;
    let mut lnk_pre_cnt = 0usize;
    while let Some(r) = lnk_pre_rows.next().map_err(map_ro_sqlite_err)? {
        if lnk_pre_cnt % 64 == 0 {
            check_guard(guard)?;
        }
        lnk_pre_cnt += 1;
        stats.precheck_rows_inspected += 1;
        let ok = lnk_pre_cnt <= MAX_FRESHNESS_DIGEST_LINKS
            && charge_precheck_req_text(&mut precheck_used, r.get(0).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(1).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES)
            && charge_precheck_req_text(&mut precheck_used, r.get(2).map_err(map_ro_sqlite_err)?, MAX_FRESHNESS_ID_FIELD_BYTES);
        if !ok {
            stats.precheck_rejected = true;
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }
    drop(lnk_pre_rows);
    drop(lnk_pre_stmt);
    if !charge_precheck_bytes(&mut precheck_used, 16) {
        stats.precheck_rejected = true;
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    // Pass 2: Zero-copy ValueRef<'_> streaming into BLAKE3 hasher inside the same MVCC read tx
    let mut hasher = blake3::Hasher::new();
    let mut used: usize = 0;

    if feed_framed_bytes(&mut hasher, &mut used, b"jev_mem_ns_snapshot_v1").is_err()
        || feed_framed_bytes(&mut hasher, &mut used, store_key.as_bytes()).is_err()
        || feed_framed_bytes(&mut hasher, &mut used, &revision.to_le_bytes()).is_err()
        || feed_framed_bytes(&mut hasher, &mut used, &rev_updated_at_bits.to_le_bytes()).is_err()
        || feed_framed_bytes(&mut hasher, &mut used, &has_schema_mig.to_le_bytes()).is_err()
    {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    if has_schema_mig == 1 {
        check_guard(guard)?;
        let mut sm_stmt = conn
            .prepare("SELECT version, applied_at FROM schema_migrations ORDER BY version ASC LIMIT 65")
            .map_err(map_ro_sqlite_err)?;
        check_guard(guard)?;
        let mut sm_rows = sm_stmt.query([]).map_err(map_ro_sqlite_err)?;
        let mut sm_cnt = 0usize;
        while let Some(r) = sm_rows.next().map_err(map_ro_sqlite_err)? {
            check_guard(guard)?;
            sm_cnt += 1;
            stats.payload_rows_fetched += 1;
            if sm_cnt > 64
                || feed_valref_int(&mut hasher, &mut used, r.get_ref(0).map_err(map_ro_sqlite_err)?).is_err()
                || feed_valref_float_bits(&mut hasher, &mut used, r.get_ref(1).map_err(map_ro_sqlite_err)?).is_err()
            {
                record_thread_fingerprint_work(&stats);
                return Ok(None);
            }
        }
        if feed_framed_bytes(&mut hasher, &mut used, &(sm_cnt as u64).to_le_bytes()).is_err() {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }

    // Section 1: Namespace shards ordered deterministically by primary key `id`
    check_guard(guard)?;
    if feed_framed_bytes(&mut hasher, &mut used, b"SHARDS").is_err() {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }
    let mut sh_stmt = conn
        .prepare(
            "SELECT id, kind, statement, scope, trust, status, source_commit, recorded_branch,
                    evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by,
                    created_at, updated_at
             FROM memory_shards
             WHERE store_key = ?1
             ORDER BY id ASC
             LIMIT ?2",
        )
        .map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut sh_rows = sh_stmt
        .query(params![store_key, shard_limit])
        .map_err(map_ro_sqlite_err)?;
    let mut shard_cnt = 0usize;
    while let Some(r) = sh_rows.next().map_err(map_ro_sqlite_err)? {
        if shard_cnt % 64 == 0 {
            check_guard(guard)?;
        }
        shard_cnt += 1;
        stats.payload_rows_fetched += 1;
        if shard_cnt > MAX_FRESHNESS_DIGEST_SHARDS {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
        let ok = feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(0).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(1).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(2).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(3).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(4).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(5).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(6).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(7).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(8).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(9).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_int(&mut hasher, &mut used, r.get_ref(10).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_int(&mut hasher, &mut used, r.get_ref(11).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(12).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_float_bits(&mut hasher, &mut used, r.get_ref(13).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_float_bits(&mut hasher, &mut used, r.get_ref(14).map_err(map_ro_sqlite_err)?).is_ok();
        if !ok {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }
    if feed_framed_bytes(&mut hasher, &mut used, &(shard_cnt as u64).to_le_bytes()).is_err() {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    // Section 2: Namespace anchors ordered deterministically
    check_guard(guard)?;
    if feed_framed_bytes(&mut hasher, &mut used, b"ANCHORS").is_err() {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }
    let mut anc_stmt = conn
        .prepare(
            "SELECT ma.shard_id, ma.anchor_idx, ma.anchor_id, ma.file_path, ma.symbol_name,
                    ma.canonical_key, ma.signature_hash, ma.fp_v1_legacy, ma.fp_v2_ast, ma.last_state
             FROM memory_anchors ma
             JOIN memory_shards ms ON ms.id = ma.shard_id
             WHERE ms.store_key = ?1
             ORDER BY ma.shard_id ASC, ma.anchor_idx ASC, ma.anchor_id ASC
             LIMIT ?2",
        )
        .map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut anc_rows = anc_stmt
        .query(params![store_key, anc_limit])
        .map_err(map_ro_sqlite_err)?;
    let mut anc_cnt = 0usize;
    while let Some(r) = anc_rows.next().map_err(map_ro_sqlite_err)? {
        if anc_cnt % 64 == 0 {
            check_guard(guard)?;
        }
        anc_cnt += 1;
        stats.payload_rows_fetched += 1;
        if anc_cnt > MAX_FRESHNESS_DIGEST_ANCHORS {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
        let ok = feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(0).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_int(&mut hasher, &mut used, r.get_ref(1).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(2).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(3).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(4).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(5).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(6).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(7).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_opt_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(8).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(9).map_err(map_ro_sqlite_err)?).is_ok();
        if !ok {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }
    if feed_framed_bytes(&mut hasher, &mut used, &(anc_cnt as u64).to_le_bytes()).is_err() {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    // Section 3: Namespace links ordered deterministically
    check_guard(guard)?;
    if feed_framed_bytes(&mut hasher, &mut used, b"LINKS").is_err() {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }
    let mut lnk_stmt = conn
        .prepare(
            "SELECT ml.src_shard_id, ml.dst_shard_id, ml.link_type
             FROM memory_links ml
             JOIN memory_shards ms ON ms.id = ml.src_shard_id
             WHERE ms.store_key = ?1
             ORDER BY ml.src_shard_id ASC, ml.dst_shard_id ASC, ml.link_type ASC
             LIMIT ?2",
        )
        .map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut lnk_rows = lnk_stmt
        .query(params![store_key, lnk_limit])
        .map_err(map_ro_sqlite_err)?;
    let mut lnk_cnt = 0usize;
    while let Some(r) = lnk_rows.next().map_err(map_ro_sqlite_err)? {
        if lnk_cnt % 64 == 0 {
            check_guard(guard)?;
        }
        lnk_cnt += 1;
        stats.payload_rows_fetched += 1;
        if lnk_cnt > MAX_FRESHNESS_DIGEST_LINKS {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
        let ok = feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(0).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(1).map_err(map_ro_sqlite_err)?).is_ok()
            && feed_valref_req_text(&mut hasher, &mut used, &mut stats.payload_text_bytes_loaded, r.get_ref(2).map_err(map_ro_sqlite_err)?).is_ok();
        if !ok {
            record_thread_fingerprint_work(&stats);
            return Ok(None);
        }
    }
    if feed_framed_bytes(&mut hasher, &mut used, &(lnk_cnt as u64).to_le_bytes()).is_err() {
        record_thread_fingerprint_work(&stats);
        return Ok(None);
    }

    record_thread_fingerprint_work(&stats);
    Ok(Some(format!(
        "{MEMORY_STATE_FINGERPRINT_PREFIX}{}",
        hasher.finalize().to_hex()
    )))
}

fn query_namespace_revision_row_in_tx(
    conn: &Connection,
    guard: &SqliteQueryWorkGuard,
    store_key: &str,
) -> Result<(MemoryRevisionObservation, Option<u64>), BoundedReadOnlyLoadError> {
    check_guard(guard)?;
    let row: Option<(String, SqlValue, SqlValue)> = conn
        .query_row(
            "SELECT typeof(revision), revision, updated_at FROM memory_store_revisions WHERE store_key = ?1",
            params![store_key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(map_ro_sqlite_err)?;

    match row {
        Some((rev_ty, SqlValue::Integer(rev), updated_at_val))
            if rev_ty == "integer" && rev >= 0 =>
        {
            let Some(updated_bits) = canonical_f64_bits_from_sql(&updated_at_val) else {
                return Ok((MemoryRevisionObservation::Unestablished, None));
            };
            Ok((
                MemoryRevisionObservation::Present { revision: rev },
                Some(updated_bits),
            ))
        }
        Some(_) => Ok((MemoryRevisionObservation::Unestablished, None)),
        None => {
            check_guard(guard)?;
            let has_shards: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM memory_shards WHERE store_key = ?1 LIMIT 1)",
                    params![store_key],
                    |r| r.get(0),
                )
                .map_err(map_ro_sqlite_err)?;
            Ok((
                MemoryRevisionObservation::RevisionRowAbsent {
                    namespace_has_shards: has_shards != 0,
                },
                None,
            ))
        }
    }
}

fn query_namespace_revision_in_tx(
    conn: &Connection,
    guard: &SqliteQueryWorkGuard,
    store_key: &str,
) -> Result<MemoryRevisionObservation, BoundedReadOnlyLoadError> {
    let (rev, _) = query_namespace_revision_row_in_tx(conn, guard, store_key)?;
    Ok(rev)
}

fn query_namespace_freshness_in_tx(
    conn: &Connection,
    guard: &SqliteQueryWorkGuard,
    store_key: &str,
) -> Result<MemoryFreshnessObservation, BoundedReadOnlyLoadError> {
    let (revision, updated_bits_opt) = query_namespace_revision_row_in_tx(conn, guard, store_key)?;
    match (revision, updated_bits_opt) {
        (MemoryRevisionObservation::Present { revision: rev }, Some(updated_bits)) => {
            let state_fingerprint = compute_namespace_state_fingerprint_in_tx(
                conn,
                guard,
                store_key,
                rev,
                updated_bits,
            )?;
            Ok(MemoryFreshnessObservation {
                revision: MemoryRevisionObservation::Present { revision: rev },
                state_fingerprint,
            })
        }
        (rev_obs, _) => Ok(MemoryFreshnessObservation {
            revision: rev_obs,
            state_fingerprint: None,
        }),
    }
}

/// Strictly non-creating, non-mutating freshness observation (revision + `nsfp-v1:` snapshot digest)
/// via coordinated read-only WAL/rollback opener, also returning work telemetry delta.
pub fn observe_memory_freshness_readonly_with_stats(
    db_path: &Path,
    store_key: &str,
    budget: LockWaitBudget,
    query_timeout_ms: u64,
) -> (MemoryFreshnessReadResult, FreshnessFingerprintWorkStats) {
    let before = read_thread_fingerprint_work_stats();
    let before_rej = read_thread_fingerprint_rejection_count();
    let res = observe_memory_freshness_readonly(db_path, store_key, budget, query_timeout_ms);
    let after = read_thread_fingerprint_work_stats();
    let after_rej = read_thread_fingerprint_rejection_count();
    let delta = FreshnessFingerprintWorkStats {
        fingerprint_passes_started: after
            .fingerprint_passes_started
            .saturating_sub(before.fingerprint_passes_started),
        precheck_rows_inspected: after
            .precheck_rows_inspected
            .saturating_sub(before.precheck_rows_inspected),
        precheck_rejected: after_rej > before_rej,
        payload_rows_fetched: after
            .payload_rows_fetched
            .saturating_sub(before.payload_rows_fetched),
        payload_text_bytes_loaded: after
            .payload_text_bytes_loaded
            .saturating_sub(before.payload_text_bytes_loaded),
    };
    (res, delta)
}

/// Strictly non-creating, non-mutating freshness observation (revision + `nsfp-v1:` snapshot digest)
/// via coordinated read-only WAL/rollback opener.
pub fn observe_memory_freshness_readonly(
    db_path: &Path,
    store_key: &str,
    budget: LockWaitBudget,
    query_timeout_ms: u64,
) -> MemoryFreshnessReadResult {
    match StateDb::open_coordinated_wal_reader(db_path, budget) {
        ReadOnlyStateOpen::Absent => {
            MemoryFreshnessReadResult::Observed(MemoryFreshnessObservation {
                revision: MemoryRevisionObservation::StoreAbsent,
                state_fingerprint: None,
            })
        }
        ReadOnlyStateOpen::Unavailable { reason, detail } => {
            MemoryFreshnessReadResult::Unavailable { reason, detail }
        }
        ReadOnlyStateOpen::Opened(db) => {
            let guard = db.arm_query_work_guard(Duration::from_millis(query_timeout_ms.max(1)));
            let _read_tx = match ReadTxGuard::begin_if_autocommit(db.conn(), &guard) {
                Ok(tx) => tx,
                Err(BoundedReadOnlyLoadError::QueryWorkBudgetExceeded) => {
                    return MemoryFreshnessReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::QueryWorkBudgetExceeded,
                        detail: "SQLite query work budget exceeded opening read transaction"
                            .to_string(),
                    };
                }
                Err(BoundedReadOnlyLoadError::BusyTimeout(msg)) => {
                    return MemoryFreshnessReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::BusyTimeout,
                        detail: msg,
                    };
                }
                Err(e) => return MemoryFreshnessReadResult::Error(e.to_string()),
            };
            match query_namespace_freshness_in_tx(db.conn(), &guard, store_key) {
                Ok(obs) => MemoryFreshnessReadResult::Observed(obs),
                Err(BoundedReadOnlyLoadError::QueryWorkBudgetExceeded) => {
                    MemoryFreshnessReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::QueryWorkBudgetExceeded,
                        detail: "SQLite query work budget exceeded querying namespace freshness"
                            .to_string(),
                    }
                }
                Err(BoundedReadOnlyLoadError::BusyTimeout(msg)) => {
                    MemoryFreshnessReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::BusyTimeout,
                        detail: msg,
                    }
                }
                Err(e) => MemoryFreshnessReadResult::Error(e.to_string()),
            }
        }
    }
}

/// Strictly non-creating, non-mutating revision observation via coordinated read-only WAL/rollback opener
/// without triggering a namespace-wide state fingerprint pass.
pub fn observe_memory_revision_readonly(
    db_path: &Path,
    store_key: &str,
    budget: LockWaitBudget,
    query_timeout_ms: u64,
) -> MemoryRevisionReadResult {
    match StateDb::open_coordinated_wal_reader(db_path, budget) {
        ReadOnlyStateOpen::Absent => {
            MemoryRevisionReadResult::Observed(MemoryRevisionObservation::StoreAbsent)
        }
        ReadOnlyStateOpen::Unavailable { reason, detail } => {
            MemoryRevisionReadResult::Unavailable { reason, detail }
        }
        ReadOnlyStateOpen::Opened(db) => {
            let guard = db.arm_query_work_guard(Duration::from_millis(query_timeout_ms.max(1)));
            let _read_tx = match ReadTxGuard::begin_if_autocommit(db.conn(), &guard) {
                Ok(tx) => tx,
                Err(BoundedReadOnlyLoadError::QueryWorkBudgetExceeded) => {
                    return MemoryRevisionReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::QueryWorkBudgetExceeded,
                        detail: "SQLite query work budget exceeded opening read transaction"
                            .to_string(),
                    };
                }
                Err(BoundedReadOnlyLoadError::BusyTimeout(msg)) => {
                    return MemoryRevisionReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::BusyTimeout,
                        detail: msg,
                    };
                }
                Err(e) => return MemoryRevisionReadResult::Error(e.to_string()),
            };
            match query_namespace_revision_in_tx(db.conn(), &guard, store_key) {
                Ok(obs) => MemoryRevisionReadResult::Observed(obs),
                Err(BoundedReadOnlyLoadError::QueryWorkBudgetExceeded) => {
                    MemoryRevisionReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::QueryWorkBudgetExceeded,
                        detail: "SQLite query work budget exceeded querying namespace revision"
                            .to_string(),
                    }
                }
                Err(BoundedReadOnlyLoadError::BusyTimeout(msg)) => {
                    MemoryRevisionReadResult::Unavailable {
                        reason: ReadOnlyUnavailableReason::BusyTimeout,
                        detail: msg,
                    }
                }
                Err(e) => MemoryRevisionReadResult::Error(e.to_string()),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundedLoadedMemory {
    pub shards: Vec<LoadedShardRaw>,
    pub diagnostics: BoundedMemoryLoadDiagnostics,
    #[serde(default = "MemoryRevisionObservation::unestablished")]
    pub observed_revision: MemoryRevisionObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_state_fingerprint: Option<String>,
}

fn map_ro_sqlite_err(err: rusqlite::Error) -> BoundedReadOnlyLoadError {
    match &err {
        rusqlite::Error::SqliteFailure(ffi, _)
            if ffi.code == rusqlite::ErrorCode::OperationInterrupted =>
        {
            BoundedReadOnlyLoadError::QueryWorkBudgetExceeded
        }
        rusqlite::Error::SqliteFailure(ffi, _)
            if ffi.code == rusqlite::ErrorCode::DatabaseBusy
                || ffi.code == rusqlite::ErrorCode::DatabaseLocked =>
        {
            BoundedReadOnlyLoadError::BusyTimeout(err.to_string())
        }
        _ => BoundedReadOnlyLoadError::Sqlite(err),
    }
}

fn check_guard(guard: &SqliteQueryWorkGuard) -> Result<(), BoundedReadOnlyLoadError> {
    guard
        .check_deadline()
        .map_err(|QueryWorkError::DeadlineExceeded| BoundedReadOnlyLoadError::QueryWorkBudgetExceeded)
}

fn req_text_pred(col: &str, cap_param: usize) -> String {
    format!(
        "typeof({col}) = 'text' AND INSTR(CAST({col} AS BLOB), X'00') = 0 AND LENGTH(CAST({col} AS BLOB)) <= ?{cap_param}"
    )
}

fn opt_text_pred(col: &str, cap_param: usize) -> String {
    format!(
        "({col} IS NULL OR (typeof({col}) = 'text' AND INSTR(CAST({col} AS BLOB), X'00') = 0 AND LENGTH(CAST({col} AS BLOB)) <= ?{cap_param}))"
    )
}

fn shard_valid_sql(
    id_cap_idx: usize,
    stmt_cap_idx: usize,
    ev_raw_cap_idx: usize,
    ev_meta_cap_idx: usize,
) -> String {
    format!(
        "({id_ok} AND {sk_ok} AND {kind_ok} AND {stmt_ok} AND {scope_ok} AND {trust_ok} AND {status_ok} \
         AND {src_commit_ok} AND {branch_ok} AND {ev_raw_ok} AND {ev_meta_ok} AND {sup_ok} \
         AND typeof(s.corroboration_count) = 'integer' AND s.corroboration_count >= 1 \
         AND typeof(s.version) = 'integer' AND s.version >= 1 \
         AND typeof(s.created_at) IN ('real', 'integer') AND typeof(s.updated_at) IN ('real', 'integer'))",
        id_ok = req_text_pred("s.id", id_cap_idx),
        sk_ok = req_text_pred("s.store_key", id_cap_idx),
        kind_ok = req_text_pred("s.kind", id_cap_idx),
        stmt_ok = req_text_pred("s.statement", stmt_cap_idx),
        scope_ok = req_text_pred("s.scope", id_cap_idx),
        trust_ok = req_text_pred("s.trust", id_cap_idx),
        status_ok = req_text_pred("s.status", id_cap_idx),
        src_commit_ok = opt_text_pred("s.source_commit", id_cap_idx),
        branch_ok = opt_text_pred("s.recorded_branch", id_cap_idx),
        ev_raw_ok = opt_text_pred("s.evidence_raw", ev_raw_cap_idx),
        ev_meta_ok = req_text_pred("s.evidence_meta_json", ev_meta_cap_idx),
        sup_ok = opt_text_pred("s.superseded_by", id_cap_idx),
    )
}

fn anchor_valid_sql(id_cap_idx: usize, anchor_cap_idx: usize) -> String {
    format!(
        "({aid_ok} AND {sid_ok} AND typeof(a.anchor_idx) = 'integer' AND a.anchor_idx >= 0 \
         AND {fp_ok} AND {sym_ok} AND {ck_ok} AND {sig_ok} AND {fp1_ok} AND {fp2_ok} AND {ls_ok})",
        aid_ok = req_text_pred("a.anchor_id", id_cap_idx),
        sid_ok = req_text_pred("a.shard_id", id_cap_idx),
        fp_ok = req_text_pred("a.file_path", anchor_cap_idx),
        sym_ok = opt_text_pred("a.symbol_name", anchor_cap_idx),
        ck_ok = opt_text_pred("a.canonical_key", anchor_cap_idx),
        sig_ok = opt_text_pred("a.signature_hash", anchor_cap_idx),
        fp1_ok = opt_text_pred("a.fp_v1_legacy", anchor_cap_idx),
        fp2_ok = opt_text_pred("a.fp_v2_ast", anchor_cap_idx),
        ls_ok = req_text_pred("a.last_state", id_cap_idx),
    )
}

fn link_valid_sql(id_cap_idx: usize) -> String {
    format!(
        "({src_ok} AND {dst_ok} AND {lt_ok})",
        src_ok = req_text_pred("ml.src_shard_id", id_cap_idx),
        dst_ok = req_text_pred("ml.dst_shard_id", id_cap_idx),
        lt_ok = req_text_pred("ml.link_type", id_cap_idx),
    )
}

fn charge_intermediate_bytes(
    used: &mut usize,
    delta: usize,
    limit: usize,
) -> Result<(), BoundedReadOnlyLoadError> {
    let next = used.saturating_add(delta);
    if next > limit {
        return Err(BoundedReadOnlyLoadError::IntermediateByteBudgetExceeded {
            actual: next,
            limit,
        });
    }
    *used = next;
    Ok(())
}

/// Strict Phase 3-L4 bounded read-only recall candidate loader (`L4-RC04`) — revision-only default.
pub fn load_recall_candidate_shards_bounded_readonly(
    db: &ReadOnlyStateDb,
    store_key: &str,
    candidate_files: &[String],
    include_preferences: bool,
    budgets: &BoundedReadOnlyMemoryBudgets,
) -> Result<BoundedLoadedMemory, BoundedReadOnlyLoadError> {
    budgets.validate()?;
    let guard = db.arm_query_work_guard(Duration::from_millis(budgets.sqlite_query_work_timeout_ms));
    load_recall_candidate_shards_with_guard(
        db.conn(),
        &guard,
        store_key,
        candidate_files,
        include_preferences,
        false,
        budgets,
    )
}

/// Bounded read-only recall candidate loader that also computes the snapshot-consistent
/// `nsfp-v1:` namespace state fingerprint inside the same `BEGIN DEFERRED` transaction (used by Locate).
pub fn load_recall_candidate_shards_bounded_readonly_with_fingerprint(
    db: &ReadOnlyStateDb,
    store_key: &str,
    candidate_files: &[String],
    include_preferences: bool,
    budgets: &BoundedReadOnlyMemoryBudgets,
) -> Result<BoundedLoadedMemory, BoundedReadOnlyLoadError> {
    budgets.validate()?;
    let guard = db.arm_query_work_guard(Duration::from_millis(budgets.sqlite_query_work_timeout_ms));
    load_recall_candidate_shards_with_guard(
        db.conn(),
        &guard,
        store_key,
        candidate_files,
        include_preferences,
        true,
        budgets,
    )
}

pub(crate) fn load_recall_candidate_shards_with_guard(
    conn: &Connection,
    guard: &SqliteQueryWorkGuard,
    store_key: &str,
    candidate_files: &[String],
    include_preferences: bool,
    include_state_fingerprint: bool,
    budgets: &BoundedReadOnlyMemoryBudgets,
) -> Result<BoundedLoadedMemory, BoundedReadOnlyLoadError> {
    budgets.validate()?;
    // Pin a single consistent SQLite MVCC read snapshot before reading revision and candidates.
    let _read_tx = ReadTxGuard::begin_if_autocommit(conn, guard)?;
    let (observed_revision, observed_state_fingerprint) = if include_state_fingerprint {
        let freshness_obs = query_namespace_freshness_in_tx(conn, guard, store_key)?;
        (freshness_obs.revision, freshness_obs.state_fingerprint)
    } else {
        (
            query_namespace_revision_in_tx(conn, guard, store_key)?,
            None,
        )
    };
    let mut diag = BoundedMemoryLoadDiagnostics::default();

    let mut unique_cands: Vec<String> = candidate_files
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    if unique_cands.len() != candidate_files.len() {
        // Deduplication alone isn't truncation, only count/byte capping below sets truncation.
    }
    let mut bounded_cands = Vec::new();
    let mut cand_path_bytes = 0usize;
    for p in unique_cands.drain(..) {
        if bounded_cands.len() >= budgets.max_candidate_files {
            diag.candidates_truncated_pre_query = true;
            break;
        }
        let next_bytes = cand_path_bytes.saturating_add(p.len());
        if next_bytes > budgets.max_candidate_path_bytes {
            diag.candidates_truncated_pre_query = true;
            continue;
        }
        cand_path_bytes = next_bytes;
        bounded_cands.push(p);
    }

    if bounded_cands.is_empty() && !include_preferences {
        diag.truncated_by_budget_or_malformed = diag.candidates_truncated_pre_query;
        return Ok(BoundedLoadedMemory {
            shards: Vec::new(),
            diagnostics: diag,
            observed_revision,
            observed_state_fingerprint,
        });
    }

    // Build shared WHERE clause matching active shards in `store_key` via EXISTS (distinct shards).
    // Fixed param layout:
    // ?1 = store_key (TEXT)
    // ?2 = max_identity_field_bytes (INTEGER)
    // ?3 = max_statement_bytes (INTEGER)
    // ?4 = max_evidence_raw_bytes (INTEGER)
    // ?5 = max_evidence_meta_bytes (INTEGER)
    // ?6 = max_anchor_field_bytes (INTEGER)
    // ?7 = shard_limit_plus_one (INTEGER)
    // ?8.. = bounded_cands...
    let mut params_1a: Vec<SqlValue> = Vec::with_capacity(7 + bounded_cands.len());
    params_1a.push(SqlValue::Text(store_key.to_string()));
    params_1a.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
    params_1a.push(SqlValue::Integer(budgets.max_statement_bytes as i64));
    params_1a.push(SqlValue::Integer(budgets.max_evidence_raw_bytes as i64));
    params_1a.push(SqlValue::Integer(budgets.max_evidence_meta_bytes as i64));
    params_1a.push(SqlValue::Integer(budgets.max_anchor_field_bytes as i64));
    params_1a.push(SqlValue::Integer((budgets.max_sql_shard_rows + 1) as i64));
    for c in &bounded_cands {
        params_1a.push(SqlValue::Text(c.clone()));
    }

    let exists_clause = if bounded_cands.is_empty() {
        String::new()
    } else {
        let ph = (0..bounded_cands.len())
            .map(|i| format!("?{}", i + 8))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "EXISTS (SELECT 1 FROM memory_anchors a WHERE a.shard_id = s.id \
             AND typeof(a.file_path) = 'text' AND INSTR(CAST(a.file_path AS BLOB), X'00') = 0 \
             AND LENGTH(CAST(a.file_path AS BLOB)) <= ?6 AND a.file_path IN ({ph}))"
        )
    };
    let match_filter = match (include_preferences, exists_clause.is_empty()) {
        (true, false) => format!("(s.kind = 'OWNER_PREFERENCE' OR {exists_clause})"),
        (true, true) => "s.kind = 'OWNER_PREFERENCE'".to_string(),
        (false, false) => exists_clause.clone(),
        (false, true) => unreachable!("handled above"),
    };
    let valid_s = shard_valid_sql(2, 3, 4, 5);

    // Query 1A: Distinct eligible shards with byte-exact SQL filter and LIMIT + 1 sentinel.
    check_guard(guard)?;
    let sql_1a = format!(
        "SELECT s.id, s.store_key, s.kind, s.statement, s.scope, s.trust, s.status, \
                s.source_commit, s.recorded_branch, s.evidence_raw, s.evidence_meta_json, \
                s.corroboration_count, s.version, s.superseded_by, s.created_at, s.updated_at \
         FROM memory_shards s \
         WHERE s.store_key = ?1 AND s.status = 'active' AND {match_filter} AND {valid_s} \
         ORDER BY s.updated_at DESC, s.id ASC \
         LIMIT ?7"
    );
    let mut stmt_1a = conn.prepare(&sql_1a).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut rows_1a = stmt_1a
        .query_map(params_from_iter(params_1a.iter()), |r| {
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
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, f64>(14)?,
                r.get::<_, f64>(15)?,
            ))
        })
        .map_err(map_ro_sqlite_err)?;

    let mut shards_raw: Vec<LoadedShardRaw> = Vec::new();
    let mut idx_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut row_count = 0usize;
    for item in rows_1a.by_ref() {
        check_guard(guard)?;
        let (
            id,
            sk,
            kind_raw,
            statement,
            scope_raw,
            trust_raw,
            status_raw,
            source_commit,
            recorded_branch,
            ev_raw_opt,
            ev_meta_json,
            corr_i64,
            ver_i64,
            superseded_by,
            created_at,
            updated_at,
        ) = item.map_err(map_ro_sqlite_err)?;
        row_count += 1;
        if row_count > budgets.max_sql_shard_rows {
            diag.shard_rows_truncated = true;
            break;
        }

        let row_bytes = 128
            + id.len()
            + sk.len()
            + kind_raw.len()
            + statement.len()
            + scope_raw.len()
            + trust_raw.len()
            + status_raw.len()
            + source_commit.as_deref().map_or(0, str::len)
            + recorded_branch.as_deref().map_or(0, str::len)
            + ev_raw_opt.as_deref().map_or(0, str::len)
            + ev_meta_json.len()
            + superseded_by.as_deref().map_or(0, str::len);
        charge_intermediate_bytes(
            &mut diag.intermediate_bytes_used,
            row_bytes,
            budgets.max_intermediate_memory_retained_bytes,
        )?;

        let (evidence_meta, evidence_meta_parse_error) = match serde_json::from_str::<Value>(&ev_meta_json) {
            Ok(v) if v.is_object() => (v, false),
            Ok(v) => (v, true),
            Err(_) => (Value::Object(Default::default()), true),
        };
        let evidence_raw = ev_raw_opt.unwrap_or_else(|| "unspecified".to_string());
        let corroboration_count = u32::try_from(corr_i64.max(1)).unwrap_or(u32::MAX);
        let version = u32::try_from(ver_i64.max(1)).unwrap_or(u32::MAX);

        let shard = MemoryShard {
            id: id.clone(),
            store_key: sk,
            kind: ShardKind::parse_strict(&kind_raw).unwrap_or(ShardKind::HiddenInvariant),
            statement,
            scope: ShardScope::parse_strict(&scope_raw).unwrap_or(ShardScope::Repository),
            trust: TrustTier::parse_lossy(&trust_raw),
            status: ShardStatus::parse_lossy(&status_raw),
            source_commit,
            recorded_branch,
            evidence_raw,
            evidence_meta,
            corroboration_count,
            version,
            superseded_by,
            created_at,
            updated_at,
            anchors: Vec::new(),
            conflicts_with: Vec::new(),
            supersedes_candidates: Vec::new(),
            supersedes: Vec::new(),
        };
        idx_by_id.insert(id, shards_raw.len());
        shards_raw.push(LoadedShardRaw {
            shard,
            kind_raw,
            scope_raw,
            trust_raw,
            status_raw,
            evidence_meta_json: ev_meta_json,
            evidence_meta_parse_error,
            links: Vec::new(),
            conflict_partner_summaries: Vec::new(),
        });
    }
    drop(rows_1a);
    drop(stmt_1a);
    check_guard(guard)?;

    // Query 1B: Zero-payload probe detecting relevant shards skipped by byte/type/NUL filters.
    check_guard(guard)?;
    let mut params_1b: Vec<SqlValue> = Vec::with_capacity(6 + bounded_cands.len());
    params_1b.push(SqlValue::Text(store_key.to_string()));
    params_1b.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
    params_1b.push(SqlValue::Integer(budgets.max_statement_bytes as i64));
    params_1b.push(SqlValue::Integer(budgets.max_evidence_raw_bytes as i64));
    params_1b.push(SqlValue::Integer(budgets.max_evidence_meta_bytes as i64));
    if !bounded_cands.is_empty() {
        params_1b.push(SqlValue::Integer(budgets.max_anchor_field_bytes as i64));
        for c in &bounded_cands {
            params_1b.push(SqlValue::Text(c.clone()));
        }
    }
    let exists_clause_1b = if bounded_cands.is_empty() {
        String::new()
    } else {
        let ph = (0..bounded_cands.len())
            .map(|i| format!("?{}", i + 7))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "EXISTS (SELECT 1 FROM memory_anchors a WHERE a.shard_id = s.id \
             AND typeof(a.file_path) = 'text' AND INSTR(CAST(a.file_path AS BLOB), X'00') = 0 \
             AND LENGTH(CAST(a.file_path AS BLOB)) <= ?6 AND a.file_path IN ({ph}))"
        )
    };
    let match_filter_1b = match (include_preferences, exists_clause_1b.is_empty()) {
        (true, false) => format!("(s.kind = 'OWNER_PREFERENCE' OR {exists_clause_1b})"),
        (true, true) => "s.kind = 'OWNER_PREFERENCE'".to_string(),
        (false, false) => exists_clause_1b,
        (false, true) => unreachable!("handled above"),
    };
    let sql_1b = format!(
        "SELECT 1 FROM memory_shards s \
         WHERE s.store_key = ?1 AND s.status = 'active' AND {match_filter_1b} AND NOT {valid_s} \
         LIMIT 1"
    );
    let mut stmt_1b = conn.prepare(&sql_1b).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut rows_1b = stmt_1b
        .query_map(params_from_iter(params_1b.iter()), |r| r.get::<_, i64>(0))
        .map_err(map_ro_sqlite_err)?;
    if let Some(res_1b) = rows_1b.next() {
        check_guard(guard)?;
        let _ = res_1b.map_err(map_ro_sqlite_err)?;
        diag.relevant_rows_skipped_by_byte_or_malformed_filter = true;
    }
    drop(rows_1b);
    drop(stmt_1b);
    check_guard(guard)?;

    if shards_raw.is_empty() {
        diag.truncated_by_budget_or_malformed = diag.candidates_truncated_pre_query
            || diag.shard_rows_truncated
            || diag.relevant_rows_skipped_by_byte_or_malformed_filter;
        return Ok(BoundedLoadedMemory {
            shards: Vec::new(),
            diagnostics: diag,
            observed_revision,
            observed_state_fingerprint,
        });
    }

    let admitted_ids: Vec<String> = shards_raw.iter().map(|s| s.shard.id.clone()).collect();

    // Query 2A: Bounded per-shard and global anchors for admitted shards only.
    // ?1 = max_identity_field_bytes
    // ?2 = max_anchor_field_bytes
    // ?3 = max_anchors_per_shard + 1
    // ?4 = max_total_anchors_loaded + 1
    // ?5.. = admitted_ids...
    let mut params_2: Vec<SqlValue> = Vec::with_capacity(4 + admitted_ids.len());
    params_2.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
    params_2.push(SqlValue::Integer(budgets.max_anchor_field_bytes as i64));
    params_2.push(SqlValue::Integer((budgets.max_anchors_per_shard + 1) as i64));
    params_2.push(SqlValue::Integer((budgets.max_total_anchors_loaded + 1) as i64));
    for id in &admitted_ids {
        params_2.push(SqlValue::Text(id.clone()));
    }
    let id_ph = (0..admitted_ids.len())
        .map(|i| format!("?{}", i + 5))
        .collect::<Vec<_>>()
        .join(", ");
    let valid_a = anchor_valid_sql(1, 2);

    check_guard(guard)?;
    let sql_2a = format!(
        "SELECT shard_id, anchor_id, anchor_idx, file_path, symbol_name, canonical_key, \
                signature_hash, fp_v1_legacy, fp_v2_ast, last_state, rn \
         FROM ( \
             SELECT a.shard_id, a.anchor_id, a.anchor_idx, a.file_path, a.symbol_name, a.canonical_key, \
                    a.signature_hash, a.fp_v1_legacy, a.fp_v2_ast, a.last_state, \
                    ROW_NUMBER() OVER (PARTITION BY a.shard_id ORDER BY a.anchor_idx ASC, a.anchor_id ASC) AS rn \
             FROM memory_anchors a \
             WHERE a.shard_id IN ({id_ph}) AND {valid_a} \
         ) \
         WHERE rn <= ?3 \
         ORDER BY shard_id ASC, anchor_idx ASC, anchor_id ASC \
         LIMIT ?4"
    );
    let mut stmt_2a = conn.prepare(&sql_2a).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut rows_2a = stmt_2a
        .query_map(params_from_iter(params_2.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, i64>(10)?,
            ))
        })
        .map_err(map_ro_sqlite_err)?;

    let mut total_anchors = 0usize;
    let mut row_2_seen = 0usize;
    for item in rows_2a.by_ref() {
        check_guard(guard)?;
        let (sid, aid, _aidx, fp, sym, ckey, sig, fp1, fp2, ls, rn) =
            item.map_err(map_ro_sqlite_err)?;
        row_2_seen += 1;
        if row_2_seen > budgets.max_total_anchors_loaded {
            diag.total_anchors_truncated = true;
            break;
        }
        if (rn as usize) > budgets.max_anchors_per_shard {
            diag.per_shard_anchors_truncated = true;
            continue;
        }
        if total_anchors >= budgets.max_total_anchors_loaded {
            diag.total_anchors_truncated = true;
            break;
        }
        let abytes = 64
            + aid.len()
            + sid.len()
            + fp.len()
            + sym.as_deref().map_or(0, str::len)
            + ckey.as_deref().map_or(0, str::len)
            + sig.as_deref().map_or(0, str::len)
            + fp1.as_deref().map_or(0, str::len)
            + fp2.as_deref().map_or(0, str::len)
            + ls.len();
        charge_intermediate_bytes(
            &mut diag.intermediate_bytes_used,
            abytes,
            budgets.max_intermediate_memory_retained_bytes,
        )?;
        if let Some(&idx) = idx_by_id.get(&sid) {
            let state = serde_json::from_str(&format!("\"{ls}\""))
                .unwrap_or(AnchorState::AnchorUnchanged);
            shards_raw[idx].shard.anchors.push(MemoryAnchor {
                anchor_id: aid,
                file_path: fp,
                symbol_name: sym,
                canonical_key: ckey,
                signature_hash: sig,
                fp_v1_legacy: fp1,
                fp_v2_ast: fp2,
                last_state: state,
            });
            total_anchors += 1;
        }
    }
    drop(rows_2a);
    drop(stmt_2a);
    check_guard(guard)?;

    // Query 2B: Skipped malformed/oversized anchor probe.
    check_guard(guard)?;
    let mut params_2b: Vec<SqlValue> = Vec::with_capacity(2 + admitted_ids.len());
    params_2b.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
    params_2b.push(SqlValue::Integer(budgets.max_anchor_field_bytes as i64));
    for id in &admitted_ids {
        params_2b.push(SqlValue::Text(id.clone()));
    }
    let id_ph_2b = (0..admitted_ids.len())
        .map(|i| format!("?{}", i + 3))
        .collect::<Vec<_>>()
        .join(", ");
    let valid_a_2b = anchor_valid_sql(1, 2);
    let sql_2b = format!(
        "SELECT 1 FROM memory_anchors a WHERE a.shard_id IN ({id_ph_2b}) AND NOT {valid_a_2b} LIMIT 1"
    );
    let mut stmt_2b = conn.prepare(&sql_2b).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut rows_2b = stmt_2b
        .query_map(params_from_iter(params_2b.iter()), |r| r.get::<_, i64>(0))
        .map_err(map_ro_sqlite_err)?;
    if let Some(res_2b) = rows_2b.next() {
        check_guard(guard)?;
        let _ = res_2b.map_err(map_ro_sqlite_err)?;
        diag.relevant_anchors_skipped_by_byte_or_malformed_filter = true;
    }
    drop(rows_2b);
    drop(stmt_2b);
    check_guard(guard)?;

    // Query 3: Bounded non-recursive 1-hop links (`max_recursive_link_hops = 1`) + partner summaries.
    let valid_l = link_valid_sql(1);
    let mut params_3: Vec<SqlValue> = Vec::with_capacity(4 + admitted_ids.len());
    params_3.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
    params_3.push(SqlValue::Integer((budgets.max_links_per_shard + 1) as i64));
    params_3.push(SqlValue::Integer((budgets.max_total_links_loaded + 1) as i64));
    params_3.push(SqlValue::Text(store_key.to_string()));
    for id in &admitted_ids {
        params_3.push(SqlValue::Text(id.clone()));
    }
    let mut params_3b: Vec<SqlValue> = Vec::with_capacity(2 + admitted_ids.len());
    params_3b.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
    params_3b.push(SqlValue::Text(store_key.to_string()));
    for id in &admitted_ids {
        params_3b.push(SqlValue::Text(id.clone()));
    }
    let id_ph_3b = (0..admitted_ids.len())
        .map(|i| format!("?{}", i + 3))
        .collect::<Vec<_>>()
        .join(", ");

    let admitted_set: BTreeSet<String> = admitted_ids.iter().cloned().collect();
    let mut partner_ids: BTreeSet<String> = BTreeSet::new();

    if budgets.max_links_per_shard > 0 && budgets.max_total_links_loaded > 0 {
        check_guard(guard)?;
        let sql_3a = format!(
            "SELECT src_shard_id, dst_shard_id, link_type \
             FROM ( \
                 SELECT ml.src_shard_id, ml.dst_shard_id, ml.link_type, \
                        ROW_NUMBER() OVER (PARTITION BY ml.src_shard_id ORDER BY ml.src_shard_id ASC, ml.dst_shard_id ASC, ml.link_type ASC) AS rn \
                 FROM memory_links ml \
                 WHERE (ml.src_shard_id IN ({id_ph}) OR ml.dst_shard_id IN ({id_ph})) \
                   AND EXISTS (SELECT 1 FROM memory_shards s1 WHERE s1.id = ml.src_shard_id AND s1.store_key = ?4) \
                   AND EXISTS (SELECT 1 FROM memory_shards s2 WHERE s2.id = ml.dst_shard_id AND s2.store_key = ?4) \
                   AND {valid_l} \
             ) \
             WHERE rn <= ?2 \
             ORDER BY src_shard_id ASC, dst_shard_id ASC, link_type ASC \
             LIMIT ?3"
        );
        let mut stmt_3a = conn.prepare(&sql_3a).map_err(map_ro_sqlite_err)?;
        check_guard(guard)?;
        let mut rows_3a = stmt_3a
            .query_map(params_from_iter(params_3.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(map_ro_sqlite_err)?;

        let mut per_shard_link_count: BTreeMap<String, usize> = BTreeMap::new();
        let mut seen_links: BTreeSet<(String, String, String)> = BTreeSet::new();
        let mut total_links = 0usize;
        for item in rows_3a.by_ref() {
            check_guard(guard)?;
            let (src, dst, ltype) = item.map_err(map_ro_sqlite_err)?;
            total_links += 1;
            if total_links > budgets.max_total_links_loaded {
                diag.total_links_truncated = true;
                break;
            }
            let lbytes = 48 + src.len() + dst.len() + ltype.len();
            charge_intermediate_bytes(
                &mut diag.intermediate_bytes_used,
                lbytes,
                budgets.max_intermediate_memory_retained_bytes,
            )?;

            if !seen_links.insert((src.clone(), dst.clone(), ltype.clone())) {
                continue;
            }

            if let Some(&sidx) = idx_by_id.get(&src) {
                let cnt = per_shard_link_count.entry(src.clone()).or_insert(0);
                if *cnt >= budgets.max_links_per_shard {
                    diag.per_shard_links_truncated = true;
                } else {
                    *cnt += 1;
                    let raw = &mut shards_raw[sidx];
                    raw.links.push(LoadedMemoryLink {
                        src_shard_id: src.clone(),
                        dst_shard_id: dst.clone(),
                        link_type: ltype.clone(),
                    });
                    match ltype.as_str() {
                        "conflicts_with" => {
                            if !raw.shard.conflicts_with.contains(&dst) {
                                raw.shard.conflicts_with.push(dst.clone());
                            }
                            partner_ids.insert(dst.clone());
                        }
                        "supersedes_candidate" => {
                            if !raw.shard.supersedes_candidates.contains(&dst) {
                                raw.shard.supersedes_candidates.push(dst.clone());
                            }
                        }
                        "superseded_by" if !raw.shard.supersedes.contains(&dst) => {
                            raw.shard.supersedes.push(dst.clone());
                        }
                        _ => {}
                    }
                }
            }
            if dst != src {
                if let Some(&didx) = idx_by_id.get(&dst) {
                    let cnt = per_shard_link_count.entry(dst.clone()).or_insert(0);
                    if *cnt >= budgets.max_links_per_shard {
                        diag.per_shard_links_truncated = true;
                    } else {
                        *cnt += 1;
                        let raw = &mut shards_raw[didx];
                        raw.links.push(LoadedMemoryLink {
                            src_shard_id: src.clone(),
                            dst_shard_id: dst.clone(),
                            link_type: ltype.clone(),
                        });
                        if ltype == "conflicts_with" {
                            if !raw.shard.conflicts_with.contains(&src) {
                                raw.shard.conflicts_with.push(src.clone());
                            }
                            partner_ids.insert(src.clone());
                        }
                    }
                }
            }
        }
        drop(rows_3a);
        drop(stmt_3a);
        check_guard(guard)?;
    } else {
        // Check if links existed when max_links_per_shard == 0 or max_total_links_loaded == 0
        check_guard(guard)?;
        let sql_3zero = format!(
            "SELECT 1 FROM memory_links ml \
             WHERE (ml.src_shard_id IN ({id_ph_3b}) OR ml.dst_shard_id IN ({id_ph_3b})) \
               AND EXISTS (SELECT 1 FROM memory_shards s1 WHERE s1.id = ml.src_shard_id AND s1.store_key = ?2) \
               AND EXISTS (SELECT 1 FROM memory_shards s2 WHERE s2.id = ml.dst_shard_id AND s2.store_key = ?2) \
               AND {valid_l} LIMIT 1"
        );
        let mut stmt_3zero = conn.prepare(&sql_3zero).map_err(map_ro_sqlite_err)?;
        check_guard(guard)?;
        let mut rows_3zero = stmt_3zero
            .query_map(params_from_iter(params_3b.iter()), |r| r.get::<_, i64>(0))
            .map_err(map_ro_sqlite_err)?;
        if let Some(res_z) = rows_3zero.next() {
            check_guard(guard)?;
            let _ = res_z.map_err(map_ro_sqlite_err)?;
            if budgets.max_links_per_shard == 0 {
                diag.per_shard_links_truncated = true;
            }
            if budgets.max_total_links_loaded == 0 {
                diag.total_links_truncated = true;
            }
        }
        drop(rows_3zero);
        drop(stmt_3zero);
        check_guard(guard)?;
    }

    // Query 3B: Skipped malformed/oversized link probe.
    check_guard(guard)?;
    let sql_3b = format!(
        "SELECT 1 FROM memory_links ml \
         WHERE (ml.src_shard_id IN ({id_ph_3b}) OR ml.dst_shard_id IN ({id_ph_3b})) \
           AND EXISTS (SELECT 1 FROM memory_shards s1 WHERE s1.id = ml.src_shard_id AND s1.store_key = ?2) \
           AND EXISTS (SELECT 1 FROM memory_shards s2 WHERE s2.id = ml.dst_shard_id AND s2.store_key = ?2) \
           AND NOT {valid_l} LIMIT 1"
    );
    let mut stmt_3b = conn.prepare(&sql_3b).map_err(map_ro_sqlite_err)?;
    check_guard(guard)?;
    let mut rows_3b = stmt_3b
        .query_map(params_from_iter(params_3b.iter()), |r| r.get::<_, i64>(0))
        .map_err(map_ro_sqlite_err)?;
    if let Some(res_3b) = rows_3b.next() {
        check_guard(guard)?;
        let _ = res_3b.map_err(map_ro_sqlite_err)?;
        diag.relevant_links_skipped_by_byte_or_malformed_filter = true;
    }
    drop(rows_3b);
    drop(stmt_3b);
    check_guard(guard)?;

    // Fetch bounded active conflict partner summaries strictly inside the SAME `store_key`.
    let mut partner_summary_map: BTreeMap<String, ConflictPartnerSummary> = BTreeMap::new();
    for sraw in &shards_raw {
        if admitted_set.contains(&sraw.shard.id) && partner_ids.contains(&sraw.shard.id) {
            partner_summary_map.insert(
                sraw.shard.id.clone(),
                ConflictPartnerSummary {
                    partner_id: sraw.shard.id.clone(),
                    kind_raw: sraw.kind_raw.clone(),
                    trust_raw: sraw.trust_raw.clone(),
                    status_raw: sraw.status_raw.clone(),
                    statement: sraw.shard.statement.clone(),
                },
            );
        }
    }
    let external_cap = budgets.max_admitted_max_partners_cap(shards_raw.len());
    let mut external_partners_all: Vec<String> = partner_ids
        .into_iter()
        .filter(|pid| !partner_summary_map.contains_key(pid))
        .collect();
    if external_partners_all.len() > external_cap {
        diag.conflict_partners_truncated = true;
        external_partners_all.truncate(external_cap);
    }
    let external_partners = external_partners_all;
    if !external_partners.is_empty() && budgets.max_conflict_partners_per_shard > 0 {
        // ?1 = store_key, ?2 = max_identity_field_bytes, ?3 = max_statement_bytes, ?4.. = partner_ids
        let mut p_vals: Vec<SqlValue> = Vec::with_capacity(3 + external_partners.len());
        p_vals.push(SqlValue::Text(store_key.to_string()));
        p_vals.push(SqlValue::Integer(budgets.max_identity_field_bytes as i64));
        p_vals.push(SqlValue::Integer(budgets.max_statement_bytes as i64));
        for p in &external_partners {
            p_vals.push(SqlValue::Text(p.clone()));
        }
        let p_ph = (0..external_partners.len())
            .map(|i| format!("?{}", i + 4))
            .collect::<Vec<_>>()
            .join(", ");
        let sql_p = format!(
            "SELECT s.id, s.kind, s.trust, s.status, s.statement \
             FROM memory_shards s \
             WHERE s.store_key = ?1 AND s.status = 'active' AND s.id IN ({p_ph}) \
               AND {id_ok} AND {k_ok} AND {t_ok} AND {st_ok} AND {stmt_ok} \
             ORDER BY s.id ASC",
            id_ok = req_text_pred("s.id", 2),
            k_ok = req_text_pred("s.kind", 2),
            t_ok = req_text_pred("s.trust", 2),
            st_ok = req_text_pred("s.status", 2),
            stmt_ok = req_text_pred("s.statement", 3),
        );
        check_guard(guard)?;
        let mut stmt_p = conn.prepare(&sql_p).map_err(map_ro_sqlite_err)?;
        check_guard(guard)?;
        let mut rows_p = stmt_p
            .query_map(params_from_iter(p_vals.iter()), |r| {
                Ok(ConflictPartnerSummary {
                    partner_id: r.get(0)?,
                    kind_raw: r.get(1)?,
                    trust_raw: r.get(2)?,
                    status_raw: r.get(3)?,
                    statement: r.get(4)?,
                })
            })
            .map_err(map_ro_sqlite_err)?;
        for item in rows_p.by_ref() {
            check_guard(guard)?;
            let ps = item.map_err(map_ro_sqlite_err)?;
            let pbytes = 32 + ps.partner_id.len() + ps.statement.len();
            charge_intermediate_bytes(
                &mut diag.intermediate_bytes_used,
                pbytes,
                budgets.max_intermediate_memory_retained_bytes,
            )?;
            partner_summary_map.insert(ps.partner_id.clone(), ps);
        }
        drop(rows_p);
        drop(stmt_p);
        check_guard(guard)?;
    }

    for sraw in &mut shards_raw {
        let mut filtered_partners = Vec::new();
        for pid in &sraw.shard.conflicts_with {
            if let Some(summary) = partner_summary_map.get(pid) {
                if filtered_partners.len() >= budgets.max_conflict_partners_per_shard {
                    diag.conflict_partners_truncated = true;
                    break;
                }
                filtered_partners.push(summary.clone());
            }
        }
        sraw.shard.conflicts_with = filtered_partners
            .iter()
            .map(|p| p.partner_id.clone())
            .collect();
        sraw.conflict_partner_summaries = filtered_partners;
    }

    diag.truncated_by_budget_or_malformed = diag.candidates_truncated_pre_query
        || diag.shard_rows_truncated
        || diag.relevant_rows_skipped_by_byte_or_malformed_filter
        || diag.per_shard_anchors_truncated
        || diag.total_anchors_truncated
        || diag.relevant_anchors_skipped_by_byte_or_malformed_filter
        || diag.per_shard_links_truncated
        || diag.total_links_truncated
        || diag.relevant_links_skipped_by_byte_or_malformed_filter
        || diag.conflict_partners_truncated;

    Ok(BoundedLoadedMemory {
        shards: shards_raw,
        diagnostics: diag,
        observed_revision,
        observed_state_fingerprint,
    })
}

impl BoundedReadOnlyMemoryBudgets {
    fn max_admitted_max_partners_cap(&self, shard_count: usize) -> usize {
        shard_count
            .saturating_mul(self.max_conflict_partners_per_shard)
            .max(self.max_conflict_partners_per_shard)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_local_only_in_tx_returns_none_when_exact_dup_requires_uncached_git_ancestry() {
        let existing = MemoryShard {
            id: "mem_existing_01".to_string(),
            store_key: "git::/tmp/repo/.git".to_string(),
            kind: ShardKind::HiddenInvariant,
            statement: "Keep lock-free JEV evaluation outside SQLite write locks".to_string(),
            scope: ShardScope::RevisionBound,
            trust: TrustTier::ReferenceConfirmed,
            status: ShardStatus::Active,
            source_commit: Some("abcdef1234567890".to_string()),
            recorded_branch: Some("main".to_string()),
            evidence_raw: "commit:abcdef1234567890".to_string(),
            evidence_meta: Value::Object(Default::default()),
            corroboration_count: 1,
            version: 1,
            superseded_by: None,
            created_at: 1.0,
            updated_at: 1.0,
            anchors: vec![MemoryAnchor {
                anchor_id: "anc_1".to_string(),
                file_path: "src/lib.rs".to_string(),
                symbol_name: Some("run".to_string()),
                canonical_key: Some("src/lib.rs::run#function".to_string()),
                signature_hash: None,
                fp_v1_legacy: Some("v1fp".to_string()),
                fp_v2_ast: None,
                last_state: AnchorState::AnchorUnchanged,
            }],
            conflicts_with: Vec::new(),
            supersedes_candidates: Vec::new(),
            supersedes: Vec::new(),
        };
        let built = existing.anchors.clone();
        let empty_cache = HashMap::new();
        let res = evaluate_local_only_in_tx(
            "Keep lock-free JEV evaluation outside SQLite write locks",
            std::slice::from_ref(&existing),
            &built,
            ShardScope::RevisionBound,
            Some("1111111111111111"),
            &empty_cache,
        );
        assert!(res.is_none(), "must fail closed when git ancestry is uncached");

        let mut warm_cache = HashMap::new();
        warm_cache.insert("abcdef1234567890".to_string(), true);
        let res_cached = evaluate_local_only_in_tx(
            "Keep lock-free JEV evaluation outside SQLite write locks",
            &[existing],
            &built,
            ShardScope::RevisionBound,
            Some("1111111111111111"),
            &warm_cache,
        );
        assert_eq!(
            res_cached.and_then(|e| e.dup_id).as_deref(),
            Some("mem_existing_01")
        );
    }

    #[test]
    fn with_namespace_write_tx_propagates_busy_timeout_on_exclusive_lock() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("state.sqlite");
        let holder = StateDb::open(&db_path, LockWaitBudget::SilentHookMs(15)).unwrap();
        holder.conn().execute_batch("BEGIN EXCLUSIVE;").unwrap();

        let mut contender = StateDb::open(&db_path, LockWaitBudget::SilentHookMs(15)).unwrap();
        let err = with_namespace_write_tx(&mut contender, "git::/tmp/repo/.git", |_tx, _now| {
            Ok(((), true))
        })
        .unwrap_err();
        assert!(matches!(err, MemoryError::Storage(priornoesis_storage::StorageError::BusyTimeout { .. })));
        holder.conn().execute_batch("ROLLBACK;").unwrap();
    }

    fn setup_rollback_delete_db(priv_dir: &std::path::Path) -> std::path::PathBuf {
        priornoesis_core::paths::ensure_private_dir(priv_dir).unwrap();
        let db_path = priv_dir.join("state.sqlite");
        let sdb = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute_batch("PRAGMA journal_mode = DELETE;")
            .unwrap();
        drop(sdb);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }
        db_path
    }

    fn insert_shard_row(
        conn: &Connection,
        id: &str,
        store_key: &str,
        kind: &str,
        statement: &str,
        trust: &str,
        ts: f64,
    ) {
        conn.execute(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'repository', ?5, 'active', 'manual', '{}', 1, 1, ?6, ?6)",
            params![id, store_key, kind, statement, trust, ts],
        )
        .unwrap();
    }

    fn insert_anchor_row(
        conn: &Connection,
        anchor_id: &str,
        shard_id: &str,
        anchor_idx: i64,
        file_path: &str,
        symbol_name: &str,
    ) {
        conn.execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'ANCHOR_UNCHANGED')",
            params![anchor_id, shard_id, anchor_idx, file_path, symbol_name],
        )
        .unwrap();
    }

    #[test]
    fn l4_rc04_bounded_readonly_loader_enforces_byte_exact_ascii_multibyte_and_embedded_nul() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = setup_rollback_delete_db(&tmp.path().join("priv"));
        let sk = "repo:l4_byte_exact";
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")
            .unwrap();

        // 1024 copies of U+00E9 ('é'): char len == 1024, UTF-8 byte len == 2048 > 1024 cap!
        let multibyte_2048: String = "\u{00e9}".repeat(1024);
        assert_eq!(multibyte_2048.chars().count(), 1024);
        assert_eq!(multibyte_2048.len(), 2048);
        insert_shard_row(&conn, "sh_mb", sk, "HIDDEN_INVARIANT", &multibyte_2048, "TENTATIVE", 10.0);
        insert_anchor_row(&conn, "a_mb", "sh_mb", 0, "src/f.py", "fn_a");

        // Embedded NUL ("a\0" + 2048*"b"): SQLite CHAR LENGTH == 1, BLOB len == 2050, INSTR(X'00') > 0!
        let nul_stmt = format!("a\0{}", "b".repeat(2048));
        insert_shard_row(&conn, "sh_nul", sk, "HIDDEN_INVARIANT", &nul_stmt, "TENTATIVE", 11.0);
        insert_anchor_row(&conn, "a_nul", "sh_nul", 0, "src/f.py", "fn_a");

        // Valid ASCII <= 1024 bytes admitted cleanly
        insert_shard_row(&conn, "sh_ok", sk, "HIDDEN_INVARIANT", "valid ascii statement", "TENTATIVE", 12.0);
        insert_anchor_row(&conn, "a_ok", "sh_ok", 0, "src/f.py", "fn_a");
        drop(conn);

        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened"),
        };
        let loaded = load_recall_candidate_shards_bounded_readonly(
            &ro,
            sk,
            &["src/f.py".to_string()],
            false,
            &BoundedReadOnlyMemoryBudgets::default(),
        )
        .unwrap();
        assert_eq!(loaded.shards.len(), 1);
        assert_eq!(loaded.shards[0].shard.id, "sh_ok");
        assert!(loaded.diagnostics.relevant_rows_skipped_by_byte_or_malformed_filter);
        assert!(loaded.diagnostics.truncated_by_budget_or_malformed);
    }

    #[test]
    fn l4_rc04_distinct_shard_admission_exists_no_multi_anchor_starvation_and_no_false_empty_complete() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = setup_rollback_delete_db(&tmp.path().join("priv"));
        let sk = "repo:l4_distinct";
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")
            .unwrap();

        // Shard 1 has 10 anchors, Shard 2 has 1 anchor; max_sql_shard_rows = 2 -> BOTH distinct shards admitted!
        insert_shard_row(&conn, "sh_10a", sk, "HIDDEN_INVARIANT", "ten anchors", "TENTATIVE", 10.0);
        for i in 0..10 {
            insert_anchor_row(&conn, &format!("a10_{i}"), "sh_10a", i, "src/f.py", &format!("s_{i}"));
        }
        insert_shard_row(&conn, "sh_1a", sk, "HIDDEN_INVARIANT", "one anchor", "TENTATIVE", 20.0);
        insert_anchor_row(&conn, "a1_0", "sh_1a", 0, "src/f.py", "s_other");
        drop(conn);

        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened"),
        };
        let b = BoundedReadOnlyMemoryBudgets {
            max_sql_shard_rows: 2,
            ..BoundedReadOnlyMemoryBudgets::default()
        };
        let loaded = load_recall_candidate_shards_bounded_readonly(
            &ro,
            sk,
            &["src/f.py".to_string()],
            false,
            &b,
        )
        .unwrap();
        assert_eq!(loaded.shards.len(), 2);
        let ids: BTreeSet<&str> = loaded.shards.iter().map(|s| s.shard.id.as_str()).collect();
        assert!(ids.contains("sh_10a") && ids.contains("sh_1a"));
        assert!(loaded.diagnostics.per_shard_anchors_truncated);
        assert!(loaded.diagnostics.truncated_by_budget_or_malformed);

        // Separate DB with ONLY oversized statement -> 0 admitted shards, yet skipped probe MUST forbid EmptyComplete!
        let tmp2 = tempfile::TempDir::new().unwrap();
        let db2 = setup_rollback_delete_db(&tmp2.path().join("priv2"));
        let c2 = Connection::open(&db2).unwrap();
        c2.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")
            .unwrap();
        let too_long = "x".repeat(2049);
        insert_shard_row(&c2, "sh_big", sk, "HIDDEN_INVARIANT", &too_long, "TENTATIVE", 5.0);
        insert_anchor_row(&c2, "a_big", "sh_big", 0, "src/f.py", "s");
        drop(c2);
        let ro2 = match StateDb::open_readonly(&db2, LockWaitBudget::DEFAULT_RECALL) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened"),
        };
        let loaded2 = load_recall_candidate_shards_bounded_readonly(
            &ro2,
            sk,
            &["src/f.py".to_string()],
            false,
            &BoundedReadOnlyMemoryBudgets::default(),
        )
        .unwrap();
        assert!(loaded2.shards.is_empty());
        assert!(loaded2.diagnostics.relevant_rows_skipped_by_byte_or_malformed_filter);
        assert!(loaded2.diagnostics.truncated_by_budget_or_malformed);
    }

    #[test]
    fn l4_rc04_bounded_readonly_loader_bounds_anchors_and_1hop_links() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = setup_rollback_delete_db(&tmp.path().join("priv"));
        let sk = "repo:l4_links";
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")
            .unwrap();

        insert_shard_row(&conn, "s_main", sk, "HIDDEN_INVARIANT", "main", "TENTATIVE", 50.0);
        for i in 0..12 {
            insert_anchor_row(&conn, &format!("am_{i}"), "s_main", i, "src/main.py", "m");
        }
        // Create 6 conflict partners linked in 1 hop; with max_links_per_shard=3 & max_conflict_partners_per_shard=2
        for i in 0..6 {
            let pid = format!("s_p{i}");
            insert_shard_row(&conn, &pid, sk, "HIDDEN_INVARIANT", &format!("partner {i}"), "TENTATIVE", 40.0 - i as f64);
            conn.execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES (?1, ?2, 'conflicts_with')",
                params!["s_main", pid],
            )
            .unwrap();
        }
        drop(conn);

        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened"),
        };
        let budgets = BoundedReadOnlyMemoryBudgets {
            max_anchors_per_shard: 5,
            max_links_per_shard: 3,
            max_conflict_partners_per_shard: 2,
            ..BoundedReadOnlyMemoryBudgets::default()
        };
        let loaded = load_recall_candidate_shards_bounded_readonly(
            &ro,
            sk,
            &["src/main.py".to_string()],
            false,
            &budgets,
        )
        .unwrap();
        assert_eq!(loaded.shards.len(), 1);
        assert_eq!(loaded.shards[0].shard.anchors.len(), 5);
        assert!(loaded.diagnostics.per_shard_anchors_truncated);
        assert!(loaded.diagnostics.per_shard_links_truncated);
        assert!(loaded.diagnostics.conflict_partners_truncated);
        assert_eq!(loaded.shards[0].conflict_partner_summaries.len(), 2);
    }

    #[test]
    fn l4_rc04_query_work_timeout_maps_operation_interrupted_to_unavailable() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = setup_rollback_delete_db(&tmp.path().join("priv"));
        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened"),
        };
        let guard = ro.arm_query_work_guard(Duration::from_millis(10));
        std::thread::sleep(Duration::from_millis(35));
        let err = load_recall_candidate_shards_with_guard(
            ro.conn(),
            &guard,
            "repo:any",
            &["src/a.py".to_string()],
            false,
            false,
            &BoundedReadOnlyMemoryBudgets::default(),
        )
        .unwrap_err();
        assert!(matches!(err, BoundedReadOnlyLoadError::QueryWorkBudgetExceeded));
    }

    #[test]
    fn l4_rc04_namespace_isolation_excludes_foreign_store_key_shards() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = setup_rollback_delete_db(&tmp.path().join("priv"));
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")
            .unwrap();

        let target_sk = "repo:conflict_target_01";
        let foreign_sk = "repo:foreign_other_02";
        insert_shard_row(&conn, "S1", target_sk, "HIDDEN_INVARIANT", "Invariant S1 must use mode A", "TENTATIVE", 10.0);
        insert_shard_row(&conn, "S2", target_sk, "HIDDEN_INVARIANT", "Invariant S2 must use mode B", "TENTATIVE", 10.0);
        insert_shard_row(&conn, "S_FOREIGN", foreign_sk, "HIDDEN_INVARIANT", "Foreign store shard must never leak", "TENTATIVE", 10.0);
        insert_shard_row(&conn, "S_FOREIGN_PREF", foreign_sk, "OWNER_PREFERENCE", "Foreign owner pref must never leak", "OWNER_CONFIRMED", 10.0);

        insert_anchor_row(&conn, "anc_s1", "S1", 0, "src/mode.py", "run_mode");
        insert_anchor_row(&conn, "anc_s2", "S2", 0, "src/mode.py", "run_mode");
        insert_anchor_row(&conn, "anc_for", "S_FOREIGN", 0, "src/mode.py", "run_mode");
        conn.execute(
            "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES ('S1', 'S2', 'conflicts_with'), ('S2', 'S1', 'conflicts_with')",
            [],
        )
        .unwrap();
        drop(conn);

        let ro = match StateDb::open_readonly(&db_path, LockWaitBudget::DEFAULT_RECALL) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
            _ => panic!("expected Opened"),
        };
        let loaded = load_recall_candidate_shards_bounded_readonly(
            &ro,
            target_sk,
            &["src/mode.py".to_string()],
            true,
            &BoundedReadOnlyMemoryBudgets::default(),
        )
        .unwrap();
        let ids: BTreeSet<&str> = loaded.shards.iter().map(|s| s.shard.id.as_str()).collect();
        assert_eq!(ids, BTreeSet::from(["S1", "S2"]));
        assert!(!ids.contains("S_FOREIGN"));
        assert!(!ids.contains("S_FOREIGN_PREF"));
        let s1 = loaded.shards.iter().find(|s| s.shard.id == "S1").unwrap();
        let s2 = loaded.shards.iter().find(|s| s.shard.id == "S2").unwrap();
        assert_eq!(s1.conflict_partner_summaries.iter().map(|p| p.partner_id.as_str()).collect::<Vec<_>>(), vec!["S2"]);
        assert_eq!(s2.conflict_partner_summaries.iter().map(|p| p.partner_id.as_str()).collect::<Vec<_>>(), vec!["S1"]);
    }

    #[test]
    fn memory_05b_a3_a6_freshness_fingerprint_bounds_and_isolation() {
        let tmp = tempfile::TempDir::new().unwrap();
        let target_sk = "git::/tmp/repo_05b_target/.git";
        let foreign_sk = "git::/tmp/repo_05b_foreign/.git";

        // A5: Absent DB returns StoreAbsent + state_fingerprint: None without creating files
        let missing_db = tmp.path().join("never_created/state.sqlite");
        let obs_absent = observe_memory_freshness_readonly(
            &missing_db,
            target_sk,
            LockWaitBudget::DEFAULT_RECALL,
            500,
        );
        assert_eq!(
            obs_absent,
            MemoryFreshnessReadResult::Observed(MemoryFreshnessObservation {
                revision: MemoryRevisionObservation::StoreAbsent,
                state_fingerprint: None,
            })
        );
        assert!(!missing_db.exists());
        assert!(!missing_db.parent().unwrap().exists());

        // A3: Two distinct DB histories with IDENTICAL store_key, revision = 1, AND identical
        // memory_store_revisions.updated_at and schema_migrations.applied_at must produce distinct nsfp-v1: fingerprints.
        let db_a = setup_rollback_delete_db(&tmp.path().join("gen_a"));
        let db_b = setup_rollback_delete_db(&tmp.path().join("gen_b"));
        for (db_path, stmt, ts) in [
            (&db_a, "Always use alpha invariant", 100.0),
            (&db_b, "Always use beta invariant", 100.0),
        ] {
            let conn = Connection::open(db_path).unwrap();
            conn.execute_batch(
                "DELETE FROM schema_migrations;
                 INSERT INTO schema_migrations (version, applied_at) VALUES (5, 50.0);
                 INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES ('git::/tmp/repo_05b_target/.git', 1, 200.0);",
            )
            .unwrap();
            insert_shard_row(&conn, "sh_same_id", target_sk, "HIDDEN_INVARIANT", stmt, "TENTATIVE", ts);
            insert_anchor_row(&conn, "anc_same_id", "sh_same_id", 0, "src/lib.rs", "alpha_fn");
        }

        let obs_a = match observe_memory_freshness_readonly(&db_a, target_sk, LockWaitBudget::DEFAULT_RECALL, 500) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_a: {other:?}"),
        };
        let obs_b = match observe_memory_freshness_readonly(&db_b, target_sk, LockWaitBudget::DEFAULT_RECALL, 500) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_b: {other:?}"),
        };
        assert_eq!(obs_a.revision, MemoryRevisionObservation::Present { revision: 1 });
        assert_eq!(obs_b.revision, MemoryRevisionObservation::Present { revision: 1 });
        let fp_a = obs_a.state_fingerprint.expect("fp_a");
        let fp_b = obs_b.state_fingerprint.expect("fp_b");
        assert!(fp_a.starts_with(MEMORY_STATE_FINGERPRINT_PREFIX));
        assert_eq!(fp_a.len(), MEMORY_STATE_FINGERPRINT_PREFIX.len() + 64);
        assert_ne!(fp_a, fp_b, "Distinct DB content at same rev/timestamp must diverge");

        // A6: Adding/mutating foreign namespace does NOT alter target namespace fingerprint
        {
            let conn_a = Connection::open(&db_a).unwrap();
            conn_a.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 42, 999.0)",
                params![foreign_sk],
            )
            .unwrap();
            insert_shard_row(&conn_a, "sh_for", foreign_sk, "HIDDEN_INVARIANT", "Foreign knowledge", "TENTATIVE", 300.0);
        }
        let obs_a_after_foreign = match observe_memory_freshness_readonly(&db_a, target_sk, LockWaitBudget::DEFAULT_RECALL, 500) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_a_after_foreign: {other:?}"),
        };
        assert_eq!(obs_a_after_foreign.state_fingerprint.as_deref(), Some(fp_a.as_str()));

        // A4: SQLite online_backup snapshot vs later mutation & restore
        let backup_path = tmp.path().join("gen_a_bak/state.sqlite");
        {
            let sdb = StateDb::open(&db_a, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.online_backup(&backup_path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&backup_path, std::fs::Permissions::from_mode(0o600));
            }
            let conn = sdb.conn();
            conn.execute(
                "UPDATE memory_store_revisions SET revision = 2, updated_at = 250.0 WHERE store_key = ?1",
                params![target_sk],
            )
            .unwrap();
            insert_shard_row(conn, "sh_later", target_sk, "COSTLY_DEAD_END", "Later dead end", "TENTATIVE", 250.0);
        }
        let obs_mutated = match observe_memory_freshness_readonly(&db_a, target_sk, LockWaitBudget::DEFAULT_RECALL, 500) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_mutated: {other:?}"),
        };
        assert_eq!(obs_mutated.revision, MemoryRevisionObservation::Present { revision: 2 });
        assert_ne!(obs_mutated.state_fingerprint.as_deref(), Some(fp_a.as_str()));
        let obs_backup = match observe_memory_freshness_readonly(&backup_path, target_sk, LockWaitBudget::DEFAULT_RECALL, 500) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_backup: {other:?}"),
        };
        assert_eq!(obs_backup.state_fingerprint.as_deref(), Some(fp_a.as_str()));

        // A5: Namespace with shards and missing revision row fails closed read-only
        let db_no_rev = setup_rollback_delete_db(&tmp.path().join("gen_no_rev"));
        {
            let conn = Connection::open(&db_no_rev).unwrap();
            insert_shard_row(&conn, "sh_orphan", target_sk, "HIDDEN_INVARIANT", "Missing rev row invariant", "TENTATIVE", 10.0);
        }
        let bytes_before = std::fs::read(&db_no_rev).unwrap();
        let obs_no_rev = observe_memory_freshness_readonly(&db_no_rev, target_sk, LockWaitBudget::DEFAULT_RECALL, 500);
        assert_eq!(
            obs_no_rev,
            MemoryFreshnessReadResult::Observed(MemoryFreshnessObservation {
                revision: MemoryRevisionObservation::RevisionRowAbsent {
                    namespace_has_shards: true,
                },
                state_fingerprint: None,
            })
        );
        assert_eq!(std::fs::read(&db_no_rev).unwrap(), bytes_before);

        // A5: Malformed column (NUL byte in statement) & shard bound overrun (> MAX_FRESHNESS_DIGEST_SHARDS) fail closed
        let db_malformed = setup_rollback_delete_db(&tmp.path().join("gen_malformed"));
        {
            let conn = Connection::open(&db_malformed).unwrap();
            conn.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 50.0)",
                params![target_sk],
            )
            .unwrap();
            insert_shard_row(&conn, "sh_nul_fp", target_sk, "HIDDEN_INVARIANT", "bad\0stmt", "TENTATIVE", 10.0);
        }
        let obs_mal = match observe_memory_freshness_readonly(&db_malformed, target_sk, LockWaitBudget::DEFAULT_RECALL, 500) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_mal: {other:?}"),
        };
        assert_eq!(obs_mal.revision, MemoryRevisionObservation::Present { revision: 1 });
        assert_eq!(obs_mal.state_fingerprint, None);

        let db_over_cap = setup_rollback_delete_db(&tmp.path().join("gen_over_cap"));
        {
            let mut conn = Connection::open(&db_over_cap).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 50.0)",
                params![target_sk],
            )
            .unwrap();
            let mut ins = tx
                .prepare(
                    "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                     VALUES (?1, ?2, 'HIDDEN_INVARIANT', 'cap test stmt', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 10.0, 10.0)",
                )
                .unwrap();
            for i in 0..=MAX_FRESHNESS_DIGEST_SHARDS {
                ins.execute(params![format!("sh_{i:05}"), target_sk]).unwrap();
            }
            drop(ins);
            tx.commit().unwrap();
        }
        let obs_over = match observe_memory_freshness_readonly(&db_over_cap, target_sk, LockWaitBudget::DEFAULT_RECALL, 2000) {
            MemoryFreshnessReadResult::Observed(o) => o,
            other => panic!("unexpected obs_over: {other:?}"),
        };
        assert_eq!(obs_over.revision, MemoryRevisionObservation::Present { revision: 1 });
        assert_eq!(obs_over.state_fingerprint, None);
    }

    #[test]
    fn memory_05b_r1_b1_b6_materialization_precheck_and_a4_revision_only_isolation() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sk = "git::/tmp/repo_05b_r1_b/.git";

        // B1 / B6: Small valid namespace runs Pass 1 + Pass 2 and produces nsfp-v1:...
        let db_ok = setup_rollback_delete_db(&tmp.path().join("ok"));
        {
            let conn = Connection::open(&db_ok).unwrap();
            conn.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 100.0)",
                params![sk],
            )
            .unwrap();
            insert_shard_row(&conn, "sh_ok", sk, "HIDDEN_INVARIANT", "Valid invariant", "TENTATIVE", 10.0);
            insert_anchor_row(&conn, "anc_ok", "sh_ok", 0, "src/lib.rs", "fn_ok");
        }
        let (res_ok, st_ok) = observe_memory_freshness_readonly_with_stats(
            &db_ok,
            sk,
            LockWaitBudget::DEFAULT_RECALL,
            500,
        );
        match res_ok {
            MemoryFreshnessReadResult::Observed(obs) => {
                assert_eq!(obs.revision, MemoryRevisionObservation::Present { revision: 1 });
                assert!(obs.state_fingerprint.as_deref().is_some_and(|s| s.starts_with(MEMORY_STATE_FINGERPRINT_PREFIX)));
            }
            other => panic!("unexpected res_ok: {other:?}"),
        }
        assert_eq!(st_ok.fingerprint_passes_started, 1);
        assert!(!st_ok.precheck_rejected);
        assert!(st_ok.payload_rows_fetched >= 2);
        assert!(st_ok.payload_text_bytes_loaded > 0);

        // A4: observe_memory_revision_readonly does NOT start a fingerprint pass
        let before_a4 = read_thread_fingerprint_work_stats();
        let rev_only = observe_memory_revision_readonly(&db_ok, sk, LockWaitBudget::DEFAULT_RECALL, 500);
        assert_eq!(
            rev_only,
            MemoryRevisionReadResult::Observed(MemoryRevisionObservation::Present { revision: 1 })
        );
        let after_a4 = read_thread_fingerprint_work_stats();
        assert_eq!(
            after_a4.fingerprint_passes_started.saturating_sub(before_a4.fingerprint_passes_started),
            0
        );

        // B2 & B5: Single oversized statement (> 16 KiB), oversized evidence_raw (> 16 KiB),
        // or oversized evidence_meta_json (> 64 KiB) is rejected in Pass 1 with payload_rows_fetched == 0
        for (case_name, sql_update) in [
            ("oversized_statement", format!("UPDATE memory_shards SET statement = '{}' WHERE id = 'sh_bad'", "s".repeat(MAX_FRESHNESS_STATEMENT_BYTES + 1))),
            ("oversized_evidence_raw", format!("UPDATE memory_shards SET evidence_raw = '{}' WHERE id = 'sh_bad'", "e".repeat(MAX_FRESHNESS_EVIDENCE_RAW_BYTES + 1))),
            ("oversized_evidence_meta", format!("UPDATE memory_shards SET evidence_meta_json = '{}' WHERE id = 'sh_bad'", "m".repeat(MAX_FRESHNESS_EVIDENCE_META_BYTES + 1))),
        ] {
            let db_b2 = setup_rollback_delete_db(&tmp.path().join(case_name));
            {
                let conn = Connection::open(&db_b2).unwrap();
                conn.execute(
                    "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 100.0)",
                    params![sk],
                )
                .unwrap();
                insert_shard_row(&conn, "sh_bad", sk, "HIDDEN_INVARIANT", "normal stmt", "TENTATIVE", 10.0);
                conn.execute(&sql_update, []).unwrap();
            }
            let (res_b2, st_b2) = observe_memory_freshness_readonly_with_stats(
                &db_b2,
                sk,
                LockWaitBudget::DEFAULT_RECALL,
                500,
            );
            match res_b2 {
                MemoryFreshnessReadResult::Observed(obs) => {
                    assert_eq!(obs.revision, MemoryRevisionObservation::Present { revision: 1 }, "{case_name}");
                    assert_eq!(obs.state_fingerprint, None, "{case_name}");
                }
                other => panic!("{case_name}: unexpected {other:?}"),
            }
            assert_eq!(st_b2.fingerprint_passes_started, 1, "{case_name}");
            assert!(st_b2.precheck_rejected, "{case_name}");
            assert_eq!(st_b2.payload_rows_fetched, 0, "{case_name}: Pass 2 must NOT run");
            assert_eq!(st_b2.payload_text_bytes_loaded, 0, "{case_name}: 0 payload text loaded");
        }

        // B3: Multiple individually acceptable shards whose combined framed size exceeds 8 MiB
        // fail closed in Pass 1 before Pass 2 materializes any payload row
        let db_b3 = setup_rollback_delete_db(&tmp.path().join("b3_aggregate"));
        {
            let mut conn = Connection::open(&db_b3).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 100.0)",
                params![sk],
            )
            .unwrap();
            let meta_60k = format!("{{\"pad\":\"{}\"}}", "x".repeat(60_000));
            assert!(meta_60k.len() <= MAX_FRESHNESS_EVIDENCE_META_BYTES);
            let mut ins = tx
                .prepare(
                    "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                     VALUES (?1, ?2, 'HIDDEN_INVARIANT', 'acceptable individual shard', 'repository', 'TENTATIVE', 'active', 'manual', ?3, 1, 1, 10.0, 10.0)",
                )
                .unwrap();
            // 150 rows * ~60KB > 8 MiB aggregate budget (and < 4096 shard count limit)
            for i in 0..150 {
                ins.execute(params![format!("sh_agg_{i:04}"), sk, &meta_60k]).unwrap();
            }
            drop(ins);
            tx.commit().unwrap();
        }
        let (res_b3, st_b3) = observe_memory_freshness_readonly_with_stats(
            &db_b3,
            sk,
            LockWaitBudget::DEFAULT_RECALL,
            2000,
        );
        match res_b3 {
            MemoryFreshnessReadResult::Observed(obs) => assert_eq!(obs.state_fingerprint, None),
            other => panic!("b3 unexpected: {other:?}"),
        }
        assert!(st_b3.precheck_rejected);
        assert_eq!(st_b3.payload_rows_fetched, 0);
        assert_eq!(st_b3.payload_text_bytes_loaded, 0);

        // B4: Oversized anchor field (> 16 KiB) and oversized link field (> 1 KiB) fail closed in Pass 1
        let db_anc = setup_rollback_delete_db(&tmp.path().join("b4_anc"));
        {
            let conn = Connection::open(&db_anc).unwrap();
            conn.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 100.0)",
                params![sk],
            )
            .unwrap();
            insert_shard_row(&conn, "sh_b4", sk, "HIDDEN_INVARIANT", "Valid shard", "TENTATIVE", 10.0);
            insert_anchor_row(&conn, "anc_b4", "sh_b4", 0, &"p".repeat(MAX_FRESHNESS_ANCHOR_FIELD_BYTES + 1), "sym");
        }
        let (res_anc, st_anc) = observe_memory_freshness_readonly_with_stats(&db_anc, sk, LockWaitBudget::DEFAULT_RECALL, 500);
        assert!(matches!(res_anc, MemoryFreshnessReadResult::Observed(o) if o.state_fingerprint.is_none()));
        assert!(st_anc.precheck_rejected);
        assert_eq!(st_anc.payload_rows_fetched, 0);

        let db_lnk = setup_rollback_delete_db(&tmp.path().join("b4_lnk"));
        {
            let conn = Connection::open(&db_lnk).unwrap();
            conn.execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at) VALUES (?1, 1, 100.0)",
                params![sk],
            )
            .unwrap();
            insert_shard_row(&conn, "sh_b4l", sk, "HIDDEN_INVARIANT", "Valid shard", "TENTATIVE", 10.0);
            conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
            conn.execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES ('sh_b4l', ?1, 'conflicts_with')",
                params![&"d".repeat(MAX_FRESHNESS_ID_FIELD_BYTES + 1)],
            )
            .unwrap();
        }
        let (res_lnk, st_lnk) = observe_memory_freshness_readonly_with_stats(&db_lnk, sk, LockWaitBudget::DEFAULT_RECALL, 500);
        assert!(matches!(res_lnk, MemoryFreshnessReadResult::Observed(o) if o.state_fingerprint.is_none()));
        assert!(st_lnk.precheck_rejected);
        assert_eq!(st_lnk.payload_rows_fetched, 0);
    }
}
