use crate::recall::{format_anchor_display, verify_shard_against_disk_with_resolver};
use crate::store::{load_store_shards, with_namespace_write_tx};
use crate::write_gate::{
    classify_evidence, has_polarity_conflict, normalize_and_validate_statement,
    normalize_statement, validate_import_anchor, validate_kind_anchor_requirement,
};
use crate::{MemoryAnchor, MemoryError, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier};
use jev_core::git::resolve_store_context;
use jev_core::now_unix_secs;
use jev_storage::{LockWaitBudget, StorageManager};
use jev_symbol::{
    AnchorId, AnchorResolver, AnchorState, AnchorVerifyInput, LegacyV1Resolver, SymbolKey,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryStatusSummary {
    pub ok: bool,
    pub code_root: String,
    pub store_key: String,
    pub total_shards: usize,
    pub by_status: BTreeMap<String, usize>,
    pub active_by_kind: BTreeMap<String, usize>,
    pub code_modified_shards: usize,
    pub missing_target_shards: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeReport {
    pub ok: bool,
    pub deleted_shards: usize,
    pub secure: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCandidate {
    pub shard_id: String,
    pub missing_file: String,
    pub symbol: Option<String>,
    pub candidate_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnchorUpgradeReport {
    pub ok: bool,
    pub upgraded: usize,
    pub already_v2: usize,
    pub skipped_modified: usize,
    pub skipped_ambiguous: usize,
    pub skipped_unavailable: usize,
    pub skipped_missing: usize,
    pub skipped_unsupported: usize,
    #[serde(default)]
    pub skipped_stale_cas: usize,
}

struct PendingAnchorUpgrade {
    anchor_id: String,
    shard_id: String,
    expected_file_path: String,
    expected_symbol_name: Option<String>,
    expected_fp_v1_legacy: Option<String>,
    expected_canonical_key: Option<String>,
    expected_signature_hash: Option<String>,
    expected_fp_v2_ast: Option<String>,
    new_canonical_key: String,
    new_signature_hash: Option<String>,
    new_fp_v2_ast: String,
}

pub fn list_shards(
    storage: &StorageManager,
    repo_root: &Path,
    include_all: bool,
) -> Result<Vec<(MemoryShard, AnchorState, &'static str)>, MemoryError> {
    let resolver = LegacyV1Resolver::new();
    list_shards_with_resolver(storage, repo_root, include_all, &resolver)
}

pub fn list_shards_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    include_all: bool,
    resolver: &dyn AnchorResolver,
) -> Result<Vec<(MemoryShard, AnchorState, &'static str)>, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;
    let mut out = Vec::new();
    for s in shards {
        if !include_all && s.status != ShardStatus::Active {
            continue;
        }
        let (vst, vtag) =
            verify_shard_against_disk_with_resolver(&s, &ctx.effective_code_root, resolver);
        out.push((s, vst, vtag));
    }
    Ok(out)
}

pub fn status_summary(
    storage: &StorageManager,
    repo_root: &Path,
) -> Result<MemoryStatusSummary, MemoryError> {
    let resolver = LegacyV1Resolver::new();
    status_summary_with_resolver(storage, repo_root, &resolver)
}

pub fn status_summary_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
) -> Result<MemoryStatusSummary, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;

    let mut by_status = BTreeMap::new();
    let mut active_by_kind = BTreeMap::new();
    let mut modified_count = 0usize;
    let mut missing_count = 0usize;

    for s in &shards {
        *by_status.entry(s.status.as_str().to_string()).or_insert(0) += 1;
        if s.status == ShardStatus::Active {
            *active_by_kind.entry(s.kind.as_str().to_string()).or_insert(0) += 1;
            let (vst, _) =
                verify_shard_against_disk_with_resolver(s, &ctx.effective_code_root, resolver);
            match vst {
                AnchorState::CodeModifiedSinceSaved | AnchorState::PartialAnchorRemoved => {
                    modified_count += 1;
                }
                AnchorState::TargetRemoved => missing_count += 1,
                _ => {}
            }
        }
    }

    Ok(MemoryStatusSummary {
        ok: true,
        code_root: ctx.effective_code_root.to_string_lossy().into_owned(),
        store_key: ctx.store_key,
        total_shards: shards.len(),
        by_status,
        active_by_kind,
        code_modified_shards: modified_count,
        missing_target_shards: missing_count,
    })
}

pub fn forget_shard(
    storage: &StorageManager,
    repo_root: &Path,
    shard_id: &str,
) -> Result<bool, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let sid = shard_id.trim().to_string();
    with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, now| {
        let changed = tx.execute(
            "UPDATE memory_shards SET status = 'forgotten', updated_at = ?3
             WHERE id = ?1 AND store_key = ?2 AND status != 'forgotten'",
            params![&sid, &ctx.store_key, now],
        )?;
        Ok((changed > 0, changed > 0))
    })
}

pub fn purge_shards(
    storage: &StorageManager,
    repo_root: &Path,
    shard_id: Option<&str>,
    secure: bool,
) -> Result<PurgeReport, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let deleted = with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, _now| {
        let count = if let Some(sid) = shard_id {
            tx.execute(
                "DELETE FROM memory_shards WHERE id = ?1 AND store_key = ?2",
                params![sid.trim(), &ctx.store_key],
            )?
        } else {
            tx.execute(
                "DELETE FROM memory_shards WHERE store_key = ?1",
                params![&ctx.store_key],
            )?
        };
        Ok((count, count > 0))
    })?;

    let warning = if secure {
        sdb.secure_vacuum()?;
        Some(
            "SQLite secure_delete + WAL TRUNCATE + VACUUM completed; physical SSD wear-leveling and external OS/cloud backups cannot be forensically guaranteed."
                .to_string(),
        )
    } else {
        None
    };

    Ok(PurgeReport {
        ok: true,
        deleted_shards: deleted,
        secure,
        warning,
    })
}

pub fn prune_shards(storage: &StorageManager, repo_root: &Path) -> Result<usize, MemoryError> {
    let resolver = LegacyV1Resolver::new();
    prune_shards_with_resolver(storage, repo_root, &resolver)
}

pub fn prune_shards_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
) -> Result<usize, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;
    let now = now_unix_secs();
    let mut to_archive = Vec::new();
    for s in &shards {
        if s.status != ShardStatus::Active {
            continue;
        }
        let (vst, _) =
            verify_shard_against_disk_with_resolver(s, &ctx.effective_code_root, resolver);
        if vst == AnchorState::TargetRemoved
            || crate::effective_prune_decay_weight(s, now) < 0.12
        {
            to_archive.push(s.id.clone());
        }
    }
    if to_archive.is_empty() {
        return Ok(0);
    }
    with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, ts| {
        let mut archived = 0usize;
        for sid in &to_archive {
            archived += tx.execute(
                "UPDATE memory_shards SET status = 'archived', updated_at = ?2 WHERE id = ?1 AND status = 'active'",
                params![sid, ts],
            )?;
        }
        Ok((archived, archived > 0))
    })
}

/// Update an anchor's relative `file_path` in-place during relocation while preserving `anchor_id` (P0-01).
pub fn relocate_anchor_file(
    storage: &StorageManager,
    repo_root: &Path,
    anchor_id: &str,
    new_rel_path: &str,
) -> Result<bool, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let aid = anchor_id.trim().to_string();
    let rel = new_rel_path.trim().replace('\\', "/");
    with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, now| {
        let existing_ckey: Option<String> = tx
            .query_row(
                "SELECT ma.canonical_key FROM memory_anchors ma
                 JOIN memory_shards ms ON ms.id = ma.shard_id
                 WHERE ma.anchor_id = ?1 AND ms.store_key = ?2",
                params![&aid, &ctx.store_key],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        let updated_ckey = existing_ckey.map(|ck| match ck.split_once("::") {
            Some((_, rest)) => format!("{rel}::{rest}"),
            None => ck,
        });
        let changed = tx.execute(
            "UPDATE memory_anchors
             SET file_path = ?2, canonical_key = COALESCE(?4, canonical_key), last_state = 'ANCHOR_UNCHANGED'
             WHERE anchor_id = ?1
               AND shard_id IN (SELECT id FROM memory_shards WHERE store_key = ?3)",
            params![&aid, &rel, &ctx.store_key, &updated_ckey],
        )?;
        if changed > 0 {
            tx.execute(
                "UPDATE memory_shards SET updated_at = ?2
                 WHERE id IN (SELECT shard_id FROM memory_anchors WHERE anchor_id = ?1)",
                params![&aid, now],
            )?;
        }
        Ok((changed > 0, changed > 0))
    })
}

pub fn export_shards(
    storage: &StorageManager,
    repo_root: &Path,
    include_all: bool,
) -> Result<Vec<MemoryShard>, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;
    Ok(shards
        .into_iter()
        .filter(|s| include_all || s.status == ShardStatus::Active)
        .collect())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportReport {
    pub ok: bool,
    pub imported_new: usize,
    pub skipped_duplicates: usize,
    pub rejected: usize,
    pub conflicting_detected: usize,
    pub total: usize,
    pub imported_ids: Vec<String>,
    pub duplicate_ids: Vec<String>,
    pub conflicting_ids: Vec<String>,
}

/// Strictly parse JSONL import payloads without silently dropping malformed records
/// or echoing raw rejected line text (which may contain sensitive source snippets/tokens).
pub fn parse_import_jsonl(raw: &str) -> Result<Vec<MemoryShard>, MemoryError> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<MemoryShard>(trimmed) {
            Ok(sh) => out.push(sh),
            Err(err) => {
                let line_no = idx + 1;
                return Err(MemoryError::InvalidInput(format!(
                    "Malformed JSONL shard record at line {line_no}, column {}: {:?} error (expected valid MemoryShard JSON object).",
                    err.column(),
                    err.classify()
                )));
            }
        }
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq)]
struct ValidatedImportAnchor {
    anchor: MemoryAnchor,
    resolved_id_hint: Option<String>,
}

#[derive(Clone, PartialEq)]
struct ValidatedImportShard {
    id: String,
    kind: ShardKind,
    statement: String,
    scope: ShardScope,
    status: ShardStatus,
    source_commit: Option<String>,
    recorded_branch: Option<String>,
    evidence_raw: String,
    claimed_trust: TrustTier,
    corroboration_count: u32,
    version: u32,
    superseded_by: Option<String>,
    created_at: f64,
    anchors: Vec<ValidatedImportAnchor>,
}

impl ValidatedImportShard {
    fn idempotency_signature(
        &self,
    ) -> (
        ShardKind,
        &str,
        ShardScope,
        ShardStatus,
        Vec<(&str, Option<&str>, Option<&str>, Option<&str>)>,
        &str,
    ) {
        let mut ancs: Vec<_> = self
            .anchors
            .iter()
            .map(|a| {
                (
                    a.anchor.file_path.as_str(),
                    a.anchor.symbol_name.as_deref(),
                    a.anchor.canonical_key.as_deref(),
                    a.anchor.fp_v1_legacy.as_deref(),
                )
            })
            .collect();
        ancs.sort();
        (
            self.kind,
            self.statement.as_str(),
            self.scope,
            self.status,
            ancs,
            self.evidence_raw.trim(),
        )
    }
}

fn anchor_state_sql_str(state: AnchorState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "VERIFICATION_UNAVAILABLE".to_string())
}

fn compute_imported_anchor_state(
    anc: &MemoryAnchor,
    code_root: &Path,
    resolver: &dyn AnchorResolver,
    file_cache: &mut HashMap<std::path::PathBuf, Option<Vec<u8>>>,
) -> AnchorState {
    let abs_p = code_root.join(&anc.file_path);
    if !abs_p.is_file() {
        return AnchorState::TargetRemoved;
    }
    let bytes_opt = file_cache
        .entry(abs_p.clone())
        .or_insert_with(|| fs::read(&abs_p).ok());
    let Some(bytes) = bytes_opt.as_deref() else {
        return AnchorState::VerificationUnavailable;
    };
    let input = AnchorVerifyInput {
        rel_path: &anc.file_path,
        symbol_name: anc.symbol_name.as_deref(),
        canonical_key: anc.canonical_key.as_deref(),
        signature_hash: anc.signature_hash.as_deref(),
        fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
        fp_v2_ast: anc.fp_v2_ast.as_deref(),
    };
    resolver.verify_anchor_bytes(&input, bytes).state
}

fn validate_import_batch(
    incoming: &[MemoryShard],
    resolver: &dyn AnchorResolver,
) -> Result<(Vec<ValidatedImportShard>, Vec<String>), MemoryError> {
    let mut unique: Vec<ValidatedImportShard> = Vec::new();
    let mut seen_by_id: HashMap<String, usize> = HashMap::new();
    let mut batch_duplicate_ids: Vec<String> = Vec::new();
    let mut batch_anchor_owners: HashMap<String, String> = HashMap::new();

    for inc in incoming {
        let clean_id = inc.id.trim().to_string();
        if clean_id.is_empty()
            || clean_id.len() > 128
            || clean_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(MemoryError::InvalidInput(
                "Refusing import: shard id must be non-empty, <= 128 chars, and free of whitespace/control chars.".to_string(),
            ));
        }
        if !inc.created_at.is_finite() || inc.created_at < 0.0 {
            return Err(MemoryError::InvalidInput(format!(
                "Refusing import of shard '{clean_id}': invalid non-finite or negative created_at."
            )));
        }

        let clean_stmt = if inc.status == ShardStatus::Active {
            normalize_and_validate_statement(&inc.statement).map_err(|e| {
                MemoryError::InvalidInput(format!(
                    "Refusing active import shard '{clean_id}': {e}"
                ))
            })?
        } else {
            if inc.statement.contains('\0') {
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing import of shard '{clean_id}': statement contains forbidden NUL byte."
                )));
            }
            let norm = normalize_statement(&inc.statement);
            if norm.is_empty() {
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing import of shard '{clean_id}': statement cannot be empty."
                )));
            }
            norm
        };

        let mut val_anchors = Vec::with_capacity(inc.anchors.len());
        let mut shard_anchor_ids = HashSet::new();
        for anc in &inc.anchors {
            let norm_fp = validate_import_anchor(
                &clean_id,
                &anc.file_path,
                anc.signature_hash.as_deref(),
                anc.canonical_key.as_deref(),
                anc.fp_v2_ast.as_deref(),
                resolver,
            )?;
            let trimmed_aid = anc.anchor_id.trim();
            let resolved_id_hint = if trimmed_aid.is_empty() {
                None
            } else {
                if !shard_anchor_ids.insert(trimmed_aid.to_string()) {
                    return Err(MemoryError::InvalidInput(format!(
                        "Refusing import of shard '{clean_id}': duplicate anchor_id '{trimmed_aid}' within shard."
                    )));
                }
                Some(trimmed_aid.to_string())
            };
            let mut norm_anc = anc.clone();
            norm_anc.anchor_id = resolved_id_hint.clone().unwrap_or_default();
            norm_anc.file_path = norm_fp;
            val_anchors.push(ValidatedImportAnchor {
                anchor: norm_anc,
                resolved_id_hint,
            });
        }

        if inc.status == ShardStatus::Active {
            validate_kind_anchor_requirement(inc.kind, val_anchors.len()).map_err(|e| {
                MemoryError::InvalidInput(format!(
                    "Refusing active import shard '{clean_id}': {e}"
                ))
            })?;
        }

        let cand = ValidatedImportShard {
            id: clean_id.clone(),
            kind: inc.kind,
            statement: clean_stmt,
            scope: inc.scope,
            status: inc.status,
            source_commit: inc.source_commit.clone(),
            recorded_branch: inc.recorded_branch.clone(),
            evidence_raw: inc.evidence_raw.clone(),
            claimed_trust: inc.trust,
            corroboration_count: inc.corroboration_count.max(1),
            version: inc.version.max(1),
            superseded_by: inc.superseded_by.clone(),
            created_at: inc.created_at,
            anchors: val_anchors,
        };

        if let Some(&prev_idx) = seen_by_id.get(&clean_id) {
            if unique[prev_idx].idempotency_signature() == cand.idempotency_signature() {
                batch_duplicate_ids.push(clean_id);
                continue;
            }
            return Err(MemoryError::InvalidInput(format!(
                "Refusing import: conflicting duplicate shard id '{clean_id}' within import batch."
            )));
        }

        for va in &cand.anchors {
            if let Some(ref aid) = va.resolved_id_hint {
                if let Some(prev_shard) = batch_anchor_owners.insert(aid.clone(), clean_id.clone())
                {
                    if prev_shard != clean_id {
                        return Err(MemoryError::InvalidInput(format!(
                            "Refusing import of shard '{clean_id}': anchor_id '{aid}' collides within batch."
                        )));
                    }
                }
            }
        }

        seen_by_id.insert(clean_id, unique.len());
        unique.push(cand);
    }

    Ok((unique, batch_duplicate_ids))
}

pub fn import_shards(
    storage: &StorageManager,
    repo_root: &Path,
    incoming: &[MemoryShard],
) -> Result<(usize, usize), MemoryError> {
    let resolver = LegacyV1Resolver::new();
    import_shards_with_resolver(storage, repo_root, incoming, &resolver)
}

pub fn import_shards_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    incoming: &[MemoryShard],
    resolver: &dyn AnchorResolver,
) -> Result<(usize, usize), MemoryError> {
    let rep = import_shards_detailed_with_resolver(storage, repo_root, incoming, resolver)?;
    Ok((rep.imported_new, rep.total))
}

pub fn import_shards_detailed_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    incoming: &[MemoryShard],
    resolver: &dyn AnchorResolver,
) -> Result<ImportReport, MemoryError> {
    let (unique, batch_dup_ids) = validate_import_batch(incoming, resolver)?;
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let existing = load_store_shards(sdb.conn(), &ctx.store_key)?;

    with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, now| {
        let mut report = ImportReport {
            ok: true,
            skipped_duplicates: batch_dup_ids.len(),
            duplicate_ids: batch_dup_ids.clone(),
            ..Default::default()
        };
        let mut active_polarity_pool: Vec<(ShardKind, String, HashSet<String>)> = existing
            .iter()
            .filter(|s| s.status == ShardStatus::Active)
            .map(|s| {
                (
                    s.kind,
                    s.statement.clone(),
                    s.anchors.iter().map(|a| a.file_path.clone()).collect(),
                )
            })
            .collect();
        let mut file_cache: HashMap<std::path::PathBuf, Option<Vec<u8>>> = HashMap::new();

        for inc in &unique {
            let existing_sk: Option<String> = tx
                .query_row(
                    "SELECT store_key FROM memory_shards WHERE id = ?1",
                    params![&inc.id],
                    |r| r.get(0),
                )
                .ok();
            if let Some(found_sk) = existing_sk {
                if found_sk == ctx.store_key {
                    report.skipped_duplicates += 1;
                    report.duplicate_ids.push(inc.id.clone());
                    continue;
                }
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing import of shard '{}': shard id already exists in another repository namespace.",
                    inc.id
                )));
            }

            // Section 5: Re-verify provenance on import; never trust unverified high-trust labels from external JSONL
            let anchor_files: HashSet<String> = inc
                .anchors
                .iter()
                .map(|a| a.anchor.file_path.clone())
                .collect();
            let (reverified_trust, mut re_meta) = classify_evidence(
                &ctx.effective_code_root,
                Some(&inc.evidence_raw),
                &anchor_files,
                false,
            );
            if let Some(obj) = re_meta.as_object_mut() {
                obj.insert("imported".to_string(), serde_json::Value::Bool(true));
                if reverified_trust != inc.claimed_trust {
                    obj.insert(
                        "imported_original_trust".to_string(),
                        serde_json::Value::String(inc.claimed_trust.as_str().to_string()),
                    );
                }
            }
            let meta_s = serde_json::to_string(&re_meta)?;
            tx.execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                  evidence_raw, evidence_meta_json, corroboration_count, version, superseded_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    &inc.id,
                    &ctx.store_key,
                    inc.kind.as_str(),
                    &inc.statement,
                    inc.scope.as_str(),
                    reverified_trust.as_str(),
                    inc.status.as_str(),
                    &inc.source_commit,
                    &inc.recorded_branch,
                    &inc.evidence_raw,
                    &meta_s,
                    inc.corroboration_count,
                    inc.version,
                    &inc.superseded_by,
                    inc.created_at,
                    now,
                ],
            )?;

            for (idx, va) in inc.anchors.iter().enumerate() {
                let anc = &va.anchor;
                let anc_id = match va.resolved_id_hint {
                    Some(ref explicit_id) => explicit_id.clone(),
                    None => AnchorId::generate(
                        &inc.id,
                        &ctx.store_key,
                        &anc.file_path,
                        anc.symbol_name.as_deref(),
                        idx,
                    )
                    .0,
                };
                let existing_anc: Option<String> = tx
                    .query_row(
                        "SELECT shard_id FROM memory_anchors WHERE anchor_id = ?1",
                        params![&anc_id],
                        |r| r.get(0),
                    )
                    .ok();
                if existing_anc.is_some() {
                    return Err(MemoryError::InvalidInput(format!(
                        "Refusing import of shard '{}': anchor_id '{anc_id}' already exists in storage.",
                        inc.id
                    )));
                }
                let anc_state = compute_imported_anchor_state(
                    anc,
                    &ctx.effective_code_root,
                    resolver,
                    &mut file_cache,
                );
                let anc_state_s = anchor_state_sql_str(anc_state);
                tx.execute(
                    "INSERT INTO memory_anchors
                     (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        &anc_id,
                        &inc.id,
                        idx as i64,
                        &anc.file_path,
                        &anc.symbol_name,
                        &anc.canonical_key,
                        &anc.signature_hash,
                        &anc.fp_v1_legacy,
                        &anc.fp_v2_ast,
                        &anc_state_s,
                    ],
                )?;
            }

            if inc.status == ShardStatus::Active {
                let has_conflict = active_polarity_pool.iter().any(|(ek, estmt, efiles)| {
                    *ek == inc.kind
                        && ((anchor_files.is_empty() && efiles.is_empty())
                            || !anchor_files.is_disjoint(efiles))
                        && has_polarity_conflict(&inc.statement, estmt)
                });
                if has_conflict {
                    report.conflicting_detected += 1;
                    report.conflicting_ids.push(inc.id.clone());
                }
                active_polarity_pool.push((inc.kind, inc.statement.clone(), anchor_files));
            }

            report.imported_new += 1;
            report.imported_ids.push(inc.id.clone());
        }

        let total_rows: i64 = tx.query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE store_key = ?1",
            params![&ctx.store_key],
            |r| r.get(0),
        )?;
        report.total = total_rows.max(0) as usize;
        let mutated = report.imported_new > 0;
        Ok((report, mutated))
    })
}

/// Upgrade legacy anchors to AST-v2 on the exact same verified source buffer while preserving `anchor_id` and `fp_v1_legacy`.
pub fn upgrade_legacy_anchors(
    storage: &StorageManager,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
) -> Result<AnchorUpgradeReport, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;

    let mut report = AnchorUpgradeReport {
        ok: true,
        ..Default::default()
    };
    let mut file_cache: HashMap<std::path::PathBuf, Option<Vec<u8>>> = HashMap::new();
    let mut pending_updates: Vec<PendingAnchorUpgrade> = Vec::new();

    for s in &shards {
        if s.status != ShardStatus::Active {
            continue;
        }
        for anc in &s.anchors {
            if anc
                .fp_v2_ast
                .as_deref()
                .map(str::trim)
                .is_some_and(|v| !v.is_empty())
            {
                report.already_v2 += 1;
                continue;
            }
            let rel_f = anc.file_path.trim();
            if rel_f.is_empty() {
                report.skipped_unsupported += 1;
                continue;
            }
            let abs_p = ctx.effective_code_root.join(rel_f);
            if !abs_p.is_file() {
                report.skipped_missing += 1;
                continue;
            }
            let bytes_opt = file_cache
                .entry(abs_p.clone())
                .or_insert_with(|| fs::read(&abs_p).ok());
            let Some(bytes) = bytes_opt.as_deref() else {
                report.skipped_unavailable += 1;
                continue;
            };
            let input = AnchorVerifyInput {
                rel_path: rel_f,
                symbol_name: anc.symbol_name.as_deref(),
                canonical_key: anc.canonical_key.as_deref(),
                signature_hash: anc.signature_hash.as_deref(),
                fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
                fp_v2_ast: None,
            };
            let ver = resolver.verify_anchor_bytes(&input, bytes);
            match ver.state {
                AnchorState::AnchorUnchanged => {
                    if let Some(upg) = ver.upgrade {
                        if !resolver.is_ast_v2_compatible(&upg.fp_v2_ast)
                            || upg
                                .signature_hash
                                .as_deref()
                                .is_some_and(SymbolKey::is_ordinal_sig_hash)
                            || SymbolKey::from_canonical_string(&upg.canonical_key)
                                .is_some_and(|k| k.has_ordinal_discriminator())
                        {
                            report.skipped_ambiguous += 1;
                            continue;
                        }
                        pending_updates.push(PendingAnchorUpgrade {
                            anchor_id: anc.anchor_id.clone(),
                            shard_id: s.id.clone(),
                            expected_file_path: anc.file_path.clone(),
                            expected_symbol_name: anc.symbol_name.clone(),
                            expected_fp_v1_legacy: anc.fp_v1_legacy.clone(),
                            expected_canonical_key: anc.canonical_key.clone(),
                            expected_signature_hash: anc.signature_hash.clone(),
                            expected_fp_v2_ast: anc.fp_v2_ast.clone(),
                            new_canonical_key: upg.canonical_key,
                            new_signature_hash: upg.signature_hash,
                            new_fp_v2_ast: upg.fp_v2_ast,
                        });
                    } else {
                        report.skipped_unsupported += 1;
                    }
                }
                AnchorState::CodeModifiedSinceSaved | AnchorState::PartialAnchorRemoved => {
                    report.skipped_modified += 1;
                }
                AnchorState::AmbiguousTarget => {
                    report.skipped_ambiguous += 1;
                }
                AnchorState::TargetRemoved => {
                    report.skipped_missing += 1;
                }
                AnchorState::VerificationUnavailable | AnchorState::RelocationCandidate => {
                    report.skipped_unavailable += 1;
                }
            }
        }
    }

    if !pending_updates.is_empty() {
        let (updated, stale) = with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, _now| {
            let mut updated = 0usize;
            let mut stale = 0usize;
            for p in &pending_updates {
                let changed = tx.execute(
                    "UPDATE memory_anchors
                     SET canonical_key = ?2,
                         signature_hash = ?3,
                         fp_v2_ast = ?4,
                         last_state = 'ANCHOR_UNCHANGED'
                     WHERE anchor_id = ?1
                       AND shard_id = ?5
                       AND file_path = ?6
                       AND symbol_name IS ?7
                       AND fp_v1_legacy IS ?8
                       AND canonical_key IS ?9
                       AND signature_hash IS ?10
                       AND fp_v2_ast IS ?11
                       AND EXISTS (
                           SELECT 1 FROM memory_shards ms
                           WHERE ms.id = memory_anchors.shard_id
                             AND ms.store_key = ?12
                             AND ms.status = 'active'
                       )",
                    params![
                        &p.anchor_id,
                        &p.new_canonical_key,
                        &p.new_signature_hash,
                        &p.new_fp_v2_ast,
                        &p.shard_id,
                        &p.expected_file_path,
                        &p.expected_symbol_name,
                        &p.expected_fp_v1_legacy,
                        &p.expected_canonical_key,
                        &p.expected_signature_hash,
                        &p.expected_fp_v2_ast,
                        &ctx.store_key,
                    ],
                )?;
                if changed == 1 {
                    updated += 1;
                } else {
                    stale += 1;
                }
            }
            Ok(((updated, stale), updated > 0))
        })?;
        report.upgraded = updated;
        report.skipped_stale_cas = stale;
    }

    Ok(report)
}

/// Explicit-only relocation candidate scanner (`jev memory doctor`). NEVER called on hook hot path (ADR-004).
pub fn doctor_relocations(
    storage: &StorageManager,
    repo_root: &Path,
) -> Result<Vec<DoctorCandidate>, MemoryError> {
    let resolver = LegacyV1Resolver::new();
    doctor_relocations_with_resolver(storage, repo_root, &resolver)
}

pub fn doctor_relocations_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
) -> Result<Vec<DoctorCandidate>, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;
    let mut results = Vec::new();

    // Collect repo files up to depth 5
    let mut repo_files = Vec::new();
    collect_files(&ctx.effective_code_root, &ctx.effective_code_root, 0, 5, &mut repo_files);

    for s in shards {
        if s.status != ShardStatus::Active {
            continue;
        }
        for anc in &s.anchors {
            let abs_p = ctx.effective_code_root.join(&anc.file_path);
            if abs_p.is_file() {
                continue;
            }
            if anc.symbol_name.is_none() && anc.canonical_key.is_none() {
                continue;
            }
            let input = AnchorVerifyInput {
                rel_path: &anc.file_path,
                symbol_name: anc.symbol_name.as_deref(),
                canonical_key: anc.canonical_key.as_deref(),
                signature_hash: anc.signature_hash.as_deref(),
                fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
                fp_v2_ast: anc.fp_v2_ast.as_deref(),
            };
            let mut candidates = Vec::new();
            for (rel, full) in &repo_files {
                if let Ok(bytes) = fs::read(full) {
                    if resolver
                        .matches_relocation_candidate(&input, rel, &bytes)
                        .is_some()
                    {
                        candidates.push(rel.clone());
                    }
                }
                if candidates.len() >= 5 {
                    break;
                }
            }
            if !candidates.is_empty() {
                results.push(DoctorCandidate {
                    shard_id: s.id.clone(),
                    missing_file: anc.file_path.clone(),
                    symbol: anc.symbol_name.clone(),
                    candidate_files: candidates,
                });
            }
        }
    }
    let _ = (TrustTier::Tentative, format_anchor_display);
    Ok(results)
}

fn collect_files(
    root: &Path,
    cur: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<(String, std::path::PathBuf)>,
) {
    if depth > max_depth || out.len() >= 2000 {
        return;
    }
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        if p.is_dir() {
            collect_files(root, &p, depth + 1, max_depth, out);
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                out.push((rel.to_string_lossy().replace('\\', "/"), p));
            }
        }
    }
}
