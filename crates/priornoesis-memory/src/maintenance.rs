use crate::recall::{
    evaluate_shard_applicability_cached, format_anchor_display,
    observe_shard_against_disk_with_resolver_cached, read_contained_anchor_bytes,
    verify_shard_against_disk_with_resolver_cached, ContainedAnchorRead, ShardApplicability,
};
use crate::store::{load_store_shards, with_namespace_write_tx};
use crate::write_gate::{
    classify_evidence, has_polarity_conflict, normalize_and_validate_statement,
    normalize_statement, validate_import_anchor, validate_kind_anchor_requirement,
};
use crate::{MemoryAnchor, MemoryError, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier};
use priornoesis_core::git::{resolve_store_context, AncestryStatus};
use priornoesis_core::now_unix_secs;
use priornoesis_storage::{LockWaitBudget, StorageManager};
use priornoesis_symbol::{
    AnchorId, AnchorResolver, AnchorState, AnchorVerifyInput, LegacyV1Resolver, SymbolKey,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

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
    #[serde(default)]
    pub ambiguous_target_shards: usize,
    #[serde(default)]
    pub verification_unavailable_shards: usize,
    #[serde(default)]
    pub not_applicable_shards: usize,
    #[serde(default)]
    pub uncertain_applicability_shards: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeReport {
    pub ok: bool,
    #[serde(default)]
    pub scope: String,
    pub deleted_shards: usize,
    pub secure: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeScope<'a> {
    SingleId(&'a str),
    AllNamespace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgetOutcome {
    Forgotten,
    AlreadyForgotten,
    NotFoundInNamespace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgetReport {
    pub id: String,
    pub outcome: ForgetOutcome,
    pub forgotten: bool,
    pub previous_status: Option<ShardStatus>,
    pub current_status: Option<ShardStatus>,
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
    let items = list_shards_with_applicability_with_resolver(
        storage,
        repo_root,
        include_all,
        resolver,
    )?;
    Ok(items
        .into_iter()
        .map(|(s, vst, vtag, _)| (s, vst, vtag))
        .collect())
}

pub fn list_shards_with_applicability_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    include_all: bool,
    resolver: &dyn AnchorResolver,
) -> Result<Vec<(MemoryShard, AnchorState, &'static str, ShardApplicability)>, MemoryError> {
    let ctx = resolve_store_context(repo_root);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;
    let mut file_cache: HashMap<(PathBuf, String), ContainedAnchorRead> = HashMap::new();
    let mut child_repos_cache: Option<Vec<PathBuf>> = None;
    let mut ancestry_cache: HashMap<String, AncestryStatus> = HashMap::new();
    let mut out = Vec::new();
    for s in shards {
        if !include_all && s.status != ShardStatus::Active {
            continue;
        }
        let (vst, vtag) = verify_shard_against_disk_with_resolver_cached(
            &s,
            &ctx.effective_code_root,
            resolver,
            &mut file_cache,
            &mut child_repos_cache,
        );
        let (app, _) = evaluate_shard_applicability_cached(
            &s,
            vst,
            &ctx.effective_code_root,
            &mut ancestry_cache,
        );
        out.push((s, vst, vtag, app));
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
    let mut ambiguous_count = 0usize;
    let mut unavailable_count = 0usize;
    let mut not_applicable_count = 0usize;
    let mut uncertain_app_count = 0usize;
    let mut file_cache: HashMap<(PathBuf, String), ContainedAnchorRead> = HashMap::new();
    let mut child_repos_cache: Option<Vec<PathBuf>> = None;
    let mut ancestry_cache: HashMap<String, AncestryStatus> = HashMap::new();

    for s in &shards {
        *by_status.entry(s.status.as_str().to_string()).or_insert(0) += 1;
        if s.status == ShardStatus::Active {
            *active_by_kind.entry(s.kind.as_str().to_string()).or_insert(0) += 1;
            let (vst, _) = verify_shard_against_disk_with_resolver_cached(
                s,
                &ctx.effective_code_root,
                resolver,
                &mut file_cache,
                &mut child_repos_cache,
            );
            match vst {
                AnchorState::CodeModifiedSinceSaved | AnchorState::PartialAnchorRemoved => {
                    modified_count += 1;
                }
                AnchorState::TargetRemoved => missing_count += 1,
                AnchorState::AmbiguousTarget => ambiguous_count += 1,
                AnchorState::VerificationUnavailable | AnchorState::RelocationCandidate => {
                    unavailable_count += 1;
                }
                AnchorState::AnchorUnchanged => {}
            }
            let (app, _) = evaluate_shard_applicability_cached(
                s,
                vst,
                &ctx.effective_code_root,
                &mut ancestry_cache,
            );
            match app {
                ShardApplicability::NotApplicable => not_applicable_count += 1,
                ShardApplicability::Uncertain => uncertain_app_count += 1,
                ShardApplicability::Applicable => {}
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
        ambiguous_target_shards: ambiguous_count,
        verification_unavailable_shards: unavailable_count,
        not_applicable_shards: not_applicable_count,
        uncertain_applicability_shards: uncertain_app_count,
    })
}

pub fn forget_shard_detailed(
    storage: &StorageManager,
    repo_root: &Path,
    shard_id: &str,
) -> Result<ForgetReport, MemoryError> {
    let sid = shard_id.trim().to_string();
    if sid.is_empty() {
        return Err(MemoryError::InvalidInput(
            "forget --id requires a non-empty shard ID".to_string(),
        ));
    }
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, now| {
        let existing: Option<String> = tx
            .query_row(
                "SELECT status FROM memory_shards WHERE id = ?1 AND store_key = ?2",
                params![&sid, &ctx.store_key],
                |r| r.get(0),
            )
            .optional()?;
        let Some(status_str) = existing else {
            return Ok((
                ForgetReport {
                    id: sid.clone(),
                    outcome: ForgetOutcome::NotFoundInNamespace,
                    forgotten: false,
                    previous_status: None,
                    current_status: None,
                },
                false,
            ));
        };
        let prev = match status_str.trim() {
            "active" => ShardStatus::Active,
            "superseded" => ShardStatus::Superseded,
            "archived" => ShardStatus::Archived,
            "forgotten" => ShardStatus::Forgotten,
            other => {
                return Err(MemoryError::InvalidInput(format!(
                    "Unexpected shard status '{other}' for shard '{sid}'"
                )));
            }
        };
        if prev == ShardStatus::Forgotten {
            return Ok((
                ForgetReport {
                    id: sid.clone(),
                    outcome: ForgetOutcome::AlreadyForgotten,
                    forgotten: false,
                    previous_status: Some(ShardStatus::Forgotten),
                    current_status: Some(ShardStatus::Forgotten),
                },
                false,
            ));
        }
        let changed = tx.execute(
            "UPDATE memory_shards SET status = 'forgotten', updated_at = ?3
             WHERE id = ?1 AND store_key = ?2 AND status != 'forgotten'",
            params![&sid, &ctx.store_key, now],
        )?;
        Ok((
            ForgetReport {
                id: sid.clone(),
                outcome: ForgetOutcome::Forgotten,
                forgotten: changed > 0,
                previous_status: Some(prev),
                current_status: Some(ShardStatus::Forgotten),
            },
            changed > 0,
        ))
    })
}

pub fn forget_shard(
    storage: &StorageManager,
    repo_root: &Path,
    shard_id: &str,
) -> Result<bool, MemoryError> {
    if shard_id.trim().is_empty() {
        return Ok(false);
    }
    Ok(forget_shard_detailed(storage, repo_root, shard_id)?.forgotten)
}

pub fn purge_shards_scoped(
    storage: &StorageManager,
    repo_root: &Path,
    scope: PurgeScope<'_>,
    secure: bool,
) -> Result<PurgeReport, MemoryError> {
    let trimmed_id = match scope {
        PurgeScope::SingleId(raw) => {
            let sid = raw.trim();
            if sid.is_empty() {
                return Err(MemoryError::InvalidInput(
                    "purge --id requires a non-empty shard ID".to_string(),
                ));
            }
            Some(sid.to_string())
        }
        PurgeScope::AllNamespace => None,
    };
    let scope_label = if trimmed_id.is_some() {
        "single_id".to_string()
    } else {
        "all_namespace".to_string()
    };
    let ctx = resolve_store_context(repo_root);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;
    if secure {
        sdb.conn()
            .execute_batch("PRAGMA secure_delete = ON;")
            .map_err(priornoesis_storage::StorageError::from)?;
    }
    let deleted = with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, _now| {
        let count = if let Some(ref sid) = trimmed_id {
            tx.execute(
                "DELETE FROM memory_shards WHERE id = ?1 AND store_key = ?2",
                params![sid, &ctx.store_key],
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
        scope: scope_label,
        deleted_shards: deleted,
        secure,
        warning,
    })
}

pub fn purge_shards(
    storage: &StorageManager,
    repo_root: &Path,
    shard_id: Option<&str>,
    secure: bool,
) -> Result<PurgeReport, MemoryError> {
    let scope = match shard_id {
        Some(sid) => PurgeScope::SingleId(sid),
        None => PurgeScope::AllNamespace,
    };
    purge_shards_scoped(storage, repo_root, scope, secure)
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
    let mut file_cache: HashMap<(PathBuf, String), ContainedAnchorRead> = HashMap::new();
    let mut child_repos_cache: Option<Vec<PathBuf>> = None;
    let mut to_archive = Vec::new();
    for s in &shards {
        if s.status != ShardStatus::Active {
            continue;
        }
        let obs = observe_shard_against_disk_with_resolver_cached(
            s,
            &ctx.effective_code_root,
            resolver,
            &mut file_cache,
            &mut child_repos_cache,
        );
        // Archival eligibility requires genuinely missing anchored files (not merely
        // symbol-level TargetRemoved on a present file or VerificationUnavailable/Partial)
        // or, for non-OWNER_PREFERENCE kinds, decay weight below the established 0.12 threshold.
        // Active OWNER_PREFERENCE shards remain durable across age decay until explicitly
        // forgotten, explicitly superseded, or purged (consumer retrieval decay still applies).
        let decay_eligible = s.kind != ShardKind::OwnerPreference
            && crate::effective_prune_decay_weight(s, now) < 0.12;
        if obs.all_anchor_files_absent || decay_eligible {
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
    #[serde(default)]
    pub skipped_divergent_existing: usize,
    pub rejected: usize,
    pub conflicting_detected: usize,
    pub total: usize,
    pub imported_ids: Vec<String>,
    pub duplicate_ids: Vec<String>,
    #[serde(default)]
    pub divergent_existing_ids: Vec<String>,
    pub conflicting_ids: Vec<String>,
}

fn anchor_state_sql_str(state: AnchorState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "VERIFICATION_UNAVAILABLE".to_string())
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

fn clean_opt(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
}

fn normalize_rel_path_for_compare(raw: &str) -> String {
    let trimmed = raw.trim();
    let slash_norm = trimmed.replace('\\', "/");
    let stripped = slash_norm.trim_start_matches("./");
    let mut clean_parts = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(p) => clean_parts.push(p.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return stripped.to_string(),
        }
    }
    if clean_parts.is_empty() {
        stripped.to_string()
    } else {
        clean_parts.join("/")
    }
}

type MaterialAnchorKey = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

#[derive(Clone, PartialEq, Eq)]
struct MaterialEquivalenceKey {
    kind: ShardKind,
    statement: String,
    scope: ShardScope,
    status: ShardStatus,
    source_commit: Option<String>,
    recorded_branch: Option<String>,
    superseded_by: Option<String>,
    evidence_raw: String,
    anchors: Vec<MaterialAnchorKey>,
}

fn canonicalize_anchors_for_equivalence(anchors: &[MemoryAnchor]) -> Vec<MaterialAnchorKey> {
    let mut out: Vec<MaterialAnchorKey> = anchors
        .iter()
        .map(|a| {
            (
                normalize_rel_path_for_compare(&a.file_path),
                clean_opt(a.symbol_name.as_deref()),
                clean_opt(a.canonical_key.as_deref()),
                clean_opt(a.signature_hash.as_deref()),
                clean_opt(a.fp_v1_legacy.as_deref()),
                clean_opt(a.fp_v2_ast.as_deref()),
            )
        })
        .collect();
    out.sort();
    out
}

fn material_equivalence_key_from_shard(s: &MemoryShard) -> MaterialEquivalenceKey {
    MaterialEquivalenceKey {
        kind: s.kind,
        statement: normalize_statement(&s.statement),
        scope: s.scope,
        status: s.status,
        source_commit: clean_opt(s.source_commit.as_deref()),
        recorded_branch: clean_opt(s.recorded_branch.as_deref()),
        superseded_by: clean_opt(s.superseded_by.as_deref()),
        evidence_raw: s.evidence_raw.trim().to_string(),
        anchors: canonicalize_anchors_for_equivalence(&s.anchors),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct ValidatedImportAnchor {
    anchor: MemoryAnchor,
    resolved_id_hint: Option<String>,
}

#[derive(Clone, PartialEq)]
struct ValidatedImportShard {
    record_no: usize,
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
    had_imported_replay_meta: bool,
    within_batch_duplicates: usize,
}

impl ValidatedImportShard {
    fn material_equivalence_key(&self) -> MaterialEquivalenceKey {
        let mut ancs: Vec<MaterialAnchorKey> = self
            .anchors
            .iter()
            .map(|a| {
                (
                    a.anchor.file_path.clone(),
                    clean_opt(a.anchor.symbol_name.as_deref()),
                    clean_opt(a.anchor.canonical_key.as_deref()),
                    clean_opt(a.anchor.signature_hash.as_deref()),
                    clean_opt(a.anchor.fp_v1_legacy.as_deref()),
                    clean_opt(a.anchor.fp_v2_ast.as_deref()),
                )
            })
            .collect();
        ancs.sort();
        MaterialEquivalenceKey {
            kind: self.kind,
            statement: self.statement.clone(),
            scope: self.scope,
            status: self.status,
            source_commit: self.source_commit.clone(),
            recorded_branch: self.recorded_branch.clone(),
            superseded_by: self.superseded_by.clone(),
            evidence_raw: self.evidence_raw.trim().to_string(),
            anchors: ancs,
        }
    }
}

fn compute_imported_anchor_state(
    record_no: usize,
    anchor_no: usize,
    anc: &MemoryAnchor,
    canonical_code_root: &Path,
    resolver: &dyn AnchorResolver,
    file_cache: &mut HashMap<String, ContainedAnchorRead>,
) -> Result<(AnchorState, bool), MemoryError> {
    let cached = file_cache
        .entry(anc.file_path.clone())
        .or_insert_with(|| read_contained_anchor_bytes(canonical_code_root, &anc.file_path));
    match cached {
        ContainedAnchorRead::Present(bytes) => {
            let input = AnchorVerifyInput {
                rel_path: &anc.file_path,
                symbol_name: anc.symbol_name.as_deref(),
                canonical_key: anc.canonical_key.as_deref(),
                signature_hash: anc.signature_hash.as_deref(),
                fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
                fp_v2_ast: anc.fp_v2_ast.as_deref(),
            };
            Ok((resolver.verify_anchor_bytes(&input, bytes).state, false))
        }
        ContainedAnchorRead::Missing => Ok((AnchorState::TargetRemoved, false)),
        ContainedAnchorRead::UnsafePath => Err(MemoryError::InvalidInput(format!(
            "Refusing import record #{record_no} anchor #{anchor_no}: anchor path failed repository containment check (symlink or non-regular target)."
        ))),
        ContainedAnchorRead::Unavailable { platform_limited } => {
            Ok((AnchorState::VerificationUnavailable, *platform_limited))
        }
    }
}

fn validate_import_batch(
    incoming: &[MemoryShard],
    resolver: &dyn AnchorResolver,
) -> Result<Vec<ValidatedImportShard>, MemoryError> {
    let mut unique: Vec<ValidatedImportShard> = Vec::new();
    let mut seen_by_id: HashMap<String, usize> = HashMap::new();
    let mut batch_anchor_owners: HashMap<String, (String, usize)> = HashMap::new();

    for (idx, inc) in incoming.iter().enumerate() {
        let record_no = idx + 1;
        let clean_id = inc.id.trim().to_string();
        if clean_id.is_empty()
            || clean_id.len() > 128
            || clean_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(MemoryError::InvalidInput(format!(
                "Refusing import record #{record_no}: shard id must be non-empty, <= 128 chars, and free of whitespace/control chars."
            )));
        }
        if !inc.created_at.is_finite() || inc.created_at < 0.0 {
            return Err(MemoryError::InvalidInput(format!(
                "Refusing import record #{record_no}: invalid non-finite or negative created_at."
            )));
        }

        let clean_stmt = if inc.status == ShardStatus::Active {
            normalize_and_validate_statement(&inc.statement).map_err(|e| {
                MemoryError::InvalidInput(format!(
                    "Refusing active import record #{record_no}: {e}"
                ))
            })?
        } else {
            if inc.statement.contains('\0') {
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing import record #{record_no}: statement contains forbidden NUL byte."
                )));
            }
            let norm = normalize_statement(&inc.statement);
            if norm.is_empty() {
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing import record #{record_no}: statement cannot be empty."
                )));
            }
            norm
        };

        let mut val_anchors = Vec::with_capacity(inc.anchors.len());
        let mut shard_anchor_ids = HashSet::new();
        for (aidx, anc) in inc.anchors.iter().enumerate() {
            let anchor_no = aidx + 1;
            // Portable interchange normalizes empty/whitespace fp_v2_ast strings to None while preserving
            // strict AST-v2 compatibility enforcement on non-empty values and ordinary write paths.
            let norm_fp2 = clean_opt(anc.fp_v2_ast.as_deref());
            let norm_fp = validate_import_anchor(
                record_no,
                anchor_no,
                &anc.file_path,
                anc.signature_hash.as_deref(),
                anc.canonical_key.as_deref(),
                norm_fp2.as_deref(),
                resolver,
            )?;
            let trimmed_aid = anc.anchor_id.trim();
            let resolved_id_hint = if trimmed_aid.is_empty() {
                None
            } else {
                if !shard_anchor_ids.insert(trimmed_aid.to_string()) {
                    return Err(MemoryError::InvalidInput(format!(
                        "Refusing import record #{record_no} anchor #{anchor_no}: duplicate anchor_id within record."
                    )));
                }
                Some(trimmed_aid.to_string())
            };
            let mut norm_anc = anc.clone();
            norm_anc.anchor_id = resolved_id_hint.clone().unwrap_or_default();
            norm_anc.file_path = norm_fp;
            norm_anc.fp_v2_ast = norm_fp2;
            val_anchors.push(ValidatedImportAnchor {
                anchor: norm_anc,
                resolved_id_hint,
            });
        }

        if inc.status == ShardStatus::Active {
            validate_kind_anchor_requirement(inc.kind, val_anchors.len()).map_err(|e| {
                MemoryError::InvalidInput(format!(
                    "Refusing active import record #{record_no}: {e}"
                ))
            })?;
        }

        let cand = ValidatedImportShard {
            record_no,
            id: clean_id.clone(),
            kind: inc.kind,
            statement: clean_stmt,
            scope: inc.scope,
            status: inc.status,
            source_commit: clean_opt(inc.source_commit.as_deref()),
            recorded_branch: clean_opt(inc.recorded_branch.as_deref()),
            evidence_raw: inc.evidence_raw.clone(),
            claimed_trust: inc.trust,
            corroboration_count: inc.corroboration_count.max(1),
            version: inc.version.max(1),
            superseded_by: clean_opt(inc.superseded_by.as_deref()),
            created_at: inc.created_at,
            anchors: val_anchors,
            had_imported_replay_meta: inc.evidence_meta.as_object().is_some_and(|m| {
                m.keys()
                    .any(|k| k.starts_with("distill_replay_") || k == "distill_source_capsule_blake3")
            }),
            within_batch_duplicates: 0,
        };

        if let Some(&prev_idx) = seen_by_id.get(&clean_id) {
            if unique[prev_idx].material_equivalence_key() == cand.material_equivalence_key() {
                unique[prev_idx].within_batch_duplicates += 1;
                continue;
            }
            return Err(MemoryError::InvalidInput(format!(
                "Refusing import record #{record_no}: conflicting duplicate shard id within import batch (conflicts with record #{}).",
                unique[prev_idx].record_no
            )));
        }

        for (aidx, va) in cand.anchors.iter().enumerate() {
            let anchor_no = aidx + 1;
            if let Some(ref aid) = va.resolved_id_hint {
                if let Some((prev_shard, prev_record_no)) = batch_anchor_owners.get(aid) {
                    if prev_shard != &clean_id {
                        return Err(MemoryError::InvalidInput(format!(
                            "Refusing import record #{record_no} anchor #{anchor_no}: anchor_id collides with import record #{prev_record_no}."
                        )));
                    }
                } else {
                    batch_anchor_owners.insert(aid.clone(), (clean_id.clone(), record_no));
                }
            }
        }

        seen_by_id.insert(clean_id, unique.len());
        unique.push(cand);
    }

    Ok(unique)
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
    let unique = validate_import_batch(incoming, resolver)?;
    let ctx = resolve_store_context(repo_root);
    let canonical_code_root =
        fs::canonicalize(&ctx.effective_code_root).unwrap_or_else(|_| ctx.effective_code_root.clone());
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)?;

    with_namespace_write_tx(&mut sdb, &ctx.store_key, |tx, now| {
        // Transactional snapshot inside BEGIN IMMEDIATE prevents stale concurrent skip/polarity drift.
        let existing = load_store_shards(tx, &ctx.store_key)?;
        let existing_by_id: HashMap<String, MaterialEquivalenceKey> = existing
            .iter()
            .map(|s| (s.id.clone(), material_equivalence_key_from_shard(s)))
            .collect();
        let mut report = ImportReport {
            ok: true,
            ..Default::default()
        };
        let mut active_polarity_pool: Vec<(ShardKind, String, HashSet<String>)> = existing
            .iter()
            .filter(|s| s.status == ShardStatus::Active)
            .map(|s| {
                (
                    s.kind,
                    s.statement.clone(),
                    s.anchors
                        .iter()
                        .map(|a| normalize_rel_path_for_compare(&a.file_path))
                        .collect(),
                )
            })
            .collect();
        let mut file_cache: HashMap<String, ContainedAnchorRead> = HashMap::new();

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
                    let occurrences = 1 + inc.within_batch_duplicates;
                    let is_equivalent = existing_by_id
                        .get(&inc.id)
                        .is_some_and(|ex| *ex == inc.material_equivalence_key());
                    if is_equivalent {
                        report.skipped_duplicates += occurrences;
                        for _ in 0..occurrences {
                            report.duplicate_ids.push(inc.id.clone());
                        }
                    } else {
                        report.skipped_divergent_existing += occurrences;
                        for _ in 0..occurrences {
                            report.divergent_existing_ids.push(inc.id.clone());
                        }
                    }
                    continue;
                }
                return Err(MemoryError::InvalidInput(format!(
                    "Refusing import record #{}: shard id already exists in another repository namespace.",
                    inc.record_no
                )));
            }

            let mut prepared_anchors = Vec::with_capacity(inc.anchors.len());
            let mut any_platform_limited = false;
            for (idx, va) in inc.anchors.iter().enumerate() {
                let anchor_no = idx + 1;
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
                        "Refusing import record #{} anchor #{anchor_no}: anchor_id already exists in storage.",
                        inc.record_no
                    )));
                }
                let (anc_state, platform_limited) = compute_imported_anchor_state(
                    inc.record_no,
                    anchor_no,
                    anc,
                    &canonical_code_root,
                    resolver,
                    &mut file_cache,
                )?;
                if platform_limited {
                    any_platform_limited = true;
                }
                prepared_anchors.push((anc_id, idx as i64, anc, anchor_state_sql_str(anc_state)));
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
                if inc.had_imported_replay_meta {
                    obj.insert(
                        "imported_replay_metadata_stripped".to_string(),
                        serde_json::Value::Bool(true),
                    );
                }
                if reverified_trust != inc.claimed_trust {
                    obj.insert(
                        "imported_original_trust".to_string(),
                        serde_json::Value::String(inc.claimed_trust.as_str().to_string()),
                    );
                }
                if any_platform_limited {
                    obj.insert(
                        "anchor_verification_limitation".to_string(),
                        serde_json::Value::String(
                            "contained_nofollow_unavailable_on_platform".to_string(),
                        ),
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

            for (anc_id, anc_idx, anc, anc_state_s) in prepared_anchors {
                tx.execute(
                    "INSERT INTO memory_anchors
                     (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        &anc_id,
                        &inc.id,
                        anc_idx,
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
            if inc.within_batch_duplicates > 0 {
                report.skipped_duplicates += inc.within_batch_duplicates;
                for _ in 0..inc.within_batch_duplicates {
                    report.duplicate_ids.push(inc.id.clone());
                }
            }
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

    let canonical_code_root =
        fs::canonicalize(&ctx.effective_code_root).unwrap_or_else(|_| ctx.effective_code_root.clone());
    let mut report = AnchorUpgradeReport {
        ok: true,
        ..Default::default()
    };
    let mut file_cache: HashMap<String, ContainedAnchorRead> = HashMap::new();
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
            let cached = file_cache
                .entry(rel_f.to_string())
                .or_insert_with(|| read_contained_anchor_bytes(&canonical_code_root, rel_f));
            let bytes = match cached {
                ContainedAnchorRead::Present(b) => b.as_slice(),
                ContainedAnchorRead::Missing => {
                    report.skipped_missing += 1;
                    continue;
                }
                ContainedAnchorRead::UnsafePath | ContainedAnchorRead::Unavailable { .. } => {
                    report.skipped_unavailable += 1;
                    continue;
                }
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

/// Explicit-only relocation candidate scanner (`priornoesis memory doctor`). NEVER called on hook hot path (ADR-004).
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
    let canonical_code_root =
        fs::canonicalize(&ctx.effective_code_root).unwrap_or_else(|_| ctx.effective_code_root.clone());
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let shards = load_store_shards(sdb.conn(), &ctx.store_key)?;
    let mut results = Vec::new();

    // Collect repo files up to depth 5 (skipping symlinks)
    let mut repo_files = Vec::new();
    collect_files(&canonical_code_root, &canonical_code_root, 0, 5, &mut repo_files);
    let mut file_cache: HashMap<String, ContainedAnchorRead> = HashMap::new();

    for s in shards {
        if s.status != ShardStatus::Active {
            continue;
        }
        for anc in &s.anchors {
            let rel_f = anc.file_path.trim();
            if rel_f.is_empty() {
                continue;
            }
            let is_missing = {
                let entry = file_cache
                    .entry(rel_f.to_string())
                    .or_insert_with(|| read_contained_anchor_bytes(&canonical_code_root, rel_f));
                matches!(entry, ContainedAnchorRead::Missing)
            };
            if !is_missing {
                continue;
            }
            if anc.symbol_name.is_none() && anc.canonical_key.is_none() {
                continue;
            }
            let input = AnchorVerifyInput {
                rel_path: rel_f,
                symbol_name: anc.symbol_name.as_deref(),
                canonical_key: anc.canonical_key.as_deref(),
                signature_hash: anc.signature_hash.as_deref(),
                fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
                fp_v2_ast: anc.fp_v2_ast.as_deref(),
            };
            let mut candidates = Vec::new();
            for rel in &repo_files {
                let entry = file_cache
                    .entry(rel.clone())
                    .or_insert_with(|| read_contained_anchor_bytes(&canonical_code_root, rel));
                if let ContainedAnchorRead::Present(bytes) = entry {
                    if resolver
                        .matches_relocation_candidate(&input, rel, bytes)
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
    out: &mut Vec<String>,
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
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            collect_files(root, &p, depth + 1, max_depth, out);
        } else if md.is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}
