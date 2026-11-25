use crate::store::load_recall_candidate_shards;
use crate::write_gate::{has_polarity_conflict, jaccard, normalize_anchor_file};
use crate::{
    decay_weight, MemoryError, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier,
    MAX_HOOK_FILE_SHARDS, MAX_SESSION_PREF_SHARDS,
};
use jev_core::git::{
    check_git_ancestry, discover_child_git_repos, resolve_store_context, AncestryStatus,
};
use jev_core::session::resolve_session_identity;
use jev_core::{now_unix_secs, DeliveryScope, HostSessionKey, Platform};
use jev_storage::{CacheDb, LockWaitBudget, StorageManager};
use jev_symbol::{
    clean_symbol_name, AnchorResolver, AnchorState, AnchorVerifyInput, LegacyV1Resolver,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct RecallQuery {
    pub repo_root: PathBuf,
    pub primary_files: HashMap<String, HashSet<String>>,
    pub neighbor_files: HashSet<String>,
    pub community_files: HashSet<String>,
    pub goal_text: String,
    pub include_preferences: bool,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecalledShard {
    pub id: String,
    pub kind: ShardKind,
    pub statement: String,
    pub trust: TrustTier,
    pub scope: ShardScope,
    pub applicability: String,
    pub conflict: bool,
    pub conflict_partners: Vec<String>,
    pub verification_state: AnchorState,
    pub verification_tag: String,
    pub anchor_display: String,
    pub score: f64,
    pub state_sig: String,
    pub store_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveredShardRef {
    pub id: String,
    pub store_key: String,
    pub state_sig: String,
    pub conflict_partners: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HookRecallResult {
    pub banner: String,
    pub delivered_shards: Vec<DeliveredShardRef>,
    pub compact_epoch: Option<i64>,
    pub suppressed_count: usize,
}

pub fn anchor_tag_for_state(state: AnchorState) -> &'static str {
    match state {
        AnchorState::AnchorUnchanged => "[ANCHOR_UNCHANGED]",
        AnchorState::CodeModifiedSinceSaved => {
            "[CODE_MODIFIED_SINCE_SAVED — re-read live function before trusting]"
        }
        AnchorState::PartialAnchorRemoved => "[PARTIAL_ANCHOR_REMOVED]",
        AnchorState::TargetRemoved => "[TARGET_REMOVED]",
        AnchorState::RelocationCandidate => "[RELOCATION_CANDIDATE]",
        AnchorState::AmbiguousTarget => "[AMBIGUOUS_TARGET]",
        AnchorState::VerificationUnavailable => "[VERIFICATION_UNAVAILABLE]",
    }
}

/// Multi-anchor disk verification implementing IBC #2 (`PARTIAL_ANCHOR_REMOVED`).
pub fn verify_shard_against_disk(shard: &MemoryShard, repo_root: &Path) -> (AnchorState, &'static str) {
    let resolver = LegacyV1Resolver::new();
    verify_shard_against_disk_with_resolver(shard, repo_root, &resolver)
}

pub fn verify_shard_against_disk_with_resolver(
    shard: &MemoryShard,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
) -> (AnchorState, &'static str) {
    let mut file_cache: HashMap<PathBuf, Option<Vec<u8>>> = HashMap::new();
    verify_shard_against_disk_with_resolver_cached(shard, repo_root, resolver, &mut file_cache)
}

fn verify_shard_against_disk_with_resolver_cached(
    shard: &MemoryShard,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
    file_cache: &mut HashMap<PathBuf, Option<Vec<u8>>>,
) -> (AnchorState, &'static str) {
    if shard.anchors.is_empty() {
        return (AnchorState::AnchorUnchanged, "[NO_CODE_ANCHOR]");
    }

    let mut existing_count = 0usize;
    let mut missing_count = 0usize;
    let mut any_modified = false;
    let mut any_ambiguous = false;
    let mut any_unavailable = false;

    for anc in &shard.anchors {
        let rel_f = anc.file_path.trim();
        if rel_f.is_empty() {
            continue;
        }
        let mut cand_path = repo_root.join(rel_f);
        if !cand_path.is_file() {
            for (_, croot) in discover_child_git_repos(repo_root, 2) {
                let alt = croot.join(rel_f);
                if alt.is_file() {
                    cand_path = alt;
                    break;
                }
            }
        }
        if !cand_path.is_file() {
            missing_count += 1;
            continue;
        }
        existing_count += 1;
        let bytes_opt = file_cache
            .entry(cand_path.clone())
            .or_insert_with(|| fs::read(&cand_path).ok());
        let Some(bytes) = bytes_opt.as_deref() else {
            any_unavailable = true;
            continue;
        };
        let sym = clean_symbol_name(anc.symbol_name.as_deref());
        let sym_opt = (!sym.is_empty()).then_some(sym.as_str());
        let input = AnchorVerifyInput {
            rel_path: rel_f,
            symbol_name: sym_opt,
            canonical_key: anc.canonical_key.as_deref(),
            signature_hash: anc.signature_hash.as_deref(),
            fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
            fp_v2_ast: anc.fp_v2_ast.as_deref(),
        };
        match resolver.verify_anchor_bytes(&input, bytes).state {
            AnchorState::AnchorUnchanged => {}
            AnchorState::CodeModifiedSinceSaved => any_modified = true,
            AnchorState::AmbiguousTarget => any_ambiguous = true,
            AnchorState::VerificationUnavailable => any_unavailable = true,
            AnchorState::TargetRemoved => missing_count += 1,
            _ => any_modified = true,
        }
    }

    if existing_count == 0 {
        return (AnchorState::TargetRemoved, "[TARGET_REMOVED]");
    }
    if missing_count > 0 {
        return (
            AnchorState::PartialAnchorRemoved,
            "[PARTIAL_ANCHOR_REMOVED]",
        );
    }
    if any_modified {
        return (
            AnchorState::CodeModifiedSinceSaved,
            "[CODE_MODIFIED_SINCE_SAVED — re-read live function before trusting]",
        );
    }
    if any_ambiguous {
        return (AnchorState::AmbiguousTarget, "[AMBIGUOUS_TARGET]");
    }
    if any_unavailable {
        return (
            AnchorState::VerificationUnavailable,
            "[VERIFICATION_UNAVAILABLE]",
        );
    }
    (AnchorState::AnchorUnchanged, "[ANCHOR_UNCHANGED]")
}

fn evaluate_applicability(
    shard: &MemoryShard,
    anchor_state: AnchorState,
    repo_root: &Path,
) -> &'static str {
    if shard.scope == ShardScope::Repository {
        return if matches!(anchor_state, AnchorState::AnchorUnchanged) {
            "APPLICABLE"
        } else {
            "UNCERTAIN"
        };
    }

    let ancestry = shard
        .source_commit
        .as_deref()
        .map(|sha| check_git_ancestry(repo_root, sha, "HEAD"))
        .unwrap_or(AncestryStatus::Unknown);

    if anchor_state == AnchorState::AnchorUnchanged {
        return if ancestry == AncestryStatus::Ancestor {
            "APPLICABLE"
        } else {
            "UNCERTAIN"
        };
    }
    if matches!(
        anchor_state,
        AnchorState::CodeModifiedSinceSaved | AnchorState::PartialAnchorRemoved
    ) && ancestry == AncestryStatus::NonAncestor
    {
        return "NOT_APPLICABLE";
    }
    "UNCERTAIN"
}

pub fn format_anchor_display(shard: &MemoryShard) -> String {
    if shard.anchors.is_empty() {
        return "repo-wide".to_string();
    }
    shard
        .anchors
        .iter()
        .take(2)
        .map(|a| match &a.symbol_name {
            Some(s) if !s.is_empty() => format!("{}::{s}", a.file_path),
            _ => a.file_path.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn recall_shards(
    storage: &StorageManager,
    query: &RecallQuery,
) -> Result<Vec<RecalledShard>, MemoryError> {
    let resolver = LegacyV1Resolver::new();
    recall_shards_with_resolver(storage, query, &resolver)
}

pub fn recall_shards_with_resolver(
    storage: &StorageManager,
    query: &RecallQuery,
    resolver: &dyn AnchorResolver,
) -> Result<Vec<RecalledShard>, MemoryError> {
    let store_ctx = resolve_store_context(&query.repo_root);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL)?;
    let mut candidate_files: HashSet<String> = query.primary_files.keys().cloned().collect();
    candidate_files.extend(query.neighbor_files.iter().cloned());
    candidate_files.extend(query.community_files.iter().cloned());
    let shards = load_recall_candidate_shards(
        sdb.conn(),
        &store_ctx.store_key,
        &candidate_files,
        query.include_preferences,
    )?;
    if shards.is_empty() {
        return Ok(Vec::new());
    }

    let now = now_unix_secs();

    struct Cand {
        shard: MemoryShard,
        anchor_state: AnchorState,
        anchor_tag: &'static str,
        applicability: &'static str,
        score: f64,
        conflict: bool,
    }

    let mut file_cache: HashMap<PathBuf, Option<Vec<u8>>> = HashMap::new();
    let mut cands = Vec::new();
    for s in shards {
        if s.status != ShardStatus::Active {
            continue;
        }
        if s.kind == ShardKind::OwnerPreference && !query.include_preferences {
            continue;
        }

        let mut structural = if s.kind == ShardKind::OwnerPreference && query.include_preferences {
            0.65_f64
        } else {
            0.0_f64
        };

        for anc in &s.anchors {
            let af = &anc.file_path;
            let asym = clean_symbol_name(anc.symbol_name.as_deref())
                .rsplit('.')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(matched_syms) = query.primary_files.get(af) {
                if !asym.is_empty() && matched_syms.contains(&asym) {
                    structural = structural.max(1.0);
                } else {
                    structural = structural.max(0.82);
                }
            } else if query.neighbor_files.contains(af) {
                structural = structural.max(0.56);
            } else if query.community_files.contains(af) {
                structural = structural.max(0.42);
            }
        }

        if structural <= 0.0 {
            continue;
        }

        let (anchor_state, anchor_tag) = verify_shard_against_disk_with_resolver_cached(
            &s,
            &store_ctx.effective_code_root,
            resolver,
            &mut file_cache,
        );
        if anchor_state == AnchorState::TargetRemoved {
            continue;
        }

        let applicability = evaluate_applicability(&s, anchor_state, &store_ctx.effective_code_root);
        if applicability == "NOT_APPLICABLE" {
            continue;
        }

        let lex_bonus = if !query.goal_text.trim().is_empty() {
            (jaccard(&query.goal_text, &s.statement) * 0.6).min(0.22)
        } else {
            0.0
        };
        let age_days = ((now - s.updated_at).max(0.0)) / 86_400.0;
        let fresh_mult = decay_weight(s.trust, age_days, s.corroboration_count);
        let mod_penalty = if matches!(
            anchor_state,
            AnchorState::CodeModifiedSinceSaved | AnchorState::PartialAnchorRemoved
        ) {
            0.85
        } else {
            1.0
        };
        let score = (((structural + lex_bonus) * fresh_mult * mod_penalty) * 10000.0).round() / 10000.0;

        cands.push(Cand {
            shard: s,
            anchor_state,
            anchor_tag,
            applicability,
            score,
            conflict: false,
        });
    }

    if cands.is_empty() {
        return Ok(Vec::new());
    }

    let by_id: HashMap<String, usize> = cands
        .iter()
        .enumerate()
        .map(|(i, c)| (c.shard.id.clone(), i))
        .collect();
    let mut suppressed_ids = HashSet::new();

    // Conditional supersedes_candidates check (H07)
    for idx in 0..cands.len() {
        let targets = cands[idx].shard.supersedes_candidates.clone();
        for tgt_id in targets {
            if tgt_id == cands[idx].shard.id {
                continue;
            }
            let Some(&t_idx) = by_id.get(&tgt_id) else {
                continue;
            };
            let in_conflict = cands[idx].shard.conflicts_with.contains(&tgt_id)
                || cands[t_idx]
                    .shard
                    .conflicts_with
                    .contains(&cands[idx].shard.id);
            if in_conflict
                || cands[idx].shard.trust.authority_rank()
                    < cands[t_idx].shard.trust.authority_rank()
            {
                cands[idx].conflict = true;
                cands[t_idx].conflict = true;
                continue;
            }
            let mut can_suppress = false;
            if cands[idx].applicability == "APPLICABLE" {
                if cands[t_idx].applicability != "APPLICABLE" {
                    can_suppress = true;
                } else if cands[idx].shard.scope == ShardScope::RevisionBound
                    && cands[t_idx].shard.scope == ShardScope::RevisionBound
                {
                    if let (Some(c_sha), Some(t_sha)) = (
                        cands[idx].shard.source_commit.as_deref(),
                        cands[t_idx].shard.source_commit.as_deref(),
                    ) {
                        if check_git_ancestry(&store_ctx.effective_code_root, t_sha, c_sha)
                            == AncestryStatus::Ancestor
                        {
                            can_suppress = true;
                        }
                    }
                } else if cands[idx].shard.scope == ShardScope::Repository {
                    can_suppress = true;
                }
            }
            if can_suppress {
                suppressed_ids.insert(tgt_id);
            } else {
                cands[idx].conflict = true;
                cands[t_idx].conflict = true;
            }
        }
    }

    let mut remaining: Vec<Cand> = cands
        .into_iter()
        .filter(|c| !suppressed_ids.contains(&c.shard.id))
        .collect();
    let rem_idx: HashMap<String, usize> = remaining
        .iter()
        .enumerate()
        .map(|(i, c)| (c.shard.id.clone(), i))
        .collect();
    let mut conflict_partners: HashMap<String, BTreeSet<String>> = remaining
        .iter()
        .map(|c| (c.shard.id.clone(), BTreeSet::new()))
        .collect();

    let link_conflict = |id_a: &str,
                         id_b: &str,
                         rem: &mut [Cand],
                         cp: &mut HashMap<String, BTreeSet<String>>| {
        if id_a == id_b {
            return;
        }
        if let (Some(&ia), Some(&ib)) = (rem_idx.get(id_a), rem_idx.get(id_b)) {
            rem[ia].conflict = true;
            rem[ib].conflict = true;
            cp.entry(id_a.to_string())
                .or_default()
                .insert(id_b.to_string());
            cp.entry(id_b.to_string())
                .or_default()
                .insert(id_a.to_string());
        }
    };

    for i in 0..remaining.len() {
        let id_a = remaining[i].shard.id.clone();
        let cw = remaining[i].shard.conflicts_with.clone();
        let sc = remaining[i].shard.supersedes_candidates.clone();
        for cid in cw {
            link_conflict(&id_a, &cid, &mut remaining, &mut conflict_partners);
        }
        for tid in sc {
            link_conflict(&id_a, &tid, &mut remaining, &mut conflict_partners);
        }
    }
    for i in 0..remaining.len() {
        for j in (i + 1)..remaining.len() {
            if has_polarity_conflict(&remaining[i].shard.statement, &remaining[j].shard.statement) {
                let id_a = remaining[i].shard.id.clone();
                let id_b = remaining[j].shard.id.clone();
                link_conflict(&id_a, &id_b, &mut remaining, &mut conflict_partners);
            }
        }
    }

    // Multi-branch conflict detection on same anchor (R2-18)
    let mut by_anchor: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, c) in remaining.iter().enumerate() {
        let disp = format_anchor_display(&c.shard);
        if disp != "repo-wide" {
            by_anchor.entry(disp).or_default().push(i);
        }
    }
    for grp in by_anchor.values() {
        if grp.len() >= 2 {
            let stmts: HashSet<&str> = grp.iter().map(|&i| remaining[i].shard.statement.as_str()).collect();
            let first_br = remaining[grp[0]].shard.recorded_branch.as_deref();
            let diff_branch = grp
                .iter()
                .any(|&i| remaining[i].shard.recorded_branch.as_deref() != first_br);
            if stmts.len() >= 2 && diff_branch {
                for a in 0..grp.len() {
                    for b in (a + 1)..grp.len() {
                        let id_a = remaining[grp[a]].shard.id.clone();
                        let id_b = remaining[grp[b]].shard.id.clone();
                        link_conflict(&id_a, &id_b, &mut remaining, &mut conflict_partners);
                    }
                }
            }
        }
    }

    // R03: Preserve conflict groups when applying top-K limit
    remaining.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.conflict.cmp(&a.conflict))
    });

    let max_items = query.limit.max(1);
    let mut selected_indices = Vec::new();
    let mut selected_ids = HashSet::new();
    let final_idx: HashMap<String, usize> = remaining
        .iter()
        .enumerate()
        .map(|(i, c)| (c.shard.id.clone(), i))
        .collect();

    for (i, item) in remaining.iter().enumerate() {
        if selected_indices.len() >= max_items {
            break;
        }
        if !selected_ids.insert(item.shard.id.clone()) {
            continue;
        }
        selected_indices.push(i);
        if let Some(partners) = conflict_partners.get(&item.shard.id) {
            for pid in partners {
                if let Some(&pi) = final_idx.get(pid) {
                    if selected_ids.insert(pid.clone()) {
                        selected_indices.push(pi);
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(selected_indices.len());
    for i in selected_indices {
        let item = &remaining[i];
        let mut tags = Vec::new();
        if item.conflict {
            tags.push("[UNRESOLVED_CONFLICT]".to_string());
        }
        tags.push(item.anchor_tag.to_string());
        tags.push(format!("[trust={}]", item.shard.trust.as_str()));
        if item.applicability != "APPLICABLE" {
            tags.push(format!("[applicability={}]", item.applicability));
        }

        let partners: Vec<String> = conflict_partners
            .get(&item.shard.id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();

        let mut raw_anchors: Vec<(String, String, String, String, String)> = item
            .shard
            .anchors
            .iter()
            .map(|a| {
                (
                    a.file_path.clone(),
                    a.symbol_name.clone().unwrap_or_default(),
                    a.canonical_key.clone().unwrap_or_default(),
                    a.fp_v1_legacy.clone().unwrap_or_default(),
                    a.fp_v2_ast.clone().unwrap_or_default(),
                )
            })
            .collect();
        raw_anchors.sort();

        let sig_payload = json!({
            "anchors": raw_anchors,
            "app": item.applicability,
            "conflict": item.conflict,
            "partners": partners,
            "stmt": item.shard.statement,
            "trust": item.shard.trust.as_str(),
            "vstate": item.anchor_state,
        });
        let sig_bytes = serde_json::to_vec(&sig_payload).unwrap_or_default();
        let state_sig = hex::encode(&Sha256::digest(&sig_bytes)[..8]);

        out.push(RecalledShard {
            id: item.shard.id.clone(),
            kind: item.shard.kind,
            statement: item.shard.statement.clone(),
            trust: item.shard.trust,
            scope: item.shard.scope,
            applicability: item.applicability.to_string(),
            conflict: item.conflict,
            conflict_partners: partners,
            verification_state: item.anchor_state,
            verification_tag: tags.join(" "),
            anchor_display: format_anchor_display(&item.shard),
            score: item.score,
            state_sig,
            store_key: store_ctx.store_key.clone(),
        });
    }

    Ok(out)
}

/// Read `compact_epoch` from `cache.sqlite::anchor_meters` ONLY if `lifecycle_tracked == 1` (CE08-A fail-open).
pub fn read_compact_epoch(cache_db: &CacheDb, platform: Platform, session_id: Option<&str>) -> Option<i64> {
    let sid = session_id?.trim();
    if sid.is_empty() || sid == "default" {
        return None;
    }
    let hkey = HostSessionKey::new(platform, sid).storage_key();
    let row: Option<(i64, i64)> = cache_db
        .conn()
        .query_row(
            "SELECT lifecycle_tracked, compact_epoch FROM anchor_meters WHERE host_session_key = ?1",
            params![&hkey],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    match row {
        Some((1, ep)) if ep >= 0 => Some(ep),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn filter_unseen_items(
    cache_db: &CacheDb,
    platform: Platform,
    store_key: &str,
    session_id: Option<&str>,
    items: &[RecalledShard],
    channel: &str,
    mark_seen: bool,
    explicit_epoch: Option<i64>,
) -> HashSet<String> {
    let all_ids: HashSet<String> = items.iter().map(|it| it.id.clone()).collect();
    if all_ids.is_empty() {
        return HashSet::new();
    }
    let cur_epoch = read_compact_epoch(cache_db, platform, session_id);
    let (Some(sid), Some(cur_ep)) = (session_id.filter(|s| !s.is_empty() && *s != "default"), cur_epoch) else {
        return all_ids;
    };
    let epoch = explicit_epoch.unwrap_or(cur_ep);
    let scope_hash = DeliveryScope {
        platform,
        store_key: store_key.to_string(),
        session_id: sid.to_string(),
    }
    .scope_hash();
    let now = now_unix_secs();

    let mut seen_map: HashMap<String, (i64, String)> = HashMap::new();
    if let Ok(mut stmt) = cache_db.conn().prepare(
        "SELECT shard_id, compact_epoch, state_sig, delivered_at
         FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
    ) {
        if let Ok(rows) = stmt.query_map(params![&scope_hash], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
            ))
        }) {
            for r in rows.flatten() {
                if (now - r.3) < 18.0 * 3600.0 {
                    seen_map.insert(r.0, (r.1, r.2));
                }
            }
        }
    }

    let mut fresh_ids = HashSet::new();
    for it in items {
        let seen = seen_map
            .get(&it.id)
            .map(|(ep, sig)| *ep == epoch && sig == &it.state_sig)
            .unwrap_or(false);
        if !seen {
            fresh_ids.insert(it.id.clone());
        }
    }

    let mut visible_ids = fresh_ids.clone();
    for it in items {
        if fresh_ids.contains(&it.id) {
            for pid in &it.conflict_partners {
                if all_ids.contains(pid) {
                    visible_ids.insert(pid.clone());
                }
            }
        }
    }

    if mark_seen && !visible_ids.is_empty() {
        for it in items {
            if visible_ids.contains(&it.id) {
                let _ = cache_db.conn().execute(
                    "INSERT INTO memory_seen_deliveries
                     (delivery_scope_hash, shard_id, compact_epoch, state_sig, channel, delivered_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(delivery_scope_hash, shard_id) DO UPDATE SET
                       compact_epoch = excluded.compact_epoch,
                       state_sig = excluded.state_sig,
                       channel = excluded.channel,
                       delivered_at = excluded.delivered_at",
                    params![&scope_hash, &it.id, epoch, &it.state_sig, channel, now],
                );
            }
        }
    }

    visible_ids
}

pub fn mark_shards_delivered(
    storage: &StorageManager,
    repo_root: &Path,
    shards: &[DeliveredShardRef],
    session_id: Option<&str>,
    platform: Option<&str>,
    channel: &str,
    explicit_epoch: Option<i64>,
) -> usize {
    if shards.is_empty() {
        return 0;
    }
    let ident = resolve_session_identity(session_id, None, None, platform, None, Some(repo_root));
    let Some(ref sid) = ident.session_id else {
        return 0;
    };
    let Ok(cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return 0;
    };
    let Some(cur_ep) = read_compact_epoch(&cache_db, ident.platform, Some(sid)) else {
        return 0;
    };
    let epoch = explicit_epoch.unwrap_or(cur_ep);
    let default_store_key = resolve_store_context(repo_root).store_key;
    let now = now_unix_secs();

    let mut marked = 0usize;
    for s in shards {
        let skey = if s.store_key.is_empty() {
            &default_store_key
        } else {
            &s.store_key
        };
        let scope_hash = DeliveryScope {
            platform: ident.platform,
            store_key: skey.to_string(),
            session_id: sid.clone(),
        }
        .scope_hash();
        if cache_db
            .conn()
            .execute(
                "INSERT INTO memory_seen_deliveries
                 (delivery_scope_hash, shard_id, compact_epoch, state_sig, channel, delivered_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(delivery_scope_hash, shard_id) DO UPDATE SET
                   compact_epoch = excluded.compact_epoch,
                   state_sig = excluded.state_sig,
                   channel = excluded.channel,
                   delivered_at = excluded.delivered_at",
                params![scope_hash, &s.id, epoch, &s.state_sig, channel, now],
            )
            .is_ok()
        {
            marked += 1;
        }
    }
    marked
}

pub fn prepare_hook_session_recall(
    storage: &StorageManager,
    repo_root: &Path,
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
) -> HookRecallResult {
    let resolver = LegacyV1Resolver::new();
    prepare_hook_session_recall_with_resolver(
        storage, repo_root, session_id, platform, mark_seen, &resolver,
    )
}

pub fn prepare_hook_session_recall_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
) -> HookRecallResult {
    let ident = resolve_session_identity(session_id, None, None, platform, None, Some(repo_root));
    let cache_db = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK).ok();
    let epoch = cache_db
        .as_ref()
        .and_then(|cdb| read_compact_epoch(cdb, ident.platform, ident.session_id.as_deref()));

    let mut stores_to_check = vec![repo_root.to_path_buf()];
    if !repo_root.join(".git").exists() {
        for (_, cr) in discover_child_git_repos(repo_root, 2).into_iter().take(4) {
            stores_to_check.push(cr);
        }
    }

    let mut seen_store_keys = HashSet::new();
    let mut seen_ids = HashSet::new();
    let mut prefs = Vec::new();

    for cand_root in stores_to_check {
        let ctx = resolve_store_context(&cand_root);
        if !seen_store_keys.insert(ctx.store_key.clone()) {
            continue;
        }
        let q = RecallQuery {
            repo_root: ctx.effective_code_root,
            include_preferences: true,
            limit: MAX_SESSION_PREF_SHARDS,
            ..Default::default()
        };
        if let Ok(recalled) = recall_shards_with_resolver(storage, &q, resolver) {
            for item in recalled {
                if item.kind == ShardKind::OwnerPreference && seen_ids.insert(item.id.clone()) {
                    prefs.push(item);
                }
            }
        }
    }

    if prefs.is_empty() {
        return HookRecallResult {
            banner: String::new(),
            delivered_shards: Vec::new(),
            compact_epoch: epoch,
            suppressed_count: 0,
        };
    }

    prefs.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut by_store: HashMap<String, Vec<RecalledShard>> = HashMap::new();
    for p in &prefs {
        by_store.entry(p.store_key.clone()).or_default().push(p.clone());
    }

    let mut visible_ids = HashSet::new();
    if let Some(ref cdb) = cache_db {
        for (skey, grp) in by_store {
            visible_ids.extend(filter_unseen_items(
                cdb,
                ident.platform,
                &skey,
                ident.session_id.as_deref(),
                &grp,
                "hook_session",
                mark_seen,
                epoch,
            ));
        }
    } else {
        visible_ids.extend(prefs.iter().map(|p| p.id.clone()));
    }

    let chosen: Vec<&RecalledShard> = prefs.iter().filter(|s| visible_ids.contains(&s.id)).collect();
    let suppressed_count = prefs.len().saturating_sub(chosen.len());
    if chosen.is_empty() {
        return HookRecallResult {
            banner: String::new(),
            delivered_shards: Vec::new(),
            compact_epoch: epoch,
            suppressed_count,
        };
    }

    let all_owner = chosen
        .iter()
        .all(|s| s.trust == TrustTier::OwnerConfirmed && !s.conflict);
    let header = if all_owner {
        "[Memory Sidecar — Active Owner Preferences]"
    } else {
        "[Memory Sidecar — Recorded Preferences (check trust & conflict labels; tentative items are unverified)]"
    };
    let mut lines = vec![header.to_string()];
    for s in &chosen {
        lines.push(format!("- {}: {}", s.verification_tag, s.statement));
    }
    let delivered = chosen
        .iter()
        .map(|s| DeliveredShardRef {
            id: s.id.clone(),
            store_key: s.store_key.clone(),
            state_sig: s.state_sig.clone(),
            conflict_partners: s.conflict_partners.clone(),
        })
        .collect();

    HookRecallResult {
        banner: lines.join("\n"),
        delivered_shards: delivered,
        compact_epoch: epoch,
        suppressed_count,
    }
}

pub fn prepare_hook_file_recall(
    storage: &StorageManager,
    repo_root: &Path,
    file_paths: &[PathBuf],
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
) -> HookRecallResult {
    let resolver = LegacyV1Resolver::new();
    prepare_hook_file_recall_with_resolver(
        storage, repo_root, file_paths, session_id, platform, mark_seen, &resolver,
    )
}

pub fn prepare_hook_file_recall_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    file_paths: &[PathBuf],
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
) -> HookRecallResult {
    let ident = resolve_session_identity(session_id, None, None, platform, None, Some(repo_root));
    let cache_db = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK).ok();
    let epoch = cache_db
        .as_ref()
        .and_then(|cdb| read_compact_epoch(cdb, ident.platform, ident.session_id.as_deref()));

    let mut grouped: HashMap<String, (PathBuf, HashSet<String>)> = HashMap::new();
    for fp in file_paths {
        let (eff_r, rel_f, abs_p) = normalize_anchor_file(repo_root, &fp.to_string_lossy());
        let ctx_path = if abs_p.exists() { &abs_p } else { &eff_r };
        let ctx = resolve_store_context(ctx_path);
        grouped
            .entry(ctx.store_key)
            .or_insert_with(|| (ctx.effective_code_root, HashSet::new()))
            .1
            .insert(rel_f);
    }

    let mut hits_by_id: HashMap<String, RecalledShard> = HashMap::new();
    for (code_root, rel_set) in grouped.into_values() {
        let mut prim_map = HashMap::new();
        for rf in rel_set {
            prim_map.insert(rf, HashSet::new());
        }
        let q = RecallQuery {
            repo_root: code_root,
            primary_files: prim_map,
            include_preferences: false,
            limit: MAX_HOOK_FILE_SHARDS,
            ..Default::default()
        };
        if let Ok(recalled) = recall_shards_with_resolver(storage, &q, resolver) {
            for h in recalled {
                let replace = hits_by_id
                    .get(&h.id)
                    .map(|prev| h.score > prev.score)
                    .unwrap_or(true);
                if replace {
                    hits_by_id.insert(h.id.clone(), h);
                }
            }
        }
    }

    if hits_by_id.is_empty() {
        return HookRecallResult {
            banner: String::new(),
            delivered_shards: Vec::new(),
            compact_epoch: epoch,
            suppressed_count: 0,
        };
    }

    let mut ordered: Vec<RecalledShard> = hits_by_id.values().cloned().collect();
    ordered.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.conflict.cmp(&a.conflict))
    });

    let mut short = Vec::new();
    let mut short_ids = HashSet::new();
    for h in &ordered {
        if short.len() >= MAX_HOOK_FILE_SHARDS {
            break;
        }
        if !short_ids.insert(h.id.clone()) {
            continue;
        }
        short.push(h.clone());
        for pid in &h.conflict_partners {
            if let Some(partner) = hits_by_id.get(pid) {
                if short_ids.insert(pid.clone()) {
                    short.push(partner.clone());
                }
            }
        }
    }

    let mut by_store: HashMap<String, Vec<RecalledShard>> = HashMap::new();
    for h in &short {
        by_store.entry(h.store_key.clone()).or_default().push(h.clone());
    }
    let mut visible_ids = HashSet::new();
    if let Some(ref cdb) = cache_db {
        for (skey, grp) in by_store {
            visible_ids.extend(filter_unseen_items(
                cdb,
                ident.platform,
                &skey,
                ident.session_id.as_deref(),
                &grp,
                "hook_file",
                mark_seen,
                epoch,
            ));
        }
    } else {
        visible_ids.extend(short.iter().map(|h| h.id.clone()));
    }

    let chosen: Vec<&RecalledShard> = short.iter().filter(|h| visible_ids.contains(&h.id)).collect();
    let suppressed_count = short.len().saturating_sub(chosen.len());
    if chosen.is_empty() {
        return HookRecallResult {
            banner: String::new(),
            delivered_shards: Vec::new(),
            compact_epoch: epoch,
            suppressed_count,
        };
    }

    let mut lines = vec!["[Memory Recall — Known Invariants & Dead-Ends for Accessed File(s)]".to_string()];
    for h in &chosen {
        lines.push(format!(
            "- `{}` {} (`{}`): {}",
            h.kind.as_str(),
            h.verification_tag,
            h.anchor_display,
            h.statement
        ));
    }
    let delivered = chosen
        .iter()
        .map(|s| DeliveredShardRef {
            id: s.id.clone(),
            store_key: s.store_key.clone(),
            state_sig: s.state_sig.clone(),
            conflict_partners: s.conflict_partners.clone(),
        })
        .collect();

    HookRecallResult {
        banner: lines.join("\n"),
        delivered_shards: delivered,
        compact_epoch: epoch,
        suppressed_count,
    }
}
