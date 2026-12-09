use crate::store::{load_recall_candidate_shards, load_shards_by_ids, BoundedReadOnlyMemoryBudgets};
use crate::write_gate::{has_polarity_conflict, jaccard, normalize_anchor_file};
use crate::{
    MemoryError, MemoryShard, ShardKind, ShardScope, ShardStatus, TrustTier,
    MAX_HOOK_FILE_BANNER_BYTES, MAX_HOOK_FILE_CANDIDATES, MAX_HOOK_FILE_SHARDS,
    MAX_HOOK_SESSION_BANNER_BYTES, MAX_HOOK_SESSION_CANDIDATES, MAX_SESSION_PREF_SHARDS,
};
use priornoesis_core::git::{
    check_git_ancestry, check_git_ancestry_bounded, discover_child_git_repos,
    discover_child_git_repos_bounded, resolve_direct_git_store_context, resolve_store_context,
    resolve_store_context_bounded_detailed, AncestryStatus, StoreContext,
};
use priornoesis_core::session::resolve_session_identity;
use priornoesis_core::{
    estimate_tokens, framed_blake3_hex, now_unix_secs, DeliveryScope, HostSessionKey, Platform,
};
use priornoesis_storage::{
    open_contained_regular_file_nofollow, CacheDb, LockWaitBudget, ReadOnlyStateOpen, StateDb,
    StorageError, StorageManager,
};
use priornoesis_symbol::{
    clean_symbol_name, AnchorResolver, AnchorState, AnchorVerifyInput, LegacyV1Resolver,
};
use rusqlite::{params, params_from_iter, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const MAX_ANCHOR_VERIFY_BYTES: usize = 16 * 1024 * 1024;

pub(crate) enum ContainedAnchorRead {
    Present(Vec<u8>),
    Missing,
    UnsafePath,
    Unavailable { platform_limited: bool },
}

#[cfg(test)]
thread_local! {
    static TEST_PHYSICAL_IO_OBSERVER: std::cell::RefCell<Option<(usize, usize)>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
struct ObservedFileReader {
    inner: std::fs::File,
}

#[cfg(test)]
impl Read for ObservedFileReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        TEST_PHYSICAL_IO_OBSERVER.with(|slot| {
            if let Some((_, ref mut bytes_read)) = *slot.borrow_mut() {
                *bytes_read = bytes_read.saturating_add(n);
            }
        });
        Ok(n)
    }
}

pub(crate) struct BoundedAnchorReadOutcome {
    pub read: ContainedAnchorRead,
    pub bytes_read: usize,
    pub single_oversize: bool,
    pub aggregate_exhausted: bool,
}

pub(crate) fn read_contained_anchor_bytes_from_reader<R: Read>(
    mut reader: R,
    single_cap: usize,
    max_agg_remaining: Option<usize>,
) -> BoundedAnchorReadOutcome {
    if max_agg_remaining == Some(0) {
        return BoundedAnchorReadOutcome {
            read: ContainedAnchorRead::Unavailable {
                platform_limited: false,
            },
            bytes_read: 0,
            single_oversize: false,
            aggregate_exhausted: true,
        };
    }

    let effective_cap = match max_agg_remaining {
        Some(rem) => single_cap.min(rem),
        None => single_cap,
    };
    let read_limit = effective_cap.saturating_add(1);
    let mut buf = Vec::new();
    let mut bytes_read = 0usize;

    while bytes_read < read_limit {
        let step_cap = (read_limit - bytes_read).min(8192);
        let mut chunk = vec![0u8; step_cap];
        match reader.read(&mut chunk) {
            Ok(0) => {
                return BoundedAnchorReadOutcome {
                    read: ContainedAnchorRead::Present(buf),
                    bytes_read,
                    single_oversize: false,
                    aggregate_exhausted: false,
                };
            }
            Ok(n) => {
                bytes_read = bytes_read.saturating_add(n);
                if max_agg_remaining.is_some_and(|rem| bytes_read > rem) {
                    return BoundedAnchorReadOutcome {
                        read: ContainedAnchorRead::Unavailable {
                            platform_limited: false,
                        },
                        bytes_read,
                        single_oversize: false,
                        aggregate_exhausted: true,
                    };
                }
                if bytes_read > single_cap {
                    return BoundedAnchorReadOutcome {
                        read: ContainedAnchorRead::Unavailable {
                            platform_limited: false,
                        },
                        bytes_read,
                        single_oversize: true,
                        aggregate_exhausted: false,
                    };
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return BoundedAnchorReadOutcome {
                    read: ContainedAnchorRead::Unavailable {
                        platform_limited: false,
                    },
                    bytes_read,
                    single_oversize: false,
                    aggregate_exhausted: false,
                };
            }
        }
    }

    BoundedAnchorReadOutcome {
        read: ContainedAnchorRead::Present(buf),
        bytes_read,
        single_oversize: false,
        aggregate_exhausted: false,
    }
}

pub(crate) fn read_contained_anchor_bytes(
    canonical_code_root: &Path,
    rel_path: &str,
) -> ContainedAnchorRead {
    read_contained_anchor_bytes_with_cap(canonical_code_root, rel_path, MAX_ANCHOR_VERIFY_BYTES)
        .unwrap_or(ContainedAnchorRead::Unavailable {
            platform_limited: false,
        })
}

/// Read an anchor source buffer inside `canonical_code_root`, returning `Err(())` only when the file
/// exceeds `max_bytes` (so callers enforcing strict verification budgets can distinguish over-budget
/// from unavailable/missing without mutating `ContainedAnchorRead`).
pub(crate) fn read_contained_anchor_bytes_with_cap(
    canonical_code_root: &Path,
    rel_path: &str,
    max_bytes: usize,
) -> Result<ContainedAnchorRead, ()> {
    match open_contained_regular_file_nofollow(canonical_code_root, rel_path) {
        Ok(file) => {
            let outcome = read_contained_anchor_bytes_from_reader(file, max_bytes, None);
            if outcome.single_oversize {
                Err(())
            } else {
                Ok(outcome.read)
            }
        }
        Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(ContainedAnchorRead::Missing)
        }
        Err(StorageError::UnsafePath(_)) => Ok(ContainedAnchorRead::UnsafePath),
        Err(StorageError::UnsupportedPlatform(_)) => Ok(ContainedAnchorRead::Unavailable {
            platform_limited: true,
        }),
        Err(_) => Ok(ContainedAnchorRead::Unavailable {
            platform_limited: false,
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShardApplicability {
    Applicable,
    #[default]
    Uncertain,
    NotApplicable,
}

impl ShardApplicability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applicable => "APPLICABLE",
            Self::Uncertain => "UNCERTAIN",
            Self::NotApplicable => "NOT_APPLICABLE",
        }
    }
}

pub fn evaluate_shard_applicability(
    scope: ShardScope,
    anchor_state: AnchorState,
    ancestry: Option<AncestryStatus>,
) -> ShardApplicability {
    if scope == ShardScope::Repository {
        return if anchor_state == AnchorState::AnchorUnchanged {
            ShardApplicability::Applicable
        } else {
            ShardApplicability::Uncertain
        };
    }

    match anchor_state {
        AnchorState::AnchorUnchanged => {
            if ancestry == Some(AncestryStatus::Ancestor) {
                ShardApplicability::Applicable
            } else {
                ShardApplicability::Uncertain
            }
        }
        AnchorState::CodeModifiedSinceSaved
        | AnchorState::PartialAnchorRemoved
        | AnchorState::TargetRemoved
            if ancestry == Some(AncestryStatus::NonAncestor) =>
        {
            ShardApplicability::NotApplicable
        }
        _ => ShardApplicability::Uncertain,
    }
}

pub fn evaluate_shard_applicability_in_repo(
    shard: &MemoryShard,
    anchor_state: AnchorState,
    repo_root: &Path,
) -> (ShardApplicability, Option<AncestryStatus>) {
    let mut ancestry_cache = HashMap::new();
    evaluate_shard_applicability_cached(shard, anchor_state, repo_root, &mut ancestry_cache)
}

pub(crate) fn evaluate_shard_applicability_cached(
    shard: &MemoryShard,
    anchor_state: AnchorState,
    repo_root: &Path,
    ancestry_cache: &mut HashMap<String, AncestryStatus>,
) -> (ShardApplicability, Option<AncestryStatus>) {
    if shard.scope == ShardScope::Repository {
        return (
            evaluate_shard_applicability(ShardScope::Repository, anchor_state, None),
            None,
        );
    }

    let ancestry = match shard
        .source_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => AncestryStatus::Unknown,
        Some(sha) => {
            if let Some(&cached) = ancestry_cache.get(sha) {
                cached
            } else {
                let st = check_git_ancestry(repo_root, sha, "HEAD");
                ancestry_cache.insert(sha.to_string(), st);
                st
            }
        }
    };
    (
        evaluate_shard_applicability(ShardScope::RevisionBound, anchor_state, Some(ancestry)),
        Some(ancestry),
    )
}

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

fn default_tentative_trust() -> TrustTier {
    TrustTier::Tentative
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecalledShard {
    pub id: String,
    pub kind: ShardKind,
    pub statement: String,
    pub trust: TrustTier,
    #[serde(default = "default_tentative_trust")]
    pub effective_trust: TrustTier,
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
    #[serde(default)]
    pub verified_l5_authority: bool,
    /// Anchor file paths of the shard (store-relative). In-process provenance only; never serialized.
    #[serde(default, skip_serializing)]
    pub anchor_files: Vec<String>,
    /// `(anchor file, lower-cased last-segment symbol or "", transient identity `C:<canonical part>`
    /// or `N:<recorded symbol>`)` per anchor. In-process provenance only.
    #[serde(default, skip_serializing)]
    pub anchor_symbols: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveredShardRef {
    pub id: String,
    pub store_key: String,
    pub state_sig: String,
    pub conflict_partners: Vec<String>,
}

/// Canonical versioned delivery-identity prefix shared by Locate, Locate Expand, and Hooks (`MEMORY-04B`).
pub const DELIVERY_IDENTITY_VERSION_PREFIX: &str = "dsig-v1:";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeliveryAnchorIdentity {
    pub file_path: String,
    pub symbol_name: String,
    pub canonical_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryIdentityInput<'a> {
    pub shard_id: &'a str,
    pub store_key: &'a str,
    pub kind: &'a str,
    pub scope: &'a str,
    pub statement: &'a str,
    pub stored_trust: &'a str,
    pub effective_trust: &'a str,
    pub evidence_raw: &'a str,
    pub technical_evidence: TechnicalEvidenceStrength,
    pub human_authority: HumanAuthorityStrength,
    pub malformed_metadata: bool,
    pub anchor_state: Option<AnchorState>,
    pub applicability: &'a str,
    pub conflict: bool,
    pub conflict_partners: &'a [String],
    pub anchors: &'a [DeliveryAnchorIdentity],
}

fn delivery_anchor_state_tag(state: Option<AnchorState>, has_anchors: bool) -> &'static str {
    if !has_anchors {
        return "UNANCHORED";
    }
    match state {
        Some(AnchorState::AnchorUnchanged) => "ANCHOR_UNCHANGED",
        Some(AnchorState::CodeModifiedSinceSaved) => "CODE_MODIFIED_SINCE_SAVED",
        Some(AnchorState::PartialAnchorRemoved) => "PARTIAL_ANCHOR_REMOVED",
        Some(AnchorState::TargetRemoved) => "TARGET_REMOVED",
        Some(AnchorState::RelocationCandidate) => "RELOCATION_CANDIDATE",
        Some(AnchorState::AmbiguousTarget) => "AMBIGUOUS_TARGET",
        Some(AnchorState::VerificationUnavailable) | None => "VERIFICATION_UNAVAILABLE",
    }
}

fn delivery_tech_evidence_tag(te: TechnicalEvidenceStrength) -> &'static str {
    match te {
        TechnicalEvidenceStrength::UnverifiedAssertion => "UnverifiedAssertion",
        TechnicalEvidenceStrength::WeakCommitAssociation => "WeakCommitAssociation",
        TechnicalEvidenceStrength::StoredVerificationClaimUnreplayed => {
            "StoredVerificationClaimUnreplayed"
        }
    }
}

fn delivery_human_authority_tag(ha: HumanAuthorityStrength) -> &'static str {
    match ha {
        HumanAuthorityStrength::None => "None",
        HumanAuthorityStrength::CallerAssertedOwnerFlagOnly => "CallerAssertedOwnerFlagOnly",
    }
}

/// Deterministic versioned canonical delivery identity over qualified shard semantics (`MEMORY-04B`).
/// Excludes presentation-only formatting, ranking scores, timestamps, and continuous decay weights.
pub fn compute_delivery_identity_v1(input: &DeliveryIdentityInput<'_>) -> String {
    let norm_kind = input.kind.trim().to_ascii_uppercase();
    let norm_scope = input.scope.trim().to_ascii_lowercase();
    let norm_stored_trust = input.stored_trust.trim().to_ascii_uppercase();
    let norm_eff_trust = input.effective_trust.trim().to_ascii_uppercase();
    let norm_app = input.applicability.trim().to_ascii_uppercase();
    let norm_ev = input.evidence_raw.trim();

    let norm_partners: Vec<String> = input
        .conflict_partners
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let norm_anchors: Vec<(String, String, String)> = input
        .anchors
        .iter()
        .map(|a| {
            (
                a.file_path.trim().to_string(),
                a.symbol_name.trim().to_string(),
                a.canonical_key.trim().to_string(),
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let anchor_tag = delivery_anchor_state_tag(input.anchor_state, !norm_anchors.is_empty());
    let has_conflict = input.conflict || !norm_partners.is_empty();
    let mal_flag = if input.malformed_metadata { "1" } else { "0" };
    let conf_flag = if has_conflict { "1" } else { "0" };
    let partner_cnt = norm_partners.len().to_string();
    let anchor_cnt = norm_anchors.len().to_string();

    let mut parts: Vec<(&[u8], &[u8])> = Vec::with_capacity(18 + norm_partners.len() + norm_anchors.len() * 3);
    parts.push((b"DOMAIN", b"MEMORY_DELIVERY_IDENTITY_V1"));
    parts.push((b"ID", input.shard_id.trim().as_bytes()));
    parts.push((b"STORE", input.store_key.trim().as_bytes()));
    parts.push((b"KIND", norm_kind.as_bytes()));
    parts.push((b"SCOPE", norm_scope.as_bytes()));
    parts.push((b"STMT", input.statement.as_bytes()));
    parts.push((b"STORED_TRUST", norm_stored_trust.as_bytes()));
    parts.push((b"EFF_TRUST", norm_eff_trust.as_bytes()));
    parts.push((b"EVIDENCE", norm_ev.as_bytes()));
    parts.push((b"TECH_EV", delivery_tech_evidence_tag(input.technical_evidence).as_bytes()));
    parts.push((b"HUMAN_AUTH", delivery_human_authority_tag(input.human_authority).as_bytes()));
    parts.push((b"MALFORMED_META", mal_flag.as_bytes()));
    parts.push((b"ANCHOR_STATE", anchor_tag.as_bytes()));
    parts.push((b"APP", norm_app.as_bytes()));
    parts.push((b"CONFLICT", conf_flag.as_bytes()));
    parts.push((b"PARTNER_CNT", partner_cnt.as_bytes()));
    for p in &norm_partners {
        parts.push((b"PARTNER", p.as_bytes()));
    }
    parts.push((b"ANCHOR_CNT", anchor_cnt.as_bytes()));
    for (fp, sym, ck) in &norm_anchors {
        parts.push((b"ANC_FILE", fp.as_bytes()));
        parts.push((b"ANC_SYM", sym.as_bytes()));
        parts.push((b"ANC_CKEY", ck.as_bytes()));
    }

    let hex_full = framed_blake3_hex(&parts);
    format!("{DELIVERY_IDENTITY_VERSION_PREFIX}{}", &hex_full[..32])
}

/// Resolve an explicit non-conflicting delivery scope identity `(Platform, session_id)`.
/// Missing/empty/\"default\" or conflicting session identities MUST return `None` without ambient env fallback.
pub fn resolve_delivery_scope_identity(
    session_id: Option<&str>,
    platform: Option<&str>,
    repo_root: &Path,
) -> Option<(Platform, String)> {
    let raw_sid = session_id?;
    let ident = resolve_session_identity(Some(raw_sid), None, None, platform, None, Some(repo_root));
    if ident.identity_conflict {
        return None;
    }
    ident.session_id.map(|sid| (ident.platform, sid))
}

fn default_max_input_file_paths() -> usize {
    64
}

fn default_max_discovery_dirs() -> usize {
    16
}

fn default_max_discovery_entries() -> usize {
    256
}

/// Aggregate pre-ranking work budget for automatic hook recall (`MEMORY-05A`).
/// Distinct from `MAX_HOOK_*_CANDIDATES` (post-verification ranking pool limit) and
/// `MAX_HOOK_*_BANNER_BYTES` (rendered output cap). Enforced fail-closed per incomplete store
/// across input prep, discovery, SQL candidate loading, actual anchor read-work, resolver calls, and Git ancestry checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRecallWorkBudget {
    pub max_stores: usize,
    pub max_candidate_files: usize,
    #[serde(default = "default_max_input_file_paths")]
    pub max_input_file_paths: usize,
    #[serde(default = "default_max_discovery_dirs")]
    pub max_discovery_dirs: usize,
    #[serde(default = "default_max_discovery_entries")]
    pub max_discovery_entries: usize,
    pub max_loaded_shards: usize,
    pub max_verified_shards: usize,
    pub max_anchor_files_read: usize,
    pub max_single_anchor_file_bytes: usize,
    pub max_aggregate_anchor_bytes: usize,
    pub max_git_ancestry_checks: usize,
    pub max_resolver_calls: usize,
    pub sqlite_query_work_timeout_ms: u64,
    pub git_subprocess_timeout_ms: u64,
    pub max_git_stdout_bytes: usize,
}

impl Default for HookRecallWorkBudget {
    fn default() -> Self {
        Self {
            max_stores: 5,
            max_candidate_files: 32,
            max_input_file_paths: default_max_input_file_paths(),
            max_discovery_dirs: default_max_discovery_dirs(),
            max_discovery_entries: default_max_discovery_entries(),
            max_loaded_shards: 64,
            max_verified_shards: 64,
            max_anchor_files_read: 24,
            max_single_anchor_file_bytes: 1_048_576,
            max_aggregate_anchor_bytes: 4_194_304,
            max_git_ancestry_checks: 16,
            max_resolver_calls: 64,
            sqlite_query_work_timeout_ms: 250,
            git_subprocess_timeout_ms: 250,
            max_git_stdout_bytes: 4_096,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRecallWorkStats {
    pub state_db_opened_ro: bool,
    pub child_repo_scans: usize,
    pub store_probes: usize,
    pub input_paths_processed: usize,
    pub input_paths_truncated: bool,
    pub discovery_dirs_visited: usize,
    pub discovery_entries_scanned: usize,
    pub discovery_truncated: bool,
    pub shards_loaded: usize,
    pub shards_evaluated: usize,
    pub anchor_files_read: usize,
    pub anchor_bytes_read: usize,
    pub anchor_bytes_retained: usize,
    pub aggregate_anchor_bytes: usize,
    pub git_ancestry_checks: usize,
    pub resolver_calls: usize,
    pub stores_omitted_budget: usize,
    pub budget_exhausted: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HookRecallResult {
    pub banner: String,
    pub delivered_shards: Vec<DeliveredShardRef>,
    pub compact_epoch: Option<i64>,
    pub suppressed_count: usize,
    pub candidate_count: usize,
    pub selected_count: usize,
    pub budget_omitted_count: usize,
    pub rendered_utf8_bytes: usize,
    pub rendered_chars: usize,
    pub estimated_tokens: usize,
    pub budget_limit_bytes: usize,
    pub work_stats: HookRecallWorkStats,
}

impl HookRecallResult {
    fn empty(
        compact_epoch: Option<i64>,
        budget_limit_bytes: usize,
        work_stats: HookRecallWorkStats,
    ) -> Self {
        Self {
            banner: String::new(),
            delivered_shards: Vec::new(),
            compact_epoch,
            suppressed_count: 0,
            candidate_count: 0,
            selected_count: 0,
            budget_omitted_count: 0,
            rendered_utf8_bytes: 0,
            rendered_chars: 0,
            estimated_tokens: 0,
            budget_limit_bytes,
            work_stats,
        }
    }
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
    let mut file_cache: HashMap<(PathBuf, String), ContainedAnchorRead> = HashMap::new();
    let mut child_repos_cache: Option<Vec<PathBuf>> = None;
    verify_shard_against_disk_with_resolver_cached(
        shard,
        repo_root,
        resolver,
        &mut file_cache,
        &mut child_repos_cache,
    )
}

fn load_anchor_bytes_with_child_fallback<'a>(
    canonical_root: &Path,
    rel_f: &str,
    file_cache: &'a mut HashMap<(PathBuf, String), ContainedAnchorRead>,
    child_repos_cache: &mut Option<Vec<PathBuf>>,
) -> &'a ContainedAnchorRead {
    let primary_key = (canonical_root.to_path_buf(), rel_f.to_string());
    let is_missing = {
        let entry = file_cache
            .entry(primary_key.clone())
            .or_insert_with(|| read_contained_anchor_bytes(canonical_root, rel_f));
        matches!(entry, ContainedAnchorRead::Missing)
    };

    if is_missing && !canonical_root.join(".git").exists() {
        let children = child_repos_cache.get_or_insert_with(|| {
            discover_child_git_repos(canonical_root, 2)
                .into_iter()
                .filter_map(|(_, croot)| fs::canonicalize(&croot).ok().filter(|cp| cp.is_dir()))
                .collect()
        });
        for croot in children.iter() {
            let child_key = (croot.clone(), rel_f.to_string());
            let still_missing = {
                let centry = file_cache
                    .entry(child_key.clone())
                    .or_insert_with(|| read_contained_anchor_bytes(croot, rel_f));
                matches!(centry, ContainedAnchorRead::Missing)
            };
            if !still_missing {
                return &file_cache[&child_key];
            }
        }
    }

    &file_cache[&primary_key]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskVerificationObservation {
    pub state: AnchorState,
    pub tag: &'static str,
    pub all_anchor_files_absent: bool,
}

pub(crate) fn verify_shard_against_disk_with_resolver_cached(
    shard: &MemoryShard,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
    file_cache: &mut HashMap<(PathBuf, String), ContainedAnchorRead>,
    child_repos_cache: &mut Option<Vec<PathBuf>>,
) -> (AnchorState, &'static str) {
    let obs = observe_shard_against_disk_with_resolver_cached(
        shard,
        repo_root,
        resolver,
        file_cache,
        child_repos_cache,
    );
    (obs.state, obs.tag)
}

pub(crate) fn observe_shard_against_disk_with_resolver_cached(
    shard: &MemoryShard,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
    file_cache: &mut HashMap<(PathBuf, String), ContainedAnchorRead>,
    child_repos_cache: &mut Option<Vec<PathBuf>>,
) -> DiskVerificationObservation {
    if shard.anchors.is_empty() {
        return DiskVerificationObservation {
            state: AnchorState::AnchorUnchanged,
            tag: "[NO_CODE_ANCHOR]",
            all_anchor_files_absent: false,
        };
    }

    let Ok(canonical_root) = fs::canonicalize(repo_root) else {
        return DiskVerificationObservation {
            state: AnchorState::VerificationUnavailable,
            tag: anchor_tag_for_state(AnchorState::VerificationUnavailable),
            all_anchor_files_absent: false,
        };
    };
    if !canonical_root.is_dir() {
        return DiskVerificationObservation {
            state: AnchorState::VerificationUnavailable,
            tag: anchor_tag_for_state(AnchorState::VerificationUnavailable),
            all_anchor_files_absent: false,
        };
    }

    let total_anchors = shard.anchors.len();
    let mut missing_file_count = 0usize;
    let mut removed_count = 0usize;
    let mut any_partial_removed = false;
    let mut any_modified = false;
    let mut any_ambiguous = false;
    let mut any_unavailable = false;

    for anc in &shard.anchors {
        let rel_f = anc.file_path.trim();
        if rel_f.is_empty() {
            any_unavailable = true;
            continue;
        }
        let bytes = match load_anchor_bytes_with_child_fallback(
            &canonical_root,
            rel_f,
            file_cache,
            child_repos_cache,
        ) {
            ContainedAnchorRead::Present(b) => b.as_slice(),
            ContainedAnchorRead::Missing => {
                missing_file_count += 1;
                removed_count += 1;
                continue;
            }
            ContainedAnchorRead::UnsafePath | ContainedAnchorRead::Unavailable { .. } => {
                any_unavailable = true;
                continue;
            }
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
            AnchorState::PartialAnchorRemoved => any_partial_removed = true,
            AnchorState::TargetRemoved => removed_count += 1,
            AnchorState::AmbiguousTarget => any_ambiguous = true,
            AnchorState::VerificationUnavailable | AnchorState::RelocationCandidate => {
                any_unavailable = true;
            }
        }
    }

    let state = if removed_count == total_anchors {
        AnchorState::TargetRemoved
    } else if removed_count > 0 || any_partial_removed {
        AnchorState::PartialAnchorRemoved
    } else if any_modified {
        AnchorState::CodeModifiedSinceSaved
    } else if any_ambiguous {
        AnchorState::AmbiguousTarget
    } else if any_unavailable {
        AnchorState::VerificationUnavailable
    } else {
        AnchorState::AnchorUnchanged
    };
    DiskVerificationObservation {
        state,
        tag: anchor_tag_for_state(state),
        all_anchor_files_absent: total_anchors > 0 && missing_file_count == total_anchors,
    }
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
    let now = now_unix_secs();
    evaluate_recall_candidates_on_conn(sdb.conn(), &store_ctx, query, resolver, now, false)
}

#[derive(Debug, Clone, Default)]
struct VerificationBudgetLimits {
    max_verified_shards: Option<usize>,
    max_discovery_dirs: Option<usize>,
    max_discovery_entries: Option<usize>,
    fail_closed_on_incomplete_discovery: bool,
    max_anchor_files_read: Option<usize>,
    max_single_anchor_file_bytes: Option<usize>,
    fail_closed_on_single_file_oversize: bool,
    max_aggregate_anchor_bytes: Option<usize>,
    max_git_ancestry_checks: Option<usize>,
    max_resolver_calls: Option<usize>,
    git_subprocess_timeout_ms: Option<u64>,
    max_git_stdout_bytes: Option<usize>,
}

#[derive(Debug, Clone, Default)]
struct VerificationWorkCounters {
    shards_evaluated: usize,
    discovery_dirs_visited: usize,
    discovery_entries_scanned: usize,
    discovery_truncated: bool,
    anchor_files_read: usize,
    anchor_bytes_read: usize,
    anchor_bytes_retained: usize,
    aggregate_anchor_bytes: usize,
    git_ancestry_checks: usize,
    resolver_calls: usize,
}

enum RecallEvalError {
    Memory(MemoryError),
    BudgetExceeded(&'static str),
}

impl From<MemoryError> for RecallEvalError {
    fn from(err: MemoryError) -> Self {
        Self::Memory(err)
    }
}

fn check_git_ancestry_budgeted(
    repo_root: &Path,
    ancestor_rev: &str,
    descendant_rev: &str,
    ancestry_cache: &mut HashMap<(String, String), AncestryStatus>,
    limits: &VerificationBudgetLimits,
    counters: &mut VerificationWorkCounters,
) -> Result<AncestryStatus, &'static str> {
    let key = (ancestor_rev.to_string(), descendant_rev.to_string());
    if let Some(&cached) = ancestry_cache.get(&key) {
        return Ok(cached);
    }
    if limits
        .max_git_ancestry_checks
        .is_some_and(|max_c| counters.git_ancestry_checks >= max_c)
    {
        return Err("max_git_ancestry_checks");
    }
    counters.git_ancestry_checks += 1;
    let st = if let Some(timeout_ms) = limits.git_subprocess_timeout_ms {
        check_git_ancestry_bounded(
            repo_root,
            ancestor_rev,
            descendant_rev,
            timeout_ms.max(10),
            limits.max_git_stdout_bytes.unwrap_or(4_096).max(16),
        )
    } else {
        check_git_ancestry(repo_root, ancestor_rev, descendant_rev)
    };
    ancestry_cache.insert(key, st);
    Ok(st)
}

fn read_one_anchor_file_budgeted(
    root: &Path,
    rel_f: &str,
    single_cap: usize,
    limits: &VerificationBudgetLimits,
    counters: &mut VerificationWorkCounters,
) -> Result<ContainedAnchorRead, &'static str> {
    let rem_agg_opt = limits
        .max_aggregate_anchor_bytes
        .map(|max_b| max_b.saturating_sub(counters.aggregate_anchor_bytes));
    if rem_agg_opt == Some(0) {
        return Err("max_aggregate_anchor_bytes");
    }
    if limits
        .max_anchor_files_read
        .is_some_and(|max_f| counters.anchor_files_read >= max_f)
    {
        return Err("max_anchor_files_read");
    }
    counters.anchor_files_read += 1;

    match open_contained_regular_file_nofollow(root, rel_f) {
        Ok(file) => {
            #[cfg(test)]
            TEST_PHYSICAL_IO_OBSERVER.with(|slot| {
                if let Some((ref mut opens, _)) = *slot.borrow_mut() {
                    *opens = opens.saturating_add(1);
                }
            });

            if let Ok(meta) = file.metadata() {
                let len = meta.len();
                if len > single_cap as u64 {
                    if limits.fail_closed_on_single_file_oversize {
                        return Err("max_single_anchor_file_bytes");
                    }
                    return Ok(ContainedAnchorRead::Unavailable {
                        platform_limited: false,
                    });
                }
                if let Some(rem) = rem_agg_opt {
                    if len > rem as u64 {
                        return Err("max_aggregate_anchor_bytes");
                    }
                }
            }

            #[cfg(test)]
            let outcome = read_contained_anchor_bytes_from_reader(
                ObservedFileReader { inner: file },
                single_cap,
                rem_agg_opt,
            );
            #[cfg(not(test))]
            let outcome = read_contained_anchor_bytes_from_reader(file, single_cap, rem_agg_opt);

            counters.anchor_bytes_read = counters.anchor_bytes_read.saturating_add(outcome.bytes_read);
            counters.aggregate_anchor_bytes = counters.anchor_bytes_read;
            if let ContainedAnchorRead::Present(ref b) = outcome.read {
                counters.anchor_bytes_retained =
                    counters.anchor_bytes_retained.saturating_add(b.len());
            }

            if outcome.aggregate_exhausted
                || limits
                    .max_aggregate_anchor_bytes
                    .is_some_and(|max_b| counters.aggregate_anchor_bytes > max_b)
            {
                return Err("max_aggregate_anchor_bytes");
            }
            if outcome.single_oversize {
                if limits.fail_closed_on_single_file_oversize {
                    return Err("max_single_anchor_file_bytes");
                }
                return Ok(ContainedAnchorRead::Unavailable {
                    platform_limited: false,
                });
            }
            Ok(outcome.read)
        }
        Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(ContainedAnchorRead::Missing)
        }
        Err(StorageError::UnsafePath(_)) => Ok(ContainedAnchorRead::UnsafePath),
        Err(StorageError::UnsupportedPlatform(_)) => Ok(ContainedAnchorRead::Unavailable {
            platform_limited: true,
        }),
        Err(_) => Ok(ContainedAnchorRead::Unavailable {
            platform_limited: false,
        }),
    }
}

enum BoundedAnchorLookup<'a> {
    Cached(&'a ContainedAnchorRead),
    IncompleteChildFallback,
}

fn load_anchor_bytes_bounded<'a>(
    canonical_root: &Path,
    rel_f: &str,
    file_cache: &'a mut HashMap<(PathBuf, String), ContainedAnchorRead>,
    child_repos_cache: &mut Option<(Vec<PathBuf>, bool)>,
    limits: &VerificationBudgetLimits,
    counters: &mut VerificationWorkCounters,
) -> Result<BoundedAnchorLookup<'a>, &'static str> {
    let primary_key = (canonical_root.to_path_buf(), rel_f.to_string());
    let single_cap = limits
        .max_single_anchor_file_bytes
        .unwrap_or(MAX_ANCHOR_VERIFY_BYTES);

    let need_read_primary = !file_cache.contains_key(&primary_key);
    if need_read_primary {
        let read_res =
            read_one_anchor_file_budgeted(canonical_root, rel_f, single_cap, limits, counters)?;
        file_cache.insert(primary_key.clone(), read_res);
    }

    let is_missing = matches!(file_cache.get(&primary_key), Some(ContainedAnchorRead::Missing));
    if is_missing && !canonical_root.join(".git").exists() {
        let (children, child_disc_truncated) = child_repos_cache.get_or_insert_with(|| {
            let max_dirs = limits
                .max_discovery_dirs
                .map(|m| m.saturating_sub(counters.discovery_dirs_visited))
                .unwrap_or(usize::MAX);
            let max_entries = limits
                .max_discovery_entries
                .map(|m| m.saturating_sub(counters.discovery_entries_scanned))
                .unwrap_or(usize::MAX);
            if max_dirs == 0 || max_entries == 0 {
                counters.discovery_truncated = true;
                return (Vec::new(), true);
            }
            let disc = discover_child_git_repos_bounded(canonical_root, 2, 16, max_dirs, max_entries);
            counters.discovery_dirs_visited =
                counters.discovery_dirs_visited.saturating_add(disc.dirs_visited);
            counters.discovery_entries_scanned =
                counters.discovery_entries_scanned.saturating_add(disc.entries_scanned);
            counters.discovery_truncated |= disc.truncated;
            let paths = disc
                .repos
                .into_iter()
                .filter_map(|(_, croot)| fs::canonicalize(&croot).ok().filter(|cp| cp.is_dir()))
                .collect();
            (paths, disc.truncated)
        });
        for croot in children.iter() {
            let child_key = (croot.clone(), rel_f.to_string());
            if !file_cache.contains_key(&child_key) {
                let read_res =
                    read_one_anchor_file_budgeted(croot, rel_f, single_cap, limits, counters)?;
                file_cache.insert(child_key.clone(), read_res);
            }
            if !matches!(file_cache.get(&child_key), Some(ContainedAnchorRead::Missing)) {
                return Ok(BoundedAnchorLookup::Cached(&file_cache[&child_key]));
            }
        }
        if *child_disc_truncated {
            if limits.fail_closed_on_incomplete_discovery {
                return Err("max_discovery_bounds");
            }
            return Ok(BoundedAnchorLookup::IncompleteChildFallback);
        }
    }

    Ok(BoundedAnchorLookup::Cached(&file_cache[&primary_key]))
}

fn verify_shard_against_disk_bounded(
    shard: &MemoryShard,
    repo_root: &Path,
    resolver: &dyn AnchorResolver,
    file_cache: &mut HashMap<(PathBuf, String), ContainedAnchorRead>,
    child_repos_cache: &mut Option<(Vec<PathBuf>, bool)>,
    limits: &VerificationBudgetLimits,
    counters: &mut VerificationWorkCounters,
) -> Result<(AnchorState, &'static str), &'static str> {
    if shard.anchors.is_empty() {
        return Ok((AnchorState::AnchorUnchanged, "[NO_CODE_ANCHOR]"));
    }

    let Ok(canonical_root) = fs::canonicalize(repo_root) else {
        return Ok((
            AnchorState::VerificationUnavailable,
            anchor_tag_for_state(AnchorState::VerificationUnavailable),
        ));
    };
    if !canonical_root.is_dir() {
        return Ok((
            AnchorState::VerificationUnavailable,
            anchor_tag_for_state(AnchorState::VerificationUnavailable),
        ));
    }

    let total_anchors = shard.anchors.len();
    let mut removed_count = 0usize;
    let mut any_partial_removed = false;
    let mut any_modified = false;
    let mut any_ambiguous = false;
    let mut any_unavailable = false;

    for anc in &shard.anchors {
        let rel_f = anc.file_path.trim();
        if rel_f.is_empty() {
            any_unavailable = true;
            continue;
        }
        let bytes = match load_anchor_bytes_bounded(
            &canonical_root,
            rel_f,
            file_cache,
            child_repos_cache,
            limits,
            counters,
        )? {
            BoundedAnchorLookup::Cached(ContainedAnchorRead::Present(b)) => b.as_slice(),
            BoundedAnchorLookup::Cached(ContainedAnchorRead::Missing) => {
                removed_count += 1;
                continue;
            }
            BoundedAnchorLookup::Cached(
                ContainedAnchorRead::UnsafePath | ContainedAnchorRead::Unavailable { .. },
            )
            | BoundedAnchorLookup::IncompleteChildFallback => {
                any_unavailable = true;
                continue;
            }
        };
        if limits
            .max_resolver_calls
            .is_some_and(|max_r| counters.resolver_calls >= max_r)
        {
            return Err("max_resolver_calls");
        }
        counters.resolver_calls += 1;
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
            AnchorState::PartialAnchorRemoved => any_partial_removed = true,
            AnchorState::TargetRemoved => removed_count += 1,
            AnchorState::AmbiguousTarget => any_ambiguous = true,
            AnchorState::VerificationUnavailable | AnchorState::RelocationCandidate => {
                any_unavailable = true;
            }
        }
    }

    let state = if removed_count == total_anchors {
        AnchorState::TargetRemoved
    } else if removed_count > 0 || any_partial_removed {
        AnchorState::PartialAnchorRemoved
    } else if any_modified {
        AnchorState::CodeModifiedSinceSaved
    } else if any_ambiguous {
        AnchorState::AmbiguousTarget
    } else if any_unavailable {
        AnchorState::VerificationUnavailable
    } else {
        AnchorState::AnchorUnchanged
    };
    Ok((state, anchor_tag_for_state(state)))
}

fn evaluate_recall_candidates_on_conn(
    conn: &Connection,
    store_ctx: &StoreContext,
    query: &RecallQuery,
    resolver: &dyn AnchorResolver,
    now: f64,
    enforce_l4_decay_prune: bool,
) -> Result<Vec<RecalledShard>, MemoryError> {
    let mut counters = VerificationWorkCounters::default();
    evaluate_recall_candidates_on_conn_with_stats(
        conn,
        store_ctx,
        query,
        resolver,
        now,
        enforce_l4_decay_prune,
        &mut counters,
    )
}

fn evaluate_recall_candidates_on_conn_with_stats(
    conn: &Connection,
    store_ctx: &StoreContext,
    query: &RecallQuery,
    resolver: &dyn AnchorResolver,
    now: f64,
    enforce_l4_decay_prune: bool,
    counters: &mut VerificationWorkCounters,
) -> Result<Vec<RecalledShard>, MemoryError> {
    let mut candidate_files: HashSet<String> = query.primary_files.keys().cloned().collect();
    candidate_files.extend(query.neighbor_files.iter().cloned());
    candidate_files.extend(query.community_files.iter().cloned());
    let shards = load_recall_candidate_shards(
        conn,
        &store_ctx.store_key,
        &candidate_files,
        query.include_preferences,
    )?;
    if shards.is_empty() {
        return Ok(Vec::new());
    }
    let limits = VerificationBudgetLimits::default();
    match evaluate_loaded_shards_with_budget(
        shards,
        store_ctx,
        query,
        resolver,
        now,
        enforce_l4_decay_prune,
        &limits,
        counters,
    ) {
        Ok(res) => Ok(res),
        Err(RecallEvalError::Memory(e)) => Err(e),
        Err(RecallEvalError::BudgetExceeded(reason)) => Err(MemoryError::InvalidInput(format!(
            "unexpected recall verification budget limit: {reason}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_loaded_shards_with_budget(
    shards: Vec<MemoryShard>,
    store_ctx: &StoreContext,
    query: &RecallQuery,
    resolver: &dyn AnchorResolver,
    now: f64,
    enforce_l4_decay_prune: bool,
    limits: &VerificationBudgetLimits,
    counters: &mut VerificationWorkCounters,
) -> Result<Vec<RecalledShard>, RecallEvalError> {
    struct Cand {
        shard: MemoryShard,
        anchor_state: AnchorState,
        anchor_tag: &'static str,
        applicability: &'static str,
        score: f64,
        conflict: bool,
    }

    let mut file_cache: HashMap<(PathBuf, String), ContainedAnchorRead> = HashMap::new();
    let mut child_repos_cache: Option<(Vec<PathBuf>, bool)> = None;
    let mut ancestry_cache: HashMap<(String, String), AncestryStatus> = HashMap::new();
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

        if limits
            .max_verified_shards
            .is_some_and(|max_s| counters.shards_evaluated >= max_s)
        {
            return Err(RecallEvalError::BudgetExceeded("max_verified_shards"));
        }
        counters.shards_evaluated += 1;
        let (anchor_state, anchor_tag) = verify_shard_against_disk_bounded(
            &s,
            &store_ctx.effective_code_root,
            resolver,
            &mut file_cache,
            &mut child_repos_cache,
            limits,
            counters,
        )
        .map_err(RecallEvalError::BudgetExceeded)?;
        if anchor_state == AnchorState::TargetRemoved {
            continue;
        }

        let app_enum = if s.scope == ShardScope::Repository {
            evaluate_shard_applicability(ShardScope::Repository, anchor_state, None)
        } else {
            let ancestry = match s
                .source_commit
                .as_deref()
                .map(str::trim)
                .filter(|sh| !sh.is_empty())
            {
                None => AncestryStatus::Unknown,
                Some(sha) => check_git_ancestry_budgeted(
                    &store_ctx.effective_code_root,
                    sha,
                    "HEAD",
                    &mut ancestry_cache,
                    limits,
                    counters,
                )
                .map_err(RecallEvalError::BudgetExceeded)?,
            };
            evaluate_shard_applicability(ShardScope::RevisionBound, anchor_state, Some(ancestry))
        };
        if app_enum == ShardApplicability::NotApplicable {
            continue;
        }
        let applicability = app_enum.as_str();

        let lex_bonus = if !query.goal_text.trim().is_empty() {
            (jaccard(&query.goal_text, &s.statement) * 0.6).min(0.22)
        } else {
            0.0
        };
        let fresh_mult = crate::effective_consumer_decay_weight(&s, now);
        if enforce_l4_decay_prune
            && (fresh_mult < L4_DECAY_PRUNE_THRESHOLD
                || !s.created_at.is_finite()
                || !s.updated_at.is_finite()
                || s.created_at < 0.0
                || s.updated_at < 0.0
                || s.updated_at > now + L4_MAX_ALLOWED_FUTURE_SKEW_SECS)
        {
            continue;
        }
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
            let suppressor_rank = crate::effective_consumer_trust(&cands[idx].shard).authority_rank();
            let target_protection_rank =
                if crate::has_legacy_protected_authority(&cands[t_idx].shard) {
                    cands[t_idx].shard.trust.authority_rank()
                } else {
                    TrustTier::Tentative.authority_rank()
                };
            if in_conflict || suppressor_rank < target_protection_rank {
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
                        let st = check_git_ancestry_budgeted(
                            &store_ctx.effective_code_root,
                            t_sha,
                            c_sha,
                            &mut ancestry_cache,
                            limits,
                            counters,
                        )
                        .map_err(RecallEvalError::BudgetExceeded)?;
                        if st == AncestryStatus::Ancestor {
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
        let verified_l5_authority = crate::has_verified_l5_authority(&item.shard);
        let effective_trust = crate::effective_consumer_trust(&item.shard);
        let mut tags = Vec::new();
        if item.conflict {
            tags.push("[UNRESOLVED_CONFLICT]".to_string());
        }
        tags.push(item.anchor_tag.to_string());
        tags.push(format!("[trust={}]", item.shard.trust.as_str()));
        if !verified_l5_authority && item.shard.trust != TrustTier::Tentative {
            let qual = match item.shard.trust {
                TrustTier::EvidenceVerified => {
                    "[stored_claim_unreplayed; effective_trust=TENTATIVE]"
                }
                TrustTier::OwnerConfirmed | TrustTier::ReferenceConfirmed => {
                    "[unverified_stored_claim; effective_trust=TENTATIVE]"
                }
                TrustTier::Tentative => unreachable!(),
            };
            tags.push(qual.to_string());
        }
        if item.applicability != "APPLICABLE" {
            tags.push(format!("[applicability={}]", item.applicability));
        }

        let partners: Vec<String> = conflict_partners
            .get(&item.shard.id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();

        let ev_meta_json =
            serde_json::to_string(&item.shard.evidence_meta).unwrap_or_else(|_| "{}".to_string());
        let authority = classify_l4_authority(
            item.shard.trust.as_str(),
            &item.shard.evidence_raw,
            &ev_meta_json,
        );
        let delivery_anchors: Vec<DeliveryAnchorIdentity> = item
            .shard
            .anchors
            .iter()
            .map(|a| DeliveryAnchorIdentity {
                file_path: a.file_path.clone(),
                symbol_name: a.symbol_name.clone().unwrap_or_default(),
                canonical_key: a.canonical_key.clone().unwrap_or_default(),
            })
            .collect();
        let state_sig = compute_delivery_identity_v1(&DeliveryIdentityInput {
            shard_id: &item.shard.id,
            store_key: &store_ctx.store_key,
            kind: item.shard.kind.as_str(),
            scope: item.shard.scope.as_str(),
            statement: &item.shard.statement,
            stored_trust: item.shard.trust.as_str(),
            effective_trust: effective_trust.as_str(),
            evidence_raw: &item.shard.evidence_raw,
            technical_evidence: authority.technical_evidence,
            human_authority: authority.human_authority,
            malformed_metadata: authority.malformed_metadata,
            anchor_state: if delivery_anchors.is_empty() {
                None
            } else {
                Some(item.anchor_state)
            },
            applicability: item.applicability,
            conflict: item.conflict,
            conflict_partners: &partners,
            anchors: &delivery_anchors,
        });

        out.push(RecalledShard {
            id: item.shard.id.clone(),
            kind: item.shard.kind,
            statement: item.shard.statement.clone(),
            trust: item.shard.trust,
            effective_trust,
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
            verified_l5_authority,
            anchor_files: item.shard.anchors.iter().map(|a| a.file_path.clone()).collect(),
            anchor_symbols: item
                .shard
                .anchors
                .iter()
                .map(|a| {
                    let recorded = clean_symbol_name(a.symbol_name.as_deref()).replace("::", ".");
                    let last = recorded.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                    // Transient identity: exact canonical part when a canonical key exists (top-level
                    // included), else the recorded symbol (`N:`). Mirrored by `priornoesis prepare`.
                    let full = match a.canonical_key.as_deref().filter(|c| !c.trim().is_empty()) {
                        Some(ck) => {
                            let no_kind = ck.rsplit_once('#').map(|(x, _)| x).unwrap_or(ck);
                            let part = no_kind
                                .strip_prefix(&format!("{}::", a.file_path))
                                .unwrap_or(no_kind)
                                .replace("::", ".");
                            format!("C:{part}")
                        }
                        None => format!("N:{recorded}"),
                    };
                    (a.file_path.clone(), last, full)
                })
                .collect(),
        });
    }

    Ok(out)
}

/// Read `compact_epoch` on an existing SQLite connection/transaction ONLY if `lifecycle_tracked == 1` (CE08-A fail-open).
pub fn read_compact_epoch_conn(
    conn: &Connection,
    platform: Platform,
    session_id: Option<&str>,
) -> Option<i64> {
    let sid = session_id?.trim();
    if sid.is_empty() || sid == "default" {
        return None;
    }
    let hkey = HostSessionKey::new(platform, sid).storage_key();
    let row: Option<(i64, i64)> = conn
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

/// Read `compact_epoch` from `cache.sqlite::anchor_meters` ONLY if `lifecycle_tracked == 1` (CE08-A fail-open).
pub fn read_compact_epoch(cache_db: &CacheDb, platform: Platform, session_id: Option<&str>) -> Option<i64> {
    read_compact_epoch_conn(cache_db.conn(), platform, session_id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundDeliveryTarget {
    pub platform: Platform,
    pub session_id: String,
    pub compact_epoch: i64,
    pub explicit_epoch_override: bool,
}

/// Bind an explicit delivery scope and emission epoch BEFORE writing/flushing output (`MEMORY-04B-R1`).
pub fn bind_delivery_target_before_emission(
    storage: &StorageManager,
    repo_root: &Path,
    session_id: Option<&str>,
    platform: Option<&str>,
    explicit_epoch: Option<i64>,
) -> Option<BoundDeliveryTarget> {
    if matches!(explicit_epoch, Some(ep) if ep < 0) {
        return None;
    }
    let (resolved_platform, sid) = resolve_delivery_scope_identity(session_id, platform, repo_root)?;
    if let Some(ep) = explicit_epoch {
        return Some(BoundDeliveryTarget {
            platform: resolved_platform,
            session_id: sid,
            compact_epoch: ep,
            explicit_epoch_override: true,
        });
    }
    let cache_db = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK).ok()?;
    let epoch = read_compact_epoch(&cache_db, resolved_platform, Some(&sid))?;
    Some(BoundDeliveryTarget {
        platform: resolved_platform,
        session_id: sid,
        compact_epoch: epoch,
        explicit_epoch_override: false,
    })
}

/// Detailed receipt persistence outcome (`MEMORY-05A` truthful affected-row accounting).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceiptCommitReport {
    pub attempted: usize,
    pub sql_ok: usize,
    pub rows_affected: usize,
    pub committed_rows: usize,
    pub committed: bool,
    pub skipped_epoch_mismatch: bool,
}

/// Persist delivery receipts post-flush against a previously bound emission target (`MEMORY-04B-R1`, `MEMORY-05A`).
/// When `!target.explicit_epoch_override`, verifies inside one `IMMEDIATE` transaction that the live
/// tracked `compact_epoch` still equals `target.compact_epoch`; if compaction advanced or tracking disappeared
/// between preparation/emission and commit, skips writing receipts so earlier output never suppresses epoch `N+1`.
/// Reports actual SQLite affected rows (`Ok(changed)`) committed; older-epoch monotonic no-ops return `0`
/// and any SQL error aborts and rolls back the transaction with `committed = false, committed_rows = 0`.
pub fn commit_bound_delivery_receipts_detailed(
    storage: &StorageManager,
    repo_root: &Path,
    shards: &[DeliveredShardRef],
    target: &BoundDeliveryTarget,
    channel: &str,
) -> DeliveryReceiptCommitReport {
    let mut report = DeliveryReceiptCommitReport::default();
    let sid = target.session_id.trim();
    if shards.is_empty() || target.compact_epoch < 0 || sid.is_empty() || sid == "default" {
        return report;
    }
    let Ok(mut cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return report;
    };
    let Ok(tx) = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
    else {
        return report;
    };
    if !target.explicit_epoch_override
        && read_compact_epoch_conn(&tx, target.platform, Some(sid)) != Some(target.compact_epoch)
    {
        report.skipped_epoch_mismatch = true;
        return report;
    }

    let mut default_store_key: Option<String> = None;
    let now = now_unix_secs();
    for s in shards {
        report.attempted += 1;
        let skey = if s.store_key.is_empty() {
            default_store_key
                .get_or_insert_with(|| resolve_store_context(repo_root).store_key)
                .as_str()
        } else {
            s.store_key.as_str()
        };
        let scope_hash = DeliveryScope {
            platform: target.platform,
            store_key: skey.to_string(),
            session_id: sid.to_string(),
        }
        .scope_hash();
        match tx.execute(
            "INSERT INTO memory_seen_deliveries
             (delivery_scope_hash, shard_id, compact_epoch, state_sig, channel, delivered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(delivery_scope_hash, shard_id) DO UPDATE SET
               compact_epoch = excluded.compact_epoch,
               state_sig = excluded.state_sig,
               channel = excluded.channel,
               delivered_at = excluded.delivered_at
             WHERE excluded.compact_epoch >= memory_seen_deliveries.compact_epoch",
            params![scope_hash, &s.id, target.compact_epoch, &s.state_sig, channel, now],
        ) {
            Ok(changed) => {
                report.sql_ok += 1;
                report.rows_affected += changed;
            }
            Err(_) => {
                // Dropping `tx` without commit rolls back the transaction.
                return report;
            }
        }
    }
    if tx.commit().is_ok() {
        report.committed = true;
        report.committed_rows = report.rows_affected;
    }
    report
}

/// Persist delivery receipts post-flush against a previously bound emission target (`MEMORY-04B-R1`),
/// returning the exact committed affected row count (`MEMORY-05A`).
pub fn commit_bound_delivery_receipts(
    storage: &StorageManager,
    repo_root: &Path,
    shards: &[DeliveredShardRef],
    target: &BoundDeliveryTarget,
    channel: &str,
) -> usize {
    commit_bound_delivery_receipts_detailed(storage, repo_root, shards, target, channel)
        .committed_rows
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuedMemoryRevalidation {
    StillEligible,
    OmitIneligible,
    OmitAlreadyDelivered,
    OmitUnavailable,
}

struct QueuedReadTxGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> QueuedReadTxGuard<'a> {
    fn begin_deferred(conn: &'a Connection) -> rusqlite::Result<Self> {
        if conn.is_autocommit() {
            conn.execute_batch("BEGIN DEFERRED;")?;
            Ok(Self { conn, active: true })
        } else {
            Ok(Self {
                conn,
                active: false,
            })
        }
    }
}

impl Drop for QueuedReadTxGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

/// Narrow proportional work budget for queued hook Memory revalidation (`MEMORY-04C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedRevalidationBudget {
    pub max_queued_refs: usize,
    pub max_stores: usize,
    #[serde(default = "default_max_discovery_dirs")]
    pub max_discovery_dirs: usize,
    #[serde(default = "default_max_discovery_entries")]
    pub max_discovery_entries: usize,
    pub max_peer_scan_rows: usize,
    pub max_verified_shards: usize,
    pub max_anchor_files_read: usize,
    pub max_single_anchor_file_bytes: usize,
    pub max_aggregate_anchor_bytes: usize,
    pub max_git_ancestry_checks: usize,
    pub max_resolver_calls: usize,
    pub sqlite_query_work_timeout_ms: u64,
}

impl Default for QueuedRevalidationBudget {
    fn default() -> Self {
        Self {
            max_queued_refs: 16,
            max_stores: 5,
            max_discovery_dirs: default_max_discovery_dirs(),
            max_discovery_entries: default_max_discovery_entries(),
            max_peer_scan_rows: 128,
            max_verified_shards: 24,
            max_anchor_files_read: 16,
            max_single_anchor_file_bytes: 262_144,
            max_aggregate_anchor_bytes: 1_048_576,
            max_git_ancestry_checks: 16,
            max_resolver_calls: 32,
            sqlite_query_work_timeout_ms: 250,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedRevalidationStats {
    pub stores_checked: usize,
    pub child_repo_scans: usize,
    pub discovery_dirs_visited: usize,
    pub discovery_entries_scanned: usize,
    pub discovery_truncated: bool,
    pub queued_refs_checked: usize,
    pub peer_rows_scanned: usize,
    pub verified_shards: usize,
    pub anchor_files_read: usize,
    pub anchor_bytes_read: usize,
    pub anchor_bytes_retained: usize,
    pub aggregate_anchor_bytes: usize,
    pub git_ancestry_checks: usize,
    pub resolver_calls: usize,
}

fn sync_reval_stats_from_eval_counters(
    stats: &mut QueuedRevalidationStats,
    eval_counters: &VerificationWorkCounters,
) {
    stats.discovery_dirs_visited = eval_counters.discovery_dirs_visited;
    stats.discovery_entries_scanned = eval_counters.discovery_entries_scanned;
    stats.discovery_truncated |= eval_counters.discovery_truncated;
    stats.anchor_files_read = eval_counters.anchor_files_read;
    stats.anchor_bytes_read = eval_counters.anchor_bytes_read;
    stats.anchor_bytes_retained = eval_counters.anchor_bytes_retained;
    stats.aggregate_anchor_bytes = eval_counters.aggregate_anchor_bytes;
    stats.git_ancestry_checks = eval_counters.git_ancestry_checks;
    stats.resolver_calls = eval_counters.resolver_calls;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedRevalidationReport {
    pub outcome: QueuedMemoryRevalidation,
    pub stats: QueuedRevalidationStats,
    pub budget_exceeded: Option<&'static str>,
}

fn collect_bounded_peer_candidate_ids(
    conn: &Connection,
    store_key: &str,
    queued_shards: &[MemoryShard],
    include_preferences: bool,
    max_peer_scan_rows: usize,
) -> Result<(HashSet<String>, HashSet<String>), &'static str> {
    let queued_ids: HashSet<String> = queued_shards.iter().map(|s| s.id.clone()).collect();
    let mut explicit_link_ids: HashSet<String> = HashSet::new();
    let mut peer_ids: HashSet<String> = HashSet::new();

    let mut anchor_files: BTreeSet<String> = BTreeSet::new();
    let mut any_pref = include_preferences;
    for q in queued_shards {
        if q.kind == ShardKind::OwnerPreference {
            any_pref = true;
        }
        for cid in &q.conflicts_with {
            if !queued_ids.contains(cid) {
                explicit_link_ids.insert(cid.clone());
            }
        }
        for tid in &q.supersedes_candidates {
            if !queued_ids.contains(tid) {
                explicit_link_ids.insert(tid.clone());
            }
        }
        for a in &q.anchors {
            if !a.file_path.is_empty() {
                anchor_files.insert(a.file_path.clone());
            }
        }
    }

    // 1. Explicit active 1-hop conflicts_with / supersedes_candidate links touching any queued shard.
    let q_vec: Vec<String> = queued_ids.iter().cloned().collect();
    let link_cap = max_peer_scan_rows.saturating_add(queued_ids.len()).saturating_add(1);
    for chunk in q_vec.chunks(200) {
        let placeholders = (0..chunk.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let limit_param = format!("?{}", chunk.len() + 2);
        let sql_dst = format!(
            "SELECT DISTINCT ml.dst_shard_id
             FROM memory_links ml
             JOIN memory_shards ms ON ms.id = ml.dst_shard_id
             WHERE ms.store_key = ?1 AND ms.status = 'active'
               AND ml.link_type IN ('conflicts_with', 'supersedes_candidate')
               AND ml.src_shard_id IN ({placeholders})
             ORDER BY 1 ASC
             LIMIT {limit_param}"
        );
        let mut stmt = conn.prepare(&sql_dst).map_err(|_| "sqlite_error")?;
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() + 2);
        bind_vals.push(rusqlite::types::Value::Text(store_key.to_string()));
        for id in chunk {
            bind_vals.push(rusqlite::types::Value::Text(id.clone()));
        }
        bind_vals.push(rusqlite::types::Value::Integer(link_cap as i64));
        let rows = stmt
            .query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))
            .map_err(|_| "sqlite_error")?;
        for r in rows {
            let pid = r.map_err(|_| "sqlite_error")?;
            if !queued_ids.contains(&pid) {
                explicit_link_ids.insert(pid.clone());
                peer_ids.insert(pid);
                if peer_ids.len() > max_peer_scan_rows {
                    return Err("max_peer_scan_rows");
                }
            }
        }

        let sql_src = format!(
            "SELECT DISTINCT ml.src_shard_id
             FROM memory_links ml
             JOIN memory_shards ms ON ms.id = ml.src_shard_id
             WHERE ms.store_key = ?1 AND ms.status = 'active'
               AND ml.link_type IN ('conflicts_with', 'supersedes_candidate')
               AND ml.dst_shard_id IN ({placeholders})
             ORDER BY 1 ASC
             LIMIT {limit_param}"
        );
        let mut stmt2 = conn.prepare(&sql_src).map_err(|_| "sqlite_error")?;
        let rows2 = stmt2
            .query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))
            .map_err(|_| "sqlite_error")?;
        for r in rows2 {
            let pid = r.map_err(|_| "sqlite_error")?;
            if !queued_ids.contains(&pid) {
                explicit_link_ids.insert(pid.clone());
                peer_ids.insert(pid);
                if peer_ids.len() > max_peer_scan_rows {
                    return Err("max_peer_scan_rows");
                }
            }
        }
    }

    // 2. Incoming active supersedes_candidate links targeting explicit partners so partner
    // supersession remains observable.
    if !explicit_link_ids.is_empty() {
        let p_vec: Vec<String> = explicit_link_ids.iter().cloned().collect();
        for chunk in p_vec.chunks(200) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let limit_param = format!("?{}", chunk.len() + 2);
            let sql_in = format!(
                "SELECT DISTINCT ml.src_shard_id
                 FROM memory_links ml
                 JOIN memory_shards ms ON ms.id = ml.src_shard_id
                 WHERE ms.store_key = ?1 AND ms.status = 'active'
                   AND ml.link_type = 'supersedes_candidate'
                   AND ml.dst_shard_id IN ({placeholders})
                 ORDER BY 1 ASC
                 LIMIT {limit_param}"
            );
            let mut stmt = conn.prepare(&sql_in).map_err(|_| "sqlite_error")?;
            let mut bind_vals: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() + 2);
            bind_vals.push(rusqlite::types::Value::Text(store_key.to_string()));
            for id in chunk {
                bind_vals.push(rusqlite::types::Value::Text(id.clone()));
            }
            bind_vals.push(rusqlite::types::Value::Integer(link_cap as i64));
            let rows = stmt
                .query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))
                .map_err(|_| "sqlite_error")?;
            for r in rows {
                let pid = r.map_err(|_| "sqlite_error")?;
                if !queued_ids.contains(&pid) {
                    explicit_link_ids.insert(pid.clone());
                    peer_ids.insert(pid);
                    if peer_ids.len() > max_peer_scan_rows {
                        return Err("max_peer_scan_rows");
                    }
                }
            }
        }
    }

    // 3. Same-anchor active peers bounded by max_peer_scan_rows + queued_ids + 1 so silent truncation is impossible.
    if !anchor_files.is_empty() {
        let files_vec: Vec<String> = anchor_files.into_iter().collect();
        for chunk in files_vec.chunks(200) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let limit_param = format!("?{}", chunk.len() + 2);
            let sql = format!(
                "SELECT DISTINCT s.id
                 FROM memory_shards s
                 JOIN memory_anchors a ON a.shard_id = s.id
                 WHERE s.store_key = ?1 AND s.status = 'active' AND a.file_path IN ({placeholders})
                 LIMIT {limit_param}"
            );
            let mut stmt = conn.prepare(&sql).map_err(|_| "sqlite_error")?;
            let mut bind_vals: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() + 2);
            bind_vals.push(rusqlite::types::Value::Text(store_key.to_string()));
            for fp in chunk {
                bind_vals.push(rusqlite::types::Value::Text(fp.clone()));
            }
            bind_vals.push(rusqlite::types::Value::Integer(link_cap as i64));
            let rows = stmt
                .query_map(params_from_iter(bind_vals.iter()), |r| r.get::<_, String>(0))
                .map_err(|_| "sqlite_error")?;
            for r in rows {
                let pid = r.map_err(|_| "sqlite_error")?;
                if !queued_ids.contains(&pid) {
                    peer_ids.insert(pid);
                    if peer_ids.len() > max_peer_scan_rows {
                        return Err("max_peer_scan_rows");
                    }
                }
            }
        }
    }

    // 4. Same-store OWNER_PREFERENCE peers when preference conflict/supersession applies.
    if any_pref {
        let mut stmt = conn
            .prepare(
                "SELECT id FROM memory_shards
                 WHERE store_key = ?1 AND status = 'active' AND kind = 'OWNER_PREFERENCE'
                 LIMIT ?2",
            )
            .map_err(|_| "sqlite_error")?;
        let rows = stmt
            .query_map(params![store_key, link_cap as i64], |r| r.get::<_, String>(0))
            .map_err(|_| "sqlite_error")?;
        for r in rows {
            let pid = r.map_err(|_| "sqlite_error")?;
            if !queued_ids.contains(&pid) {
                peer_ids.insert(pid);
                if peer_ids.len() > max_peer_scan_rows {
                    return Err("max_peer_scan_rows");
                }
            }
        }
    }

    Ok((peer_ids, explicit_link_ids))
}

fn filter_relevant_peers_for_queued(
    queued_shards: &[MemoryShard],
    peers: Vec<MemoryShard>,
    explicit_link_ids: &HashSet<String>,
) -> Vec<MemoryShard> {
    if peers.is_empty() {
        return Vec::new();
    }
    let queued_ids: HashSet<&str> = queued_shards.iter().map(|q| q.id.as_str()).collect();
    let queued_displays: HashMap<String, Vec<(&str, Option<&str>)>> = {
        let mut map: HashMap<String, Vec<(&str, Option<&str>)>> = HashMap::new();
        for q in queued_shards {
            let disp = format_anchor_display(q);
            if disp != "repo-wide" {
                map.entry(disp)
                    .or_default()
                    .push((q.statement.as_str(), q.recorded_branch.as_deref()));
            }
        }
        map
    };

    let mut relevant_ids: HashSet<String> = HashSet::new();
    for p in &peers {
        let mut keep = explicit_link_ids.contains(&p.id)
            || p.supersedes_candidates
                .iter()
                .any(|tid| queued_ids.contains(tid.as_str()))
            || p.conflicts_with
                .iter()
                .any(|cid| queued_ids.contains(cid.as_str()));

        if !keep {
            for q in queued_shards {
                if has_polarity_conflict(&p.statement, &q.statement) {
                    keep = true;
                    break;
                }
            }
        }
        if !keep && !queued_displays.is_empty() {
            let disp = format_anchor_display(p);
            if let Some(qlist) = queued_displays.get(&disp) {
                if qlist.iter().any(|(q_stmt, q_br)| {
                    *q_stmt != p.statement.as_str() && *q_br != p.recorded_branch.as_deref()
                }) {
                    keep = true;
                }
            }
        }
        if keep {
            relevant_ids.insert(p.id.clone());
        }
    }

    // Preserve incoming supersedes_candidates onto any relevant peer (1 extra in-memory pass).
    if !relevant_ids.is_empty() {
        for p in &peers {
            if !relevant_ids.contains(&p.id)
                && p.supersedes_candidates
                    .iter()
                    .any(|tid| relevant_ids.contains(tid))
            {
                relevant_ids.insert(p.id.clone());
            }
        }
    }

    peers
        .into_iter()
        .filter(|p| relevant_ids.contains(&p.id))
        .collect()
}

/// Revalidate a queued automatic Memory delivery item at the actual emission boundary (`MEMORY-04B-R1` / `MEMORY-04C`).
/// Verifies strictly read-only that every referenced shard remains active, current under disk/git checks,
/// materially identical (`dsig-v1:` `state_sig` match), non-decayed, and not already identically delivered
/// in the current `(scope, live_epoch)`.
#[allow(clippy::too_many_arguments)]
pub fn revalidate_queued_memory_delivery(
    storage: &StorageManager,
    cache_db: &CacheDb,
    repo_root: &Path,
    delivered_shards: &[DeliveredShardRef],
    include_preferences: bool,
    platform: Platform,
    session_id: Option<&str>,
    live_epoch: Option<i64>,
    resolver: &dyn AnchorResolver,
) -> QueuedMemoryRevalidation {
    revalidate_queued_memory_delivery_with_budget(
        storage,
        cache_db,
        repo_root,
        delivered_shards,
        include_preferences,
        platform,
        session_id,
        live_epoch,
        resolver,
        &QueuedRevalidationBudget::default(),
    )
    .outcome
}

/// Bounded targeted queued Memory revalidation returning outcome plus measured work diagnostics (`MEMORY-04C`).
/// Never treats incomplete/over-budget checks as proof of continued eligibility (`OmitUnavailable`).
#[allow(clippy::too_many_arguments)]
pub fn revalidate_queued_memory_delivery_with_budget(
    storage: &StorageManager,
    cache_db: &CacheDb,
    repo_root: &Path,
    delivered_shards: &[DeliveredShardRef],
    include_preferences: bool,
    platform: Platform,
    session_id: Option<&str>,
    live_epoch: Option<i64>,
    resolver: &dyn AnchorResolver,
    budget: &QueuedRevalidationBudget,
) -> QueuedRevalidationReport {
    let mut stats = QueuedRevalidationStats::default();
    if delivered_shards.is_empty() {
        return QueuedRevalidationReport {
            outcome: QueuedMemoryRevalidation::OmitIneligible,
            stats,
            budget_exceeded: None,
        };
    }
    if delivered_shards.len() > budget.max_queued_refs {
        return QueuedRevalidationReport {
            outcome: QueuedMemoryRevalidation::OmitUnavailable,
            stats,
            budget_exceeded: Some("max_queued_refs"),
        };
    }

    let ro_sdb = match StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_SILENT_HOOK,
    ) {
        ReadOnlyStateOpen::Absent => {
            return QueuedRevalidationReport {
                outcome: QueuedMemoryRevalidation::OmitIneligible,
                stats,
                budget_exceeded: None,
            };
        }
        ReadOnlyStateOpen::Unavailable { .. } => {
            return QueuedRevalidationReport {
                outcome: QueuedMemoryRevalidation::OmitUnavailable,
                stats,
                budget_exceeded: Some("state_db_unavailable"),
            };
        }
        ReadOnlyStateOpen::Opened(db) => db,
    };
    let _guard = ro_sdb.arm_query_work_guard(Duration::from_millis(
        budget.sqlite_query_work_timeout_ms.max(1),
    ));
    let Ok(_read_tx) = QueuedReadTxGuard::begin_deferred(ro_sdb.conn()) else {
        return QueuedRevalidationReport {
            outcome: QueuedMemoryRevalidation::OmitUnavailable,
            stats,
            budget_exceeded: Some("sqlite_read_tx"),
        };
    };

    let mut eval_counters = VerificationWorkCounters::default();
    let res_ctx = resolve_store_context_bounded_detailed(
        repo_root,
        2,
        budget.max_stores.max(8),
        budget.max_discovery_dirs,
        budget.max_discovery_entries,
    );
    if res_ctx.dirs_visited > 0 {
        stats.child_repo_scans += 1;
    }
    eval_counters.discovery_dirs_visited = res_ctx.dirs_visited;
    eval_counters.discovery_entries_scanned = res_ctx.entries_scanned;
    eval_counters.discovery_truncated = res_ctx.truncated;
    sync_reval_stats_from_eval_counters(&mut stats, &eval_counters);

    let mut ctx_by_store: HashMap<String, StoreContext> = HashMap::new();
    if let Some(ref primary_ctx) = res_ctx.resolved {
        ctx_by_store.insert(primary_ctx.store_key.clone(), primary_ctx.clone());
    }
    for cr in &res_ctx.discovered_child_repos {
        if let Some(ctx) = resolve_direct_git_store_context(cr) {
            ctx_by_store.entry(ctx.store_key.clone()).or_insert(ctx);
        }
    }

    let mut grouped: HashMap<String, Vec<&DeliveredShardRef>> = HashMap::new();
    for dref in delivered_shards {
        let skey = if dref.store_key.is_empty() {
            let Some(ref primary_ctx) = res_ctx.resolved else {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitUnavailable,
                    stats,
                    budget_exceeded: Some(if res_ctx.truncated {
                        "max_discovery_bounds"
                    } else {
                        "store_context_missing"
                    }),
                };
            };
            primary_ctx.store_key.clone()
        } else {
            dref.store_key.clone()
        };
        grouped.entry(skey).or_default().push(dref);
    }
    if grouped.len() > budget.max_stores {
        return QueuedRevalidationReport {
            outcome: QueuedMemoryRevalidation::OmitUnavailable,
            stats,
            budget_exceeded: Some("max_stores"),
        };
    }

    let limits = VerificationBudgetLimits {
        max_verified_shards: Some(budget.max_verified_shards),
        max_discovery_dirs: Some(budget.max_discovery_dirs),
        max_discovery_entries: Some(budget.max_discovery_entries),
        fail_closed_on_incomplete_discovery: true,
        max_anchor_files_read: Some(budget.max_anchor_files_read),
        max_single_anchor_file_bytes: Some(budget.max_single_anchor_file_bytes),
        fail_closed_on_single_file_oversize: true,
        max_aggregate_anchor_bytes: Some(budget.max_aggregate_anchor_bytes),
        max_git_ancestry_checks: Some(budget.max_git_ancestry_checks),
        max_resolver_calls: Some(budget.max_resolver_calls),
        git_subprocess_timeout_ms: Some(budget.sqlite_query_work_timeout_ms.clamp(10, 250)),
        max_git_stdout_bytes: Some(4_096),
    };
    let now = now_unix_secs();

    for (skey, refs) in &grouped {
        let Some(store_ctx) = ctx_by_store.get(skey) else {
            return QueuedRevalidationReport {
                outcome: QueuedMemoryRevalidation::OmitUnavailable,
                stats,
                budget_exceeded: Some(if res_ctx.truncated {
                    "max_discovery_bounds"
                } else {
                    "store_context_missing"
                }),
            };
        };
        stats.stores_checked += 1;
        stats.queued_refs_checked += refs.len();

        let queued_id_list: Vec<String> = refs
            .iter()
            .map(|r| r.id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let Ok(queued_shards) = load_shards_by_ids(ro_sdb.conn(), skey, &queued_id_list) else {
            return QueuedRevalidationReport {
                outcome: QueuedMemoryRevalidation::OmitUnavailable,
                stats,
                budget_exceeded: Some("sqlite_query_work"),
            };
        };

        let queued_by_id: HashMap<&str, &MemoryShard> = queued_shards
            .iter()
            .map(|s| (s.id.as_str(), s))
            .collect();
        let mut primary_files: HashMap<String, HashSet<String>> = HashMap::new();
        let mut any_pref = include_preferences;
        for dref in refs {
            let Some(&q) = queued_by_id.get(dref.id.as_str()) else {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitIneligible,
                    stats,
                    budget_exceeded: None,
                };
            };
            if q.status != ShardStatus::Active {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitIneligible,
                    stats,
                    budget_exceeded: None,
                };
            }
            if q.kind == ShardKind::OwnerPreference {
                any_pref = true;
            }
            for a in &q.anchors {
                primary_files.entry(a.file_path.clone()).or_default();
            }
        }

        let rem_peer_rows = budget.max_peer_scan_rows.saturating_sub(stats.peer_rows_scanned);
        let (peer_ids, explicit_link_ids) = match collect_bounded_peer_candidate_ids(
            ro_sdb.conn(),
            skey,
            &queued_shards,
            any_pref,
            rem_peer_rows,
        ) {
            Ok(v) => v,
            Err(reason) => {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitUnavailable,
                    stats,
                    budget_exceeded: Some(reason),
                };
            }
        };

        stats.peer_rows_scanned += peer_ids.len();
        let peers_loaded = if peer_ids.is_empty() {
            Vec::new()
        } else {
            let p_vec: Vec<String> = peer_ids.into_iter().collect();
            let Ok(p) = load_shards_by_ids(ro_sdb.conn(), skey, &p_vec) else {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitUnavailable,
                    stats,
                    budget_exceeded: Some("sqlite_query_work"),
                };
            };
            p
        };

        let relevant_peers =
            filter_relevant_peers_for_queued(&queued_shards, peers_loaded, &explicit_link_ids);
        let mut verify_shards = queued_shards;
        verify_shards.extend(relevant_peers);

        if stats.verified_shards.saturating_add(verify_shards.len()) > budget.max_verified_shards {
            return QueuedRevalidationReport {
                outcome: QueuedMemoryRevalidation::OmitUnavailable,
                stats,
                budget_exceeded: Some("max_verified_shards"),
            };
        }
        stats.verified_shards += verify_shards.len();

        let query = RecallQuery {
            repo_root: store_ctx.effective_code_root.clone(),
            primary_files,
            include_preferences: any_pref,
            limit: verify_shards.len().max(1),
            ..Default::default()
        };

        let live_items = match evaluate_loaded_shards_with_budget(
            verify_shards,
            store_ctx,
            &query,
            resolver,
            now,
            true,
            &limits,
            &mut eval_counters,
        ) {
            Ok(items) => items,
            Err(RecallEvalError::BudgetExceeded(reason)) => {
                sync_reval_stats_from_eval_counters(&mut stats, &eval_counters);
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitUnavailable,
                    stats,
                    budget_exceeded: Some(reason),
                };
            }
            Err(RecallEvalError::Memory(_)) => {
                sync_reval_stats_from_eval_counters(&mut stats, &eval_counters);
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitUnavailable,
                    stats,
                    budget_exceeded: Some("memory_eval_error"),
                };
            }
        };

        sync_reval_stats_from_eval_counters(&mut stats, &eval_counters);

        let live_by_id: HashMap<&str, &RecalledShard> =
            live_items.iter().map(|s| (s.id.as_str(), s)).collect();
        for dref in refs {
            let Some(live) = live_by_id.get(dref.id.as_str()) else {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitIneligible,
                    stats,
                    budget_exceeded: None,
                };
            };
            if live.state_sig != dref.state_sig {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitIneligible,
                    stats,
                    budget_exceeded: None,
                };
            }
        }
    }

    if let (Some((scope_plat, scope_sid)), Some(ep)) = (
        resolve_delivery_scope_identity(session_id, Some(platform.as_str()), repo_root),
        live_epoch,
    ) {
        if ep >= 0 {
            let mut all_seen = true;
            for dref in delivered_shards {
                let skey = if dref.store_key.is_empty() {
                    let Some(ref primary_ctx) = res_ctx.resolved else {
                        return QueuedRevalidationReport {
                            outcome: QueuedMemoryRevalidation::OmitUnavailable,
                            stats,
                            budget_exceeded: Some(if res_ctx.truncated {
                                "max_discovery_bounds"
                            } else {
                                "store_context_missing"
                            }),
                        };
                    };
                    primary_ctx.store_key.as_str()
                } else {
                    dref.store_key.as_str()
                };
                let scope_hash = DeliveryScope {
                    platform: scope_plat,
                    store_key: skey.to_string(),
                    session_id: scope_sid.clone(),
                }
                .scope_hash();
                let seen_row: Option<(i64, String, f64)> = cache_db
                    .conn()
                    .query_row(
                        "SELECT compact_epoch, state_sig, delivered_at
                         FROM memory_seen_deliveries
                         WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                        params![&scope_hash, &dref.id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .ok();
                let is_same_seen = seen_row.is_some_and(|(rec_ep, rec_sig, rec_ts)| {
                    let age = now - rec_ts;
                    rec_ts.is_finite()
                        && rec_ts >= 0.0
                        && age >= -300.0
                        && age < 18.0 * 3600.0
                        && rec_ep == ep
                        && rec_sig == dref.state_sig
                });
                if !is_same_seen {
                    all_seen = false;
                    break;
                }
            }
            if all_seen {
                return QueuedRevalidationReport {
                    outcome: QueuedMemoryRevalidation::OmitAlreadyDelivered,
                    stats,
                    budget_exceeded: None,
                };
            }
        }
    }

    QueuedRevalidationReport {
        outcome: QueuedMemoryRevalidation::StillEligible,
        stats,
        budget_exceeded: None,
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
    if epoch < 0 {
        return all_ids;
    }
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
                let age = now - r.3;
                if r.3.is_finite() && r.3 >= 0.0 && age >= -300.0 && age < 18.0 * 3600.0 {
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
                       delivered_at = excluded.delivered_at
                     WHERE excluded.compact_epoch >= memory_seen_deliveries.compact_epoch",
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
    if matches!(explicit_epoch, Some(ep) if ep < 0) {
        return 0;
    }
    let Some((resolved_platform, sid)) = resolve_delivery_scope_identity(session_id, platform, repo_root) else {
        return 0;
    };
    let Ok(mut cache_db) = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK) else {
        return 0;
    };
    let Some(epoch) = explicit_epoch.or_else(|| read_compact_epoch(&cache_db, resolved_platform, Some(&sid))) else {
        return 0;
    };
    let Ok(tx) = cache_db
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
    else {
        return 0;
    };
    let mut default_store_key: Option<String> = None;
    let now = now_unix_secs();

    let mut rows_affected = 0usize;
    for s in shards {
        let skey = if s.store_key.is_empty() {
            default_store_key
                .get_or_insert_with(|| resolve_store_context(repo_root).store_key)
                .as_str()
        } else {
            s.store_key.as_str()
        };
        let scope_hash = DeliveryScope {
            platform: resolved_platform,
            store_key: skey.to_string(),
            session_id: sid.clone(),
        }
        .scope_hash();
        match tx.execute(
            "INSERT INTO memory_seen_deliveries
             (delivery_scope_hash, shard_id, compact_epoch, state_sig, channel, delivered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(delivery_scope_hash, shard_id) DO UPDATE SET
               compact_epoch = excluded.compact_epoch,
               state_sig = excluded.state_sig,
               channel = excluded.channel,
               delivered_at = excluded.delivered_at
             WHERE excluded.compact_epoch >= memory_seen_deliveries.compact_epoch",
            params![scope_hash, &s.id, epoch, &s.state_sig, channel, now],
        ) {
            Ok(changed) => rows_affected += changed,
            Err(_) => {
                // Dropping `tx` without commit rolls back the transaction.
                return 0;
            }
        }
    }
    if tx.commit().is_ok() {
        rows_affected
    } else {
        0
    }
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

fn collect_atomic_conflict_units(ordered: &[RecalledShard]) -> Vec<Vec<usize>> {
    let idx_by_id: HashMap<&str, usize> = ordered
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); ordered.len()];
    for (i, s) in ordered.iter().enumerate() {
        for pid in &s.conflict_partners {
            if let Some(&j) = idx_by_id.get(pid.as_str()) {
                if i != j {
                    adj[i].insert(j);
                    adj[j].insert(i);
                }
            }
        }
    }
    let mut visited = vec![false; ordered.len()];
    let mut units = Vec::new();
    for start in 0..ordered.len() {
        if visited[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::new();
        visited[start] = true;
        q.push_back(start);
        while let Some(cur) = q.pop_front() {
            comp.push(cur);
            for &nxt in &adj[cur] {
                if !visited[nxt] {
                    visited[nxt] = true;
                    q.push_back(nxt);
                }
            }
        }
        comp.sort_unstable();
        units.push(comp);
    }
    units
}

fn select_atomic_units_within_budgets<F>(
    ordered: &[RecalledShard],
    eligible_units: &[Vec<usize>],
    max_emit_shards: usize,
    max_banner_bytes: usize,
    render_fn: F,
) -> (Vec<usize>, String, usize)
where
    F: Fn(&[&RecalledShard]) -> String,
{
    let mut chosen_indices: Vec<usize> = Vec::new();
    let mut current_banner = String::new();
    let mut budget_omitted_count = 0usize;

    for unit in eligible_units {
        if chosen_indices.len().saturating_add(unit.len()) > max_emit_shards {
            budget_omitted_count += unit.len();
            continue;
        }
        let mut trial_indices = chosen_indices.clone();
        trial_indices.extend_from_slice(unit);
        trial_indices.sort_unstable();
        let trial_refs: Vec<&RecalledShard> = trial_indices.iter().map(|&i| &ordered[i]).collect();
        let trial_banner = render_fn(&trial_refs);
        if trial_banner.len() <= max_banner_bytes {
            chosen_indices = trial_indices;
            current_banner = trial_banner;
        } else {
            budget_omitted_count += unit.len();
        }
    }

    (chosen_indices, current_banner, budget_omitted_count)
}

fn render_session_pref_banner(chosen: &[&RecalledShard]) -> String {
    if chosen.is_empty() {
        return String::new();
    }
    let all_owner = chosen
        .iter()
        .all(|s| s.verified_l5_authority && s.trust == TrustTier::OwnerConfirmed && !s.conflict);
    let header = if all_owner {
        "[Memory Sidecar — Active Owner Preferences]"
    } else {
        "[Memory Sidecar — Recorded Preferences (check trust & conflict labels; tentative items are unverified)]"
    };
    let mut lines = vec![header.to_string()];
    for s in chosen {
        lines.push(format!("- {}: {}", s.verification_tag, s.statement));
    }
    lines.join("\n")
}

fn render_file_recall_banner(chosen: &[&RecalledShard]) -> String {
    if chosen.is_empty() {
        return String::new();
    }
    let mut lines = vec!["[Memory Recall — Known Invariants & Dead-Ends for Accessed File(s)]".to_string()];
    for h in chosen {
        lines.push(format!(
            "- `{}` {} (`{}`): {}",
            h.kind.as_str(),
            h.verification_tag,
            h.anchor_display,
            h.statement
        ));
    }
    lines.join("\n")
}

struct UnitPartition {
    eligible_units: Vec<Vec<usize>>,
    suppressed_count: usize,
    incomplete_omitted_count: usize,
    selected_count: usize,
}

/// Shared epoch-receipt filtering and whole-unit completeness partition used by automatic hook
/// recall and `priornoesis prepare` structured selection (no writes).
fn partition_unseen_atomic_units(
    cache_db: Option<&CacheDb>,
    scope_platform: Platform,
    scope_sid: Option<&str>,
    channel: &str,
    epoch: Option<i64>,
    ordered: &[RecalledShard],
) -> UnitPartition {
    let idx_by_id: HashMap<&str, usize> = ordered
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let units = collect_atomic_conflict_units(ordered);

    let mut visible_ids = HashSet::new();
    if let Some(cdb) = cache_db {
        let mut by_store: HashMap<String, Vec<RecalledShard>> = HashMap::new();
        for h in ordered {
            by_store.entry(h.store_key.clone()).or_default().push(h.clone());
        }
        for (skey, grp) in by_store {
            visible_ids.extend(filter_unseen_items(
                cdb,
                scope_platform,
                &skey,
                scope_sid,
                &grp,
                channel,
                false,
                epoch,
            ));
        }
    } else {
        visible_ids.extend(ordered.iter().map(|h| h.id.clone()));
    }

    let mut suppressed_count = 0usize;
    let mut incomplete_omitted_count = 0usize;
    let mut selected_count = 0usize;
    let mut eligible_units: Vec<Vec<usize>> = Vec::new();
    for unit in units {
        let unit_complete = unit.iter().all(|&i| {
            ordered[i]
                .conflict_partners
                .iter()
                .all(|pid| idx_by_id.contains_key(pid.as_str()))
        });
        if !unit_complete {
            incomplete_omitted_count += unit.len();
            continue;
        }
        // An atomic conflict unit is emitted complete when at least one partner is unseen
        // (preserving mixed seen/unseen conflict qualification), and suppressed only when
        // every member of the unit has already been delivered in the active epoch.
        let any_unseen = unit.iter().any(|&i| visible_ids.contains(&ordered[i].id));
        if !any_unseen {
            suppressed_count += unit.len();
            continue;
        }
        selected_count += unit.len();
        eligible_units.push(unit);
    }
    UnitPartition {
        eligible_units,
        suppressed_count,
        incomplete_omitted_count,
        selected_count,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_hook_recall_result(
    storage: &StorageManager,
    repo_root: &Path,
    cache_db: Option<&CacheDb>,
    scope_platform: Platform,
    scope_sid: Option<&str>,
    session_id: Option<&str>,
    platform: Option<&str>,
    epoch: Option<i64>,
    channel: &str,
    mark_seen: bool,
    ordered: Vec<RecalledShard>,
    max_emit_shards: usize,
    max_banner_bytes: usize,
    work_stats: HookRecallWorkStats,
    render_fn: fn(&[&RecalledShard]) -> String,
) -> HookRecallResult {
    let candidate_count = ordered.len();
    let UnitPartition {
        eligible_units,
        suppressed_count,
        incomplete_omitted_count,
        selected_count,
    } = partition_unseen_atomic_units(cache_db, scope_platform, scope_sid, channel, epoch, &ordered);

    if eligible_units.is_empty() {
        return HookRecallResult {
            suppressed_count,
            candidate_count,
            selected_count: 0,
            budget_omitted_count: incomplete_omitted_count,
            ..HookRecallResult::empty(epoch, max_banner_bytes, work_stats)
        };
    }

    let (chosen_indices, banner, unit_budget_omitted) = select_atomic_units_within_budgets(
        &ordered,
        &eligible_units,
        max_emit_shards,
        max_banner_bytes,
        render_fn,
    );
    let budget_omitted_count = incomplete_omitted_count.saturating_add(unit_budget_omitted);

    let delivered: Vec<DeliveredShardRef> = chosen_indices
        .iter()
        .map(|&i| {
            let s = &ordered[i];
            DeliveredShardRef {
                id: s.id.clone(),
                store_key: s.store_key.clone(),
                state_sig: s.state_sig.clone(),
                conflict_partners: s.conflict_partners.clone(),
            }
        })
        .collect();

    if mark_seen && !delivered.is_empty() {
        let _ = mark_shards_delivered(
            storage,
            repo_root,
            &delivered,
            session_id,
            platform,
            channel,
            epoch,
        );
    }

    let rendered_utf8_bytes = banner.len();
    let rendered_chars = banner.chars().count();
    let estimated_tokens = if banner.is_empty() {
        0
    } else {
        estimate_tokens(&banner)
    };

    HookRecallResult {
        banner,
        delivered_shards: delivered,
        compact_epoch: epoch,
        suppressed_count,
        candidate_count,
        selected_count,
        budget_omitted_count,
        rendered_utf8_bytes,
        rendered_chars,
        estimated_tokens,
        budget_limit_bytes: max_banner_bytes,
        work_stats,
    }
}

pub fn prepare_hook_session_recall_with_resolver(
    storage: &StorageManager,
    repo_root: &Path,
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
) -> HookRecallResult {
    prepare_hook_session_recall_with_budget(
        storage,
        repo_root,
        session_id,
        platform,
        mark_seen,
        resolver,
        MAX_HOOK_SESSION_BANNER_BYTES,
    )
}

fn make_hook_readonly_budgets(
    work_budget: &HookRecallWorkBudget,
    max_sql_shard_rows: usize,
) -> BoundedReadOnlyMemoryBudgets {
    BoundedReadOnlyMemoryBudgets {
        max_candidate_files: work_budget.max_candidate_files.clamp(1, 128),
        max_candidate_path_bytes: 32_768,
        max_sql_shard_rows: max_sql_shard_rows.clamp(1, 256),
        max_statement_bytes: 2_048,
        max_evidence_raw_bytes: 4_096,
        max_evidence_meta_bytes: 16_384,
        max_identity_field_bytes: 1_024,
        max_anchor_field_bytes: 4_096,
        max_anchors_per_shard: 32,
        max_total_anchors_loaded: 768,
        max_links_per_shard: 64,
        max_total_links_loaded: 1_024,
        max_conflict_partners_per_shard: 8,
        max_intermediate_memory_retained_bytes: 1_048_576,
        sqlite_query_work_timeout_ms: work_budget.sqlite_query_work_timeout_ms.clamp(10, 2_000),
    }
}

fn sync_hook_work_stats_from_eval_counters(
    work_stats: &mut HookRecallWorkStats,
    eval_counters: &VerificationWorkCounters,
) {
    work_stats.discovery_dirs_visited = eval_counters.discovery_dirs_visited;
    work_stats.discovery_entries_scanned = eval_counters.discovery_entries_scanned;
    work_stats.discovery_truncated |= eval_counters.discovery_truncated;
    work_stats.shards_evaluated = eval_counters.shards_evaluated;
    work_stats.anchor_files_read = eval_counters.anchor_files_read;
    work_stats.anchor_bytes_read = eval_counters.anchor_bytes_read;
    work_stats.anchor_bytes_retained = eval_counters.anchor_bytes_retained;
    work_stats.aggregate_anchor_bytes = eval_counters.aggregate_anchor_bytes;
    work_stats.git_ancestry_checks = eval_counters.git_ancestry_checks;
    work_stats.resolver_calls = eval_counters.resolver_calls;
}

fn verification_limits_from_hook_budget(
    work_budget: &HookRecallWorkBudget,
) -> VerificationBudgetLimits {
    VerificationBudgetLimits {
        max_verified_shards: Some(work_budget.max_verified_shards),
        max_discovery_dirs: Some(work_budget.max_discovery_dirs),
        max_discovery_entries: Some(work_budget.max_discovery_entries),
        fail_closed_on_incomplete_discovery: false,
        max_anchor_files_read: Some(work_budget.max_anchor_files_read),
        max_single_anchor_file_bytes: Some(work_budget.max_single_anchor_file_bytes.max(1)),
        fail_closed_on_single_file_oversize: false,
        max_aggregate_anchor_bytes: Some(work_budget.max_aggregate_anchor_bytes),
        max_git_ancestry_checks: Some(work_budget.max_git_ancestry_checks),
        max_resolver_calls: Some(work_budget.max_resolver_calls),
        git_subprocess_timeout_ms: Some(work_budget.git_subprocess_timeout_ms.max(10)),
        max_git_stdout_bytes: Some(work_budget.max_git_stdout_bytes.max(16)),
    }
}

fn evaluate_hook_store_bounded(
    conn: &Connection,
    guard: &priornoesis_storage::SqliteQueryWorkGuard,
    store_ctx: &StoreContext,
    cand_files: &[String],
    query: &RecallQuery,
    resolver: &dyn AnchorResolver,
    now: f64,
    work_budget: &HookRecallWorkBudget,
    limits: &VerificationBudgetLimits,
    eval_counters: &mut VerificationWorkCounters,
    work_stats: &mut HookRecallWorkStats,
) -> Option<Vec<RecalledShard>> {
    let rem_loaded = work_budget
        .max_loaded_shards
        .saturating_sub(work_stats.shards_loaded);
    if rem_loaded == 0 {
        work_stats.stores_omitted_budget += 1;
        work_stats
            .budget_exhausted
            .get_or_insert_with(|| "max_loaded_shards".to_string());
        return None;
    }

    let ro_budgets = make_hook_readonly_budgets(work_budget, rem_loaded);
    let loaded = match crate::store::load_recall_candidate_shards_with_guard(
        conn,
        guard,
        &store_ctx.store_key,
        cand_files,
        query.include_preferences,
        false,
        &ro_budgets,
    ) {
        Ok(l) => l,
        Err(crate::store::BoundedReadOnlyLoadError::QueryWorkBudgetExceeded) => {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "sqlite_query_work".to_string());
            return None;
        }
        Err(crate::store::BoundedReadOnlyLoadError::IntermediateByteBudgetExceeded { .. }) => {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "intermediate_memory_bytes".to_string());
            return None;
        }
        Err(_) => {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "bounded_sql_load_error".to_string());
            return None;
        }
    };

    work_stats.shards_loaded = work_stats.shards_loaded.saturating_add(loaded.shards.len());
    if loaded.diagnostics.truncated_by_budget_or_malformed {
        // Fail-closed for this store: never evaluate or emit an incomplete candidate/conflict slice.
        let reason = if loaded.diagnostics.shard_rows_truncated {
            "max_loaded_shards"
        } else if loaded.diagnostics.candidates_truncated_pre_query {
            "max_candidate_files"
        } else {
            "bounded_sql_load_truncated"
        };
        work_stats.stores_omitted_budget += 1;
        work_stats
            .budget_exhausted
            .get_or_insert_with(|| reason.to_string());
        return None;
    }

    if loaded.shards.is_empty() {
        return Some(Vec::new());
    }

    let shards: Vec<MemoryShard> = loaded.shards.into_iter().map(|r| r.shard).collect();
    if eval_counters.shards_evaluated.saturating_add(shards.len()) > work_budget.max_verified_shards
    {
        work_stats.stores_omitted_budget += 1;
        work_stats
            .budget_exhausted
            .get_or_insert_with(|| "max_verified_shards".to_string());
        return None;
    }

    match evaluate_loaded_shards_with_budget(
        shards,
        store_ctx,
        query,
        resolver,
        now,
        false,
        limits,
        eval_counters,
    ) {
        Ok(recalled) => Some(recalled),
        Err(RecallEvalError::BudgetExceeded(reason)) => {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| reason.to_string());
            None
        }
        Err(RecallEvalError::Memory(_)) => {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "memory_eval_error".to_string());
            None
        }
    }
}

pub fn prepare_hook_session_recall_with_budget(
    storage: &StorageManager,
    repo_root: &Path,
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
    max_banner_bytes: usize,
) -> HookRecallResult {
    prepare_hook_session_recall_with_work_budget(
        storage,
        repo_root,
        session_id,
        platform,
        mark_seen,
        resolver,
        max_banner_bytes,
        &HookRecallWorkBudget::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_hook_session_recall_with_work_budget(
    storage: &StorageManager,
    repo_root: &Path,
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
    max_banner_bytes: usize,
    work_budget: &HookRecallWorkBudget,
) -> HookRecallResult {
    let scope_ident = resolve_delivery_scope_identity(session_id, platform, repo_root);
    let scope_platform = scope_ident
        .as_ref()
        .map(|(p, _)| *p)
        .unwrap_or_else(|| Platform::parse_lossy(platform.unwrap_or("cli")));
    let scope_sid = scope_ident.as_ref().map(|(_, s)| s.as_str());
    let cache_db = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK).ok();
    let epoch = cache_db
        .as_ref()
        .and_then(|cdb| read_compact_epoch(cdb, scope_platform, scope_sid));

    let mut work_stats = HookRecallWorkStats::default();
    let ro_sdb = match StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_SILENT_HOOK,
    ) {
        ReadOnlyStateOpen::Opened(db) => db,
        ReadOnlyStateOpen::Absent | ReadOnlyStateOpen::Unavailable { .. } => {
            return HookRecallResult::empty(epoch, max_banner_bytes, work_stats);
        }
    };
    work_stats.state_db_opened_ro = true;
    let guard = ro_sdb.arm_query_work_guard(Duration::from_millis(
        work_budget.sqlite_query_work_timeout_ms.clamp(10, 2_000),
    ));
    let Ok(_read_tx) = QueuedReadTxGuard::begin_deferred(ro_sdb.conn()) else {
        return HookRecallResult::empty(epoch, max_banner_bytes, work_stats);
    };

    // Gate 1 cheap index check: avoid child-repo discovery and candidate loading when zero active
    // OWNER_PREFERENCE shards exist anywhere in state.sqlite.
    let any_active_pref: bool = ro_sdb
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_shards WHERE status = 'active' AND kind = 'OWNER_PREFERENCE')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false);
    if !any_active_pref {
        return HookRecallResult::empty(epoch, max_banner_bytes, work_stats);
    }

    let mut stores_to_check: Vec<StoreContext> = Vec::new();
    let res_primary = resolve_store_context_bounded_detailed(
        repo_root,
        2,
        work_budget.max_stores.max(8),
        work_budget.max_discovery_dirs,
        work_budget.max_discovery_entries,
    );
    if res_primary.dirs_visited > 0 {
        work_stats.child_repo_scans += 1;
    }
    work_stats.discovery_dirs_visited = res_primary.dirs_visited;
    work_stats.discovery_entries_scanned = res_primary.entries_scanned;
    work_stats.discovery_truncated = res_primary.truncated;

    if let Some(primary_ctx) = res_primary.resolved {
        stores_to_check.push(primary_ctx);
    } else {
        // Incomplete container discovery MUST NOT invent a container-level git:: or dir:: namespace.
        work_stats.stores_omitted_budget += 1;
        work_stats
            .budget_exhausted
            .get_or_insert_with(|| "max_discovery_bounds".to_string());
    }
    for cr in res_primary.discovered_child_repos {
        if let Some(cctx) = resolve_direct_git_store_context(&cr) {
            stores_to_check.push(cctx);
        }
    }

    let now = now_unix_secs();
    let mut seen_store_keys = HashSet::new();
    let mut hits_by_id: HashMap<String, RecalledShard> = HashMap::new();
    let mut eval_counters = VerificationWorkCounters {
        discovery_dirs_visited: work_stats.discovery_dirs_visited,
        discovery_entries_scanned: work_stats.discovery_entries_scanned,
        discovery_truncated: work_stats.discovery_truncated,
        ..Default::default()
    };
    let limits = verification_limits_from_hook_budget(work_budget);
    let mut stores_visited = 0usize;

    for ctx in stores_to_check {
        if !seen_store_keys.insert(ctx.store_key.clone()) {
            continue;
        }
        if stores_visited >= work_budget.max_stores {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "max_stores".to_string());
            continue;
        }
        stores_visited += 1;
        work_stats.store_probes += 1;
        let has_store_pref = ro_sdb
            .conn()
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM memory_shards
                    WHERE store_key = ?1 AND status = 'active' AND kind = 'OWNER_PREFERENCE'
                 )",
                params![&ctx.store_key],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false);
        if !has_store_pref {
            continue;
        }

        let q = RecallQuery {
            repo_root: ctx.effective_code_root.clone(),
            include_preferences: true,
            limit: MAX_HOOK_SESSION_CANDIDATES,
            ..Default::default()
        };
        if let Some(recalled) = evaluate_hook_store_bounded(
            ro_sdb.conn(),
            &guard,
            &ctx,
            &[],
            &q,
            resolver,
            now,
            work_budget,
            &limits,
            &mut eval_counters,
            &mut work_stats,
        ) {
            for item in recalled {
                if item.kind == ShardKind::OwnerPreference {
                    let replace = hits_by_id
                        .get(&item.id)
                        .map(|prev| item.score > prev.score)
                        .unwrap_or(true);
                    if replace {
                        hits_by_id.insert(item.id.clone(), item);
                    }
                }
            }
        }
    }

    sync_hook_work_stats_from_eval_counters(&mut work_stats, &eval_counters);

    if hits_by_id.is_empty() {
        return HookRecallResult::empty(epoch, max_banner_bytes, work_stats);
    }

    let mut ordered: Vec<RecalledShard> = hits_by_id.values().cloned().collect();
    ordered.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.conflict.cmp(&a.conflict))
            .then_with(|| a.id.cmp(&b.id))
    });

    finalize_hook_recall_result(
        storage,
        repo_root,
        cache_db.as_ref(),
        scope_platform,
        scope_sid,
        session_id,
        platform,
        epoch,
        "hook_session",
        mark_seen,
        ordered,
        MAX_SESSION_PREF_SHARDS,
        max_banner_bytes,
        work_stats,
        render_session_pref_banner,
    )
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
    prepare_hook_file_recall_with_budget(
        storage,
        repo_root,
        file_paths,
        session_id,
        platform,
        mark_seen,
        resolver,
        MAX_HOOK_FILE_BANNER_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_hook_file_recall_with_budget(
    storage: &StorageManager,
    repo_root: &Path,
    file_paths: &[PathBuf],
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
    max_banner_bytes: usize,
) -> HookRecallResult {
    prepare_hook_file_recall_with_work_budget(
        storage,
        repo_root,
        file_paths,
        session_id,
        platform,
        mark_seen,
        resolver,
        max_banner_bytes,
        &HookRecallWorkBudget::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_hook_file_recall_with_work_budget(
    storage: &StorageManager,
    repo_root: &Path,
    file_paths: &[PathBuf],
    session_id: Option<&str>,
    platform: Option<&str>,
    mark_seen: bool,
    resolver: &dyn AnchorResolver,
    max_banner_bytes: usize,
    work_budget: &HookRecallWorkBudget,
) -> HookRecallResult {
    let inputs: Vec<RecallFileInput> = file_paths
        .iter()
        .map(|p| RecallFileInput {
            path: p.clone(),
            tier: RecallFileTier::Primary,
            symbols: BTreeSet::new(),
        })
        .collect();
    let collected = collect_bounded_file_recall_candidates(
        storage,
        repo_root,
        &inputs,
        "",
        session_id,
        platform,
        resolver,
        work_budget,
    );
    if collected.ordered.is_empty() {
        return HookRecallResult::empty(collected.epoch, max_banner_bytes, collected.work_stats);
    }
    finalize_hook_recall_result(
        storage,
        repo_root,
        collected.cache_db.as_ref(),
        collected.scope_platform,
        collected.scope_sid.as_deref(),
        session_id,
        platform,
        collected.epoch,
        "hook_file",
        mark_seen,
        collected.ordered,
        MAX_HOOK_FILE_SHARDS,
        max_banner_bytes,
        collected.work_stats,
        render_file_recall_banner,
    )
}

/// Structural tier of one input file for bounded file-anchored recall (`CH-FINAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecallFileTier {
    /// Directly associated file (accepted structural weight 1.0 named symbol / 0.82 file).
    Primary,
    /// One-hop neighbour file (accepted structural weight 0.56).
    Neighbor,
}

/// One candidate file for bounded file-anchored recall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallFileInput {
    pub path: PathBuf,
    pub tier: RecallFileTier,
    /// Lower-cased last-segment symbol names named for this file (primary tier only).
    pub symbols: BTreeSet<String>,
}

struct CollectedFileRecall {
    cache_db: Option<CacheDb>,
    scope_platform: Platform,
    scope_sid: Option<String>,
    epoch: Option<i64>,
    ordered: Vec<RecalledShard>,
    work_stats: HookRecallWorkStats,
}

/// Shared bounded read-only candidate collection for automatic file-anchored recall.
#[allow(clippy::too_many_arguments)]
fn collect_bounded_file_recall_candidates(
    storage: &StorageManager,
    repo_root: &Path,
    inputs: &[RecallFileInput],
    goal_text: &str,
    session_id: Option<&str>,
    platform: Option<&str>,
    resolver: &dyn AnchorResolver,
    work_budget: &HookRecallWorkBudget,
) -> CollectedFileRecall {
    let scope_ident = resolve_delivery_scope_identity(session_id, platform, repo_root);
    let scope_platform = scope_ident
        .as_ref()
        .map(|(p, _)| *p)
        .unwrap_or_else(|| Platform::parse_lossy(platform.unwrap_or("cli")));
    let scope_sid = scope_ident.as_ref().map(|(_, s)| s.clone());
    let cache_db = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK).ok();
    let epoch = cache_db
        .as_ref()
        .and_then(|cdb| read_compact_epoch(cdb, scope_platform, scope_sid.as_deref()));

    let mut out = CollectedFileRecall {
        cache_db,
        scope_platform,
        scope_sid,
        epoch,
        ordered: Vec::new(),
        work_stats: HookRecallWorkStats::default(),
    };
    let work_stats = &mut out.work_stats;
    if inputs.is_empty() {
        return out;
    }

    let ro_sdb = match StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_SILENT_HOOK,
    ) {
        ReadOnlyStateOpen::Opened(db) => db,
        ReadOnlyStateOpen::Absent | ReadOnlyStateOpen::Unavailable { .. } => {
            return out;
        }
    };
    work_stats.state_db_opened_ro = true;
    let guard = ro_sdb.arm_query_work_guard(Duration::from_millis(
        work_budget.sqlite_query_work_timeout_ms.clamp(10, 2_000),
    ));
    let Ok(_read_tx) = QueuedReadTxGuard::begin_deferred(ro_sdb.conn()) else {
        return out;
    };

    let capped_input_len = inputs.len().min(work_budget.max_input_file_paths);
    work_stats.input_paths_processed = capped_input_len;
    work_stats.input_paths_truncated = inputs.len() > work_budget.max_input_file_paths;
    if work_stats.input_paths_truncated {
        work_stats
            .budget_exhausted
            .get_or_insert_with(|| "max_input_file_paths".to_string());
    }
    if capped_input_len == 0 {
        return out;
    }

    type FileMeta = (RecallFileTier, BTreeSet<String>);
    fn merge_meta(map: &mut BTreeMap<String, FileMeta>, rel: String, inp: &RecallFileInput) {
        let e = map
            .entry(rel)
            .or_insert_with(|| (inp.tier, BTreeSet::new()));
        if inp.tier < e.0 {
            e.0 = inp.tier;
        }
        e.1.extend(inp.symbols.iter().cloned());
    }
    let mut grouped: BTreeMap<String, (StoreContext, BTreeMap<String, FileMeta>)> = BTreeMap::new();
    let mut resolved_container_cache: HashMap<PathBuf, Option<StoreContext>> = HashMap::new();
    for inp in &inputs[..capped_input_len] {
        let fp = &inp.path;
        let (eff_r, rel_f, abs_p) = normalize_anchor_file(repo_root, &fp.to_string_lossy());
        let ctx_path = if abs_p.exists() { &abs_p } else { &eff_r };
        if let Some(ctx) = resolve_direct_git_store_context(ctx_path) {
            let entry = grouped
                .entry(ctx.store_key.clone())
                .or_insert_with(|| (ctx, BTreeMap::new()));
            merge_meta(&mut entry.1, rel_f, inp);
            continue;
        }

        let container_raw = if ctx_path.is_file() {
            ctx_path.parent().unwrap_or(ctx_path).to_path_buf()
        } else {
            ctx_path.to_path_buf()
        };
        let container_dir = fs::canonicalize(&container_raw).unwrap_or(container_raw);
        let maybe_ctx = if let Some(cached) = resolved_container_cache.get(&container_dir) {
            cached.clone()
        } else {
            let rem_dirs = work_budget
                .max_discovery_dirs
                .saturating_sub(work_stats.discovery_dirs_visited);
            let rem_entries = work_budget
                .max_discovery_entries
                .saturating_sub(work_stats.discovery_entries_scanned);
            let res = resolve_store_context_bounded_detailed(
                &container_dir,
                2,
                work_budget.max_stores.max(8),
                rem_dirs,
                rem_entries,
            );
            if res.dirs_visited > 0 {
                work_stats.child_repo_scans += 1;
            }
            work_stats.discovery_dirs_visited =
                work_stats.discovery_dirs_visited.saturating_add(res.dirs_visited);
            work_stats.discovery_entries_scanned =
                work_stats.discovery_entries_scanned.saturating_add(res.entries_scanned);
            work_stats.discovery_truncated |= res.truncated;
            if res.resolved.is_none() {
                work_stats.stores_omitted_budget += 1;
                work_stats
                    .budget_exhausted
                    .get_or_insert_with(|| "max_discovery_bounds".to_string());
            }
            resolved_container_cache.insert(container_dir, res.resolved.clone());
            res.resolved
        };
        if let Some(ctx) = maybe_ctx {
            let entry = grouped
                .entry(ctx.store_key.clone())
                .or_insert_with(|| (ctx, BTreeMap::new()));
            merge_meta(&mut entry.1, rel_f, inp);
        }
    }

    let now = now_unix_secs();
    let mut hits_by_id: HashMap<String, RecalledShard> = HashMap::new();
    let mut eval_counters = VerificationWorkCounters {
        discovery_dirs_visited: work_stats.discovery_dirs_visited,
        discovery_entries_scanned: work_stats.discovery_entries_scanned,
        discovery_truncated: work_stats.discovery_truncated,
        ..Default::default()
    };
    let limits = verification_limits_from_hook_budget(work_budget);
    let mut stores_visited = 0usize;

    for (store_ctx, rel_map) in grouped.into_values() {
        if stores_visited >= work_budget.max_stores {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "max_stores".to_string());
            continue;
        }
        stores_visited += 1;
        if rel_map.len() > work_budget.max_candidate_files {
            work_stats.stores_omitted_budget += 1;
            work_stats
                .budget_exhausted
                .get_or_insert_with(|| "max_candidate_files".to_string());
            continue;
        }

        work_stats.store_probes += 1;
        let files_vec: Vec<String> = rel_map.keys().cloned().collect();
        let mut any_match = false;
        for chunk in files_vec.chunks(200) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT EXISTS(
                    SELECT 1 FROM memory_shards s
                    JOIN memory_anchors a ON a.shard_id = s.id
                    WHERE s.store_key = ?1 AND s.status = 'active' AND a.file_path IN ({placeholders})
                 )"
            );
            if let Ok(mut stmt) = ro_sdb.conn().prepare(&sql) {
                let mut bind_vals: Vec<String> = Vec::with_capacity(chunk.len() + 1);
                bind_vals.push(store_ctx.store_key.clone());
                bind_vals.extend(chunk.iter().cloned());
                if stmt
                    .query_row(params_from_iter(bind_vals.iter()), |r| r.get::<_, i64>(0))
                    .map(|v| v != 0)
                    .unwrap_or(false)
                {
                    any_match = true;
                    break;
                }
            }
        }
        if !any_match {
            continue;
        }

        let mut prim_map = HashMap::new();
        let mut neighbor_files = HashSet::new();
        for (rf, (tier, syms)) in rel_map {
            match tier {
                RecallFileTier::Primary => {
                    prim_map.insert(rf, syms.into_iter().collect::<HashSet<String>>());
                }
                RecallFileTier::Neighbor => {
                    neighbor_files.insert(rf);
                }
            }
        }
        let q = RecallQuery {
            repo_root: store_ctx.effective_code_root.clone(),
            primary_files: prim_map,
            neighbor_files,
            goal_text: goal_text.to_string(),
            include_preferences: false,
            limit: MAX_HOOK_FILE_CANDIDATES,
            ..Default::default()
        };
        if let Some(recalled) = evaluate_hook_store_bounded(
            ro_sdb.conn(),
            &guard,
            &store_ctx,
            &files_vec,
            &q,
            resolver,
            now,
            work_budget,
            &limits,
            &mut eval_counters,
            work_stats,
        ) {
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

    sync_hook_work_stats_from_eval_counters(work_stats, &eval_counters);

    if hits_by_id.is_empty() {
        return out;
    }

    let mut ordered: Vec<RecalledShard> = hits_by_id.values().cloned().collect();
    ordered.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.conflict.cmp(&a.conflict))
            .then_with(|| a.id.cmp(&b.id))
    });
    out.ordered = ordered;
    out
}

/// Completion state of a bounded `priornoesis prepare` Memory selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredRecallStatus {
    /// Every input store was evaluated within budget (results may be empty).
    Complete,
    /// Some store or input was omitted by a work budget; results are a valid partial view.
    Budget,
    /// The state database is absent (no Memory recorded); not a negative finding.
    StoreAbsent,
    /// Read-only access to Memory was unavailable.
    Unavailable,
}

/// Structured bounded recall selection result for `priornoesis prepare` (`CH-FINAL`).
#[derive(Debug, Clone)]
pub struct StructuredRecallSelection {
    pub status: StructuredRecallStatus,
    /// Ranked, unseen, complete atomic conflict units (each emitted whole or not at all).
    pub units: Vec<Vec<RecalledShard>>,
    pub suppressed_count: usize,
    pub incomplete_omitted_count: usize,
    pub compact_epoch: Option<i64>,
    pub work_stats: HookRecallWorkStats,
}

/// Bounded, read-only, file-anchored recall over primary and one-hop neighbour files with an
/// optional goal-text ordering bonus. Shares candidate loading, verification, applicability,
/// decay, supersession, conflict units and epoch-receipt filtering with automatic hook recall.
/// Performs no writes; the caller commits delivery receipts only for units actually emitted.
#[allow(clippy::too_many_arguments)]
pub fn prepare_structured_file_recall_selection(
    storage: &StorageManager,
    repo_root: &Path,
    inputs: &[RecallFileInput],
    goal_text: &str,
    session_id: Option<&str>,
    platform: Option<&str>,
    channel: &str,
    resolver: &dyn AnchorResolver,
    work_budget: &HookRecallWorkBudget,
) -> StructuredRecallSelection {
    let state_present = storage.paths.state_db_file.exists();
    let collected = collect_bounded_file_recall_candidates(
        storage,
        repo_root,
        inputs,
        goal_text,
        session_id,
        platform,
        resolver,
        work_budget,
    );
    let status = if !state_present {
        StructuredRecallStatus::StoreAbsent
    } else if !collected.work_stats.state_db_opened_ro && !inputs.is_empty() {
        StructuredRecallStatus::Unavailable
    } else if collected.work_stats.budget_exhausted.is_some() {
        StructuredRecallStatus::Budget
    } else {
        StructuredRecallStatus::Complete
    };
    let part = partition_unseen_atomic_units(
        collected.cache_db.as_ref(),
        collected.scope_platform,
        collected.scope_sid.as_deref(),
        channel,
        collected.epoch,
        &collected.ordered,
    );
    let units = part
        .eligible_units
        .iter()
        .map(|u| u.iter().map(|&i| collected.ordered[i].clone()).collect())
        .collect();
    StructuredRecallSelection {
        status,
        units,
        suppressed_count: part.suppressed_count,
        incomplete_omitted_count: part.incomplete_omitted_count,
        compact_epoch: collected.epoch,
        work_stats: collected.work_stats,
    }
}

/// Maximum active anchor-key rows read by [`discover_anchor_keys_readonly`].
pub const MAX_ANCHOR_KEY_DISCOVERY_ROWS: usize = 512;

/// One active (non-preference) Memory anchor key in a store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnchorKey {
    /// Store-relative anchor file path.
    pub file_path: String,
    pub symbol_name: Option<String>,
    pub canonical_key: Option<String>,
}

/// Outcome of bounded read-only anchor-key discovery. `Complete` with an empty list is a complete
/// empty result; `Overflow` and `Unavailable` never imply absence or uniqueness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorKeyDiscovery {
    Complete {
        store_key: String,
        effective_code_root: PathBuf,
        keys: Vec<AnchorKey>,
    },
    StoreAbsent,
    Overflow,
    Unavailable(String),
}

/// Discover active anchor keys of the repository's Memory namespace through the coordinated
/// read-only WAL reader and query work guard. Never creates `state.sqlite`. More than `max_rows`
/// distinct keys yields `Overflow` (no partial rows are returned).
pub fn discover_anchor_keys_readonly(
    storage: &StorageManager,
    repo_root: &Path,
    max_rows: usize,
    work_budget: &HookRecallWorkBudget,
) -> AnchorKeyDiscovery {
    let max_rows = max_rows.clamp(1, MAX_ANCHOR_KEY_DISCOVERY_ROWS);
    let ctx = match resolve_direct_git_store_context(repo_root) {
        Some(c) => c,
        None => {
            let res = resolve_store_context_bounded_detailed(
                repo_root,
                2,
                work_budget.max_stores.max(8),
                work_budget.max_discovery_dirs,
                work_budget.max_discovery_entries,
            );
            match res.resolved {
                Some(c) => c,
                None => return AnchorKeyDiscovery::Unavailable("namespace_unresolved".to_string()),
            }
        }
    };
    let ro_sdb = match StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_SILENT_HOOK,
    ) {
        ReadOnlyStateOpen::Opened(db) => db,
        ReadOnlyStateOpen::Absent => return AnchorKeyDiscovery::StoreAbsent,
        ReadOnlyStateOpen::Unavailable { .. } => {
            return AnchorKeyDiscovery::Unavailable("state_db_readonly_unavailable".to_string())
        }
    };
    let _guard = ro_sdb.arm_query_work_guard(Duration::from_millis(
        work_budget.sqlite_query_work_timeout_ms.clamp(10, 2_000),
    ));
    let Ok(_read_tx) = QueuedReadTxGuard::begin_deferred(ro_sdb.conn()) else {
        return AnchorKeyDiscovery::Unavailable("read_tx_unavailable".to_string());
    };
    let sql = "SELECT DISTINCT a.file_path, a.symbol_name, a.canonical_key
               FROM memory_anchors a JOIN memory_shards s ON s.id = a.shard_id
               WHERE s.store_key = ?1 AND s.status = 'active' AND s.kind != 'OWNER_PREFERENCE'
                 AND length(a.file_path) <= 1024
                 AND (a.symbol_name IS NULL OR length(a.symbol_name) <= 512)
                 AND (a.canonical_key IS NULL OR length(a.canonical_key) <= 1024)
               ORDER BY a.file_path, a.symbol_name, a.canonical_key
               LIMIT ?2";
    let mut stmt = match ro_sdb.conn().prepare(sql) {
        Ok(s) => s,
        Err(e) => return AnchorKeyDiscovery::Unavailable(format!("prepare_failed:{e}")),
    };
    let rows = stmt.query_map(params![&ctx.store_key, (max_rows + 1) as i64], |r| {
        Ok(AnchorKey {
            file_path: r.get::<_, String>(0)?,
            symbol_name: r.get::<_, Option<String>>(1)?,
            canonical_key: r.get::<_, Option<String>>(2)?,
        })
    });
    let mut keys = Vec::new();
    match rows {
        Ok(iter) => {
            for row in iter {
                match row {
                    Ok(k) => keys.push(k),
                    Err(e) => return AnchorKeyDiscovery::Unavailable(format!("row_failed:{e}")),
                }
            }
        }
        Err(e) => return AnchorKeyDiscovery::Unavailable(format!("query_failed:{e}")),
    }
    if keys.len() > max_rows {
        return AnchorKeyDiscovery::Overflow;
    }
    AnchorKeyDiscovery::Complete {
        store_key: ctx.store_key,
        effective_code_root: ctx.effective_code_root,
        keys,
    }
}

pub const L4_DECAY_HALF_LIFE_DAYS: f64 = 14.0;
pub const L4_DECAY_PRUNE_THRESHOLD: f64 = 0.12;
pub const L4_MAX_ALLOWED_FUTURE_SKEW_SECS: f64 = 300.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L4DecaySuppressionReason {
    MalformedTimestamp,
    FutureTimestampBeyondSkew,
    BelowInfluenceThreshold,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct L4ConservativeDecayResult {
    pub effective_ts: f64,
    pub age_days: f64,
    pub raw_weight: f64,
    pub rounded_weight: f64,
    pub half_life_days: f64,
    pub corroboration_multiplier: f64,
    pub clamped_future_skew: bool,
    pub skew_secs: f64,
    pub corroboration_refresh_suspect: bool,
    pub below_threshold: bool,
    pub suppression_reason: Option<L4DecaySuppressionReason>,
}

pub fn round_half_away_to_6_decimals(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    (val * 1_000_000.0).round() / 1_000_000.0
}

pub fn compute_l4_conservative_decay(
    created_at: f64,
    updated_at: f64,
    now: f64,
    corroboration_count: u32,
) -> L4ConservativeDecayResult {
    let corroboration_refresh_suspect = corroboration_count > 1 && updated_at > created_at;
    if !created_at.is_finite()
        || !updated_at.is_finite()
        || !now.is_finite()
        || created_at < 0.0
        || updated_at < 0.0
        || now < 0.0
    {
        return L4ConservativeDecayResult {
            effective_ts: 0.0,
            age_days: 0.0,
            raw_weight: 0.0,
            rounded_weight: 0.0,
            half_life_days: L4_DECAY_HALF_LIFE_DAYS,
            corroboration_multiplier: 1.0,
            clamped_future_skew: false,
            skew_secs: 0.0,
            corroboration_refresh_suspect,
            below_threshold: true,
            suppression_reason: Some(L4DecaySuppressionReason::MalformedTimestamp),
        };
    }

    let effective_ts = created_at.min(updated_at);
    let max_ts = created_at.max(updated_at);
    let skew_secs = (max_ts - now).max(0.0);
    if skew_secs > L4_MAX_ALLOWED_FUTURE_SKEW_SECS {
        return L4ConservativeDecayResult {
            effective_ts,
            age_days: 0.0,
            raw_weight: 0.0,
            rounded_weight: 0.0,
            half_life_days: L4_DECAY_HALF_LIFE_DAYS,
            corroboration_multiplier: 1.0,
            clamped_future_skew: false,
            skew_secs,
            corroboration_refresh_suspect,
            below_threshold: true,
            suppression_reason: Some(L4DecaySuppressionReason::FutureTimestampBeyondSkew),
        };
    }

    let clamped_future_skew = effective_ts > now || skew_secs > 0.0;
    let age_secs = (now - effective_ts).max(0.0);
    let age_days = age_secs / 86_400.0;
    let raw_weight = (0.5_f64).powf(age_days / L4_DECAY_HALF_LIFE_DAYS);
    let rounded_weight = round_half_away_to_6_decimals(raw_weight);
    let below_threshold = rounded_weight < L4_DECAY_PRUNE_THRESHOLD;

    L4ConservativeDecayResult {
        effective_ts,
        age_days,
        raw_weight,
        rounded_weight,
        half_life_days: L4_DECAY_HALF_LIFE_DAYS,
        corroboration_multiplier: 1.0,
        clamped_future_skew,
        skew_secs,
        corroboration_refresh_suspect,
        below_threshold,
        suppression_reason: if below_threshold {
            Some(L4DecaySuppressionReason::BelowInfluenceThreshold)
        } else {
            None
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TechnicalEvidenceStrength {
    UnverifiedAssertion,
    WeakCommitAssociation,
    StoredVerificationClaimUnreplayed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HumanAuthorityStrength {
    None,
    CallerAssertedOwnerFlagOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct L4AuthorityAssessment {
    pub technical_evidence: TechnicalEvidenceStrength,
    pub human_authority: HumanAuthorityStrength,
    pub binding_authority_granted: bool,
    pub malformed_metadata: bool,
    pub caveats: Vec<&'static str>,
}

pub fn classify_l4_authority(
    trust_raw: &str,
    evidence_raw: &str,
    evidence_meta_json: &str,
) -> L4AuthorityAssessment {
    let mut caveats = Vec::new();
    let parsed_meta = serde_json::from_str::<serde_json::Value>(evidence_meta_json).ok();
    let meta_valid = parsed_meta.as_ref().is_some_and(|v| v.is_object());
    let trust_valid = matches!(
        trust_raw,
        "TENTATIVE" | "REFERENCE_CONFIRMED" | "OWNER_CONFIRMED" | "EVIDENCE_VERIFIED"
    );

    if !meta_valid || !trust_valid {
        caveats.push("MalformedOrUnverifiedMetadata");
        return L4AuthorityAssessment {
            technical_evidence: TechnicalEvidenceStrength::UnverifiedAssertion,
            human_authority: HumanAuthorityStrength::None,
            binding_authority_granted: false,
            malformed_metadata: true,
            caveats,
        };
    }

    let meta_obj = parsed_meta
        .as_ref()
        .and_then(|v| v.as_object());
    let owner_flag_in_meta = meta_obj
        .and_then(|m| m.get("owner_provenance"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let human_authority =
        if trust_raw == "OWNER_CONFIRMED" || owner_flag_in_meta || evidence_raw == "owner_confirmed"
        {
            caveats.push("CallerAssertedOwnerDowngraded");
            HumanAuthorityStrength::CallerAssertedOwnerFlagOnly
        } else {
            HumanAuthorityStrength::None
        };

    let ev_trimmed = evidence_raw.trim();
    let technical_evidence = if ev_trimmed.starts_with("test:")
        || (trust_raw == "EVIDENCE_VERIFIED"
            && !ev_trimmed.is_empty()
            && human_authority == HumanAuthorityStrength::None)
    {
        TechnicalEvidenceStrength::StoredVerificationClaimUnreplayed
    } else if ev_trimmed.starts_with("commit:")
        || (trust_raw == "REFERENCE_CONFIRMED"
            && !ev_trimmed.is_empty()
            && human_authority == HumanAuthorityStrength::None)
    {
        TechnicalEvidenceStrength::WeakCommitAssociation
    } else {
        TechnicalEvidenceStrength::UnverifiedAssertion
    };

    L4AuthorityAssessment {
        technical_evidence,
        human_authority,
        binding_authority_granted: false,
        malformed_metadata: false,
        caveats,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l4_rc03_conservative_decay_boundaries_and_skew_clamping() {
        let now = 1_796_000_000.0_f64;

        let d0 = compute_l4_conservative_decay(now, now, now, 1);
        assert_eq!(d0.effective_ts, now);
        assert!(!d0.clamped_future_skew);
        assert_eq!(d0.age_days, 0.0);
        assert_eq!(d0.raw_weight, 1.0);
        assert_eq!(d0.rounded_weight, 1.0);
        assert!(!d0.below_threshold);
        assert_eq!(d0.corroboration_multiplier, 1.0);

        let d14 = compute_l4_conservative_decay(now - 14.0 * 86_400.0, now - 14.0 * 86_400.0, now, 1);
        assert_eq!(d14.age_days, 14.0);
        assert_eq!(d14.rounded_weight, 0.5);
        assert!(!d14.below_threshold);

        let d42 = compute_l4_conservative_decay(now - 42.0 * 86_400.0, now - 42.0 * 86_400.0, now, 1);
        assert_eq!(d42.age_days, 42.0);
        assert_eq!(d42.rounded_weight, 0.125);
        assert!(!d42.below_threshold);

        let d43 = compute_l4_conservative_decay(now - 43.0 * 86_400.0, now - 43.0 * 86_400.0, now, 1);
        assert_eq!(d43.age_days, 43.0);
        assert_eq!(d43.rounded_weight, 0.118962);
        assert!(d43.below_threshold);
        assert_eq!(
            d43.suppression_reason,
            Some(L4DecaySuppressionReason::BelowInfluenceThreshold)
        );

        let d_skew_ok = compute_l4_conservative_decay(now + 120.0, now + 120.0, now, 1);
        assert!(d_skew_ok.clamped_future_skew);
        assert_eq!(d_skew_ok.age_days, 0.0);
        assert_eq!(d_skew_ok.rounded_weight, 1.0);
        assert!(!d_skew_ok.below_threshold);

        let d_skew_bad = compute_l4_conservative_decay(now + 600.0, now + 600.0, now, 1);
        assert!(d_skew_bad.below_threshold);
        assert_eq!(
            d_skew_bad.suppression_reason,
            Some(L4DecaySuppressionReason::FutureTimestampBeyondSkew)
        );

        let d_neg = compute_l4_conservative_decay(-5.0, now, now, 1);
        assert!(d_neg.below_threshold);
        assert_eq!(
            d_neg.suppression_reason,
            Some(L4DecaySuppressionReason::MalformedTimestamp)
        );
    }

    #[test]
    fn l4_rc03_corroboration_refresh_suspect_and_no_multiplier() {
        let now = 120.0 * 86_400.0;
        let created = 0.0;
        let refreshed_updated = now;
        let res = compute_l4_conservative_decay(created, refreshed_updated, now, 15);
        assert_eq!(res.effective_ts, 0.0);
        assert_eq!(res.age_days, 120.0);
        assert_eq!(res.corroboration_multiplier, 1.0);
        assert_eq!(res.rounded_weight, 0.002629);
        assert!(res.below_threshold);
        assert!(res.corroboration_refresh_suspect);
    }

    #[test]
    fn memory_04b_delivery_identity_v1_determinism_canonicalization_and_material_sensitivity() {
        let anchors_ab = vec![
            DeliveryAnchorIdentity {
                file_path: "src/b.rs".into(),
                symbol_name: "beta".into(),
                canonical_key: "rust|src/b.rs|fn|beta".into(),
            },
            DeliveryAnchorIdentity {
                file_path: "src/a.rs".into(),
                symbol_name: "alpha".into(),
                canonical_key: "rust|src/a.rs|fn|alpha".into(),
            },
        ];
        let anchors_ba = vec![anchors_ab[1].clone(), anchors_ab[0].clone()];
        let partners_12 = vec!["mem_p2".to_string(), "mem_p1".to_string()];
        let partners_21 = vec!["mem_p1".to_string(), "mem_p2".to_string()];

        let base = DeliveryIdentityInput {
            shard_id: "mem_1",
            store_key: "store_k",
            kind: "HIDDEN_INVARIANT",
            scope: "repository",
            statement: "Keep retry backoff bounded",
            stored_trust: "OWNER_CONFIRMED",
            effective_trust: "TENTATIVE",
            evidence_raw: "commit:abc123",
            technical_evidence: TechnicalEvidenceStrength::WeakCommitAssociation,
            human_authority: HumanAuthorityStrength::CallerAssertedOwnerFlagOnly,
            malformed_metadata: false,
            anchor_state: Some(AnchorState::AnchorUnchanged),
            applicability: "APPLICABLE",
            conflict: true,
            conflict_partners: &partners_12,
            anchors: &anchors_ab,
        };
        let sig1 = compute_delivery_identity_v1(&base);
        assert!(sig1.starts_with(DELIVERY_IDENTITY_VERSION_PREFIX));
        assert_eq!(sig1.len(), 40);

        // Anchor & partner order + whitespace normalization remain invariant
        let sig_reordered = compute_delivery_identity_v1(&DeliveryIdentityInput {
            kind: "hidden_invariant ",
            scope: "REPOSITORY",
            stored_trust: "owner_confirmed",
            effective_trust: "tentative",
            evidence_raw: " commit:abc123 ",
            applicability: "applicable",
            conflict_partners: &partners_21,
            anchors: &anchors_ba,
            ..base.clone()
        });
        assert_eq!(sig1, sig_reordered);

        // Unanchored normalization converges AnchorUnchanged vs VerificationUnavailable vs None
        let unanc_a = compute_delivery_identity_v1(&DeliveryIdentityInput {
            anchor_state: Some(AnchorState::AnchorUnchanged),
            anchors: &[],
            conflict: false,
            conflict_partners: &[],
            ..base.clone()
        });
        let unanc_b = compute_delivery_identity_v1(&DeliveryIdentityInput {
            anchor_state: Some(AnchorState::VerificationUnavailable),
            anchors: &[],
            conflict: false,
            conflict_partners: &[],
            ..base.clone()
        });
        let unanc_c = compute_delivery_identity_v1(&DeliveryIdentityInput {
            anchor_state: None,
            anchors: &[],
            conflict: false,
            conflict_partners: &[],
            ..base.clone()
        });
        assert_eq!(unanc_a, unanc_b);
        assert_eq!(unanc_b, unanc_c);

        // Material changes must alter dsig-v1:
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { statement: "Changed", ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { effective_trust: "OWNER_CONFIRMED", ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { technical_evidence: TechnicalEvidenceStrength::StoredVerificationClaimUnreplayed, ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { malformed_metadata: true, ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { anchor_state: Some(AnchorState::CodeModifiedSinceSaved), ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { applicability: "UNCERTAIN", ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { conflict: false, conflict_partners: &[], ..base.clone() }));
        assert_ne!(sig1, compute_delivery_identity_v1(&DeliveryIdentityInput { evidence_raw: "test:unit", ..base.clone() }));

        // Framed concatenation resistance
        let p_empty: Vec<String> = Vec::new();
        let f1 = compute_delivery_identity_v1(&DeliveryIdentityInput {
            shard_id: "ab",
            store_key: "c",
            conflict: false,
            conflict_partners: &p_empty,
            anchors: &[],
            anchor_state: None,
            ..base.clone()
        });
        let f2 = compute_delivery_identity_v1(&DeliveryIdentityInput {
            shard_id: "a",
            store_key: "bc",
            conflict: false,
            conflict_partners: &p_empty,
            anchors: &[],
            anchor_state: None,
            ..base
        });
        assert_ne!(f1, f2);
    }

    #[test]
    fn memory_04c_r1_correction_d_collect_bounded_peers_distinct_sql_all_three_queries() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE memory_shards (
                id TEXT PRIMARY KEY,
                store_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL
             );
             CREATE TABLE memory_anchors (
                shard_id TEXT NOT NULL,
                file_path TEXT NOT NULL
             );
             CREATE TABLE memory_links (
                src_shard_id TEXT NOT NULL,
                dst_shard_id TEXT NOT NULL,
                link_type TEXT NOT NULL
             );",
        )
        .unwrap();

        let make_q = |id: &str| MemoryShard {
            id: id.to_string(),
            store_key: "sk_d".to_string(),
            kind: ShardKind::HiddenInvariant,
            statement: "Queued rule".to_string(),
            scope: ShardScope::Repository,
            trust: TrustTier::Tentative,
            status: ShardStatus::Active,
            source_commit: None,
            recorded_branch: None,
            evidence_raw: "user_explicit".to_string(),
            evidence_meta: serde_json::json!({}),
            corroboration_count: 1,
            version: 1,
            superseded_by: None,
            created_at: 100.0,
            updated_at: 100.0,
            anchors: vec![],
            conflicts_with: vec![],
            supersedes_candidates: vec![],
            supersedes: vec![],
        };

        let reset_db = |ids: &[&str], links: &[(&str, &str, &str)]| {
            conn.execute_batch("DELETE FROM memory_links; DELETE FROM memory_anchors; DELETE FROM memory_shards;")
                .unwrap();
            for q in ["q1", "q2"] {
                conn.execute(
                    "INSERT INTO memory_shards (id, store_key, kind, status) VALUES (?1, 'sk_d', 'HIDDEN_INVARIANT', 'active')",
                    params![q],
                )
                .unwrap();
            }
            for id in ids {
                conn.execute(
                    "INSERT INTO memory_shards (id, store_key, kind, status) VALUES (?1, 'sk_d', 'HIDDEN_INVARIANT', 'active')",
                    params![id],
                )
                .unwrap();
            }
            for (s, d, t) in links {
                conn.execute(
                    "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES (?1, ?2, ?3)",
                    params![s, d, t],
                )
                .unwrap();
            }
        };

        let queued = vec![make_q("q1"), make_q("q2")];

        // 1. sql_dst: 8 duplicate outgoing links to a_peer_1 & b_peer_2 (> link_cap=6) + 1 outgoing link to z_peer_3
        reset_db(
            &["a_peer_1", "b_peer_2", "z_peer_3"],
            &[
                ("q1", "a_peer_1", "conflicts_with"),
                ("q1", "a_peer_1", "supersedes_candidate"),
                ("q1", "b_peer_2", "conflicts_with"),
                ("q1", "b_peer_2", "supersedes_candidate"),
                ("q2", "a_peer_1", "conflicts_with"),
                ("q2", "a_peer_1", "supersedes_candidate"),
                ("q2", "b_peer_2", "conflicts_with"),
                ("q2", "b_peer_2", "supersedes_candidate"),
                ("q1", "z_peer_3", "conflicts_with"),
            ],
        );
        let (peers_dst, _) =
            collect_bounded_peer_candidate_ids(&conn, "sk_d", &queued, false, 3).unwrap();
        assert_eq!(
            peers_dst,
            HashSet::from(["a_peer_1".into(), "b_peer_2".into(), "z_peer_3".into()])
        );

        // 2. sql_src: 8 duplicate incoming links from a_in_1 & b_in_2 + 1 incoming link from z_in_3
        reset_db(
            &["a_in_1", "b_in_2", "z_in_3"],
            &[
                ("a_in_1", "q1", "conflicts_with"),
                ("a_in_1", "q1", "supersedes_candidate"),
                ("b_in_2", "q1", "conflicts_with"),
                ("b_in_2", "q1", "supersedes_candidate"),
                ("a_in_1", "q2", "conflicts_with"),
                ("a_in_1", "q2", "supersedes_candidate"),
                ("b_in_2", "q2", "conflicts_with"),
                ("b_in_2", "q2", "supersedes_candidate"),
                ("z_in_3", "q1", "conflicts_with"),
            ],
        );
        let (peers_src, _) =
            collect_bounded_peer_candidate_ids(&conn, "sk_d", &queued, false, 3).unwrap();
        assert_eq!(
            peers_src,
            HashSet::from(["a_in_1".into(), "b_in_2".into(), "z_in_3".into()])
        );

        // 3. sql_in: 2 explicit partners (p1, p2) receiving duplicate incoming supersedes_candidate links + z_sup_3
        // Note: total distinct peers = 3 (p1, p2, z_sup_3) <= max_peer_scan_rows(4); without DISTINCT on sql_in,
        // duplicate rows from (p1, p2, a_sup? no, let p1, p2 have > link_cap incoming rows from p1, p2, q1, q2 + z_sup_3):
        reset_db(
            &["p1", "p2", "z_sup_3"],
            &[
                ("q1", "p1", "conflicts_with"),
                ("q1", "p2", "conflicts_with"),
                ("p1", "p1", "supersedes_candidate"),
                ("p1", "p2", "supersedes_candidate"),
                ("p2", "p1", "supersedes_candidate"),
                ("p2", "p2", "supersedes_candidate"),
                ("q1", "p1", "supersedes_candidate"),
                ("q1", "p2", "supersedes_candidate"),
                ("q2", "p1", "supersedes_candidate"),
                ("q2", "p2", "supersedes_candidate"),
                ("z_sup_3", "p1", "supersedes_candidate"),
            ],
        );
        let (peers_in, _) =
            collect_bounded_peer_candidate_ids(&conn, "sk_d", &queued, false, 3).unwrap();
        assert_eq!(
            peers_in,
            HashSet::from(["p1".into(), "p2".into(), "z_sup_3".into()])
        );

        // 4. Adding a 4th distinct peer beyond max_peer_scan_rows=3 returns Err("max_peer_scan_rows")
        conn.execute(
            "INSERT INTO memory_shards (id, store_key, kind, status) VALUES ('z_over_4', 'sk_d', 'HIDDEN_INVARIANT', 'active')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES ('z_over_4', 'p1', 'supersedes_candidate')",
            [],
        )
        .unwrap();
        assert_eq!(
            collect_bounded_peer_candidate_ids(&conn, "sk_d", &queued, false, 3),
            Err("max_peer_scan_rows")
        );
    }

    #[test]
    fn memory_05a_r1_a1a_a1g_actual_aggregate_read_work_and_independent_counters() {
        struct CountingReader {
            data: Vec<u8>,
            pos: usize,
            bytes_yielded: usize,
        }
        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = (self.data.len() - self.pos).min(buf.len()).min(137);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                self.bytes_yielded += take;
                Ok(take)
            }
        }

        struct FailingAfterNReader {
            remaining: usize,
            bytes_yielded: usize,
        }
        impl Read for FailingAfterNReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated_io_error",
                    ));
                }
                let take = self.remaining.min(buf.len()).min(111);
                for b in &mut buf[..take] {
                    *b = b'a';
                }
                self.remaining -= take;
                self.bytes_yielded += take;
                Ok(take)
            }
        }

        // A1b: Oversized stream reads `single_cap + 1` bytes and accounts actual read bytes
        let mut cr_over = CountingReader {
            data: vec![b'x'; 2000],
            pos: 0,
            bytes_yielded: 0,
        };
        let out_over = read_contained_anchor_bytes_from_reader(&mut cr_over, 1000, Some(1500));
        assert!(out_over.single_oversize);
        assert!(!out_over.aggregate_exhausted);
        assert_eq!(out_over.bytes_read, 1001);
        assert_eq!(cr_over.bytes_yielded, 1001);

        // A1a: Remaining aggregate budget stops streaming BEFORE reading past `rem_agg + 1`
        let mut cr_agg = CountingReader {
            data: vec![b'y'; 2000],
            pos: 0,
            bytes_yielded: 0,
        };
        let out_agg = read_contained_anchor_bytes_from_reader(&mut cr_agg, 1000, Some(499));
        assert!(out_agg.aggregate_exhausted);
        assert!(!out_agg.single_oversize);
        assert_eq!(out_agg.bytes_read, 500);
        assert_eq!(cr_agg.bytes_yielded, 500);

        // A1c: Partial read before I/O failure accounts actual partial bytes read (not 0)
        let mut fr = FailingAfterNReader {
            remaining: 333,
            bytes_yielded: 0,
        };
        let out_fail = read_contained_anchor_bytes_from_reader(&mut fr, 1000, Some(1500));
        assert!(!out_fail.single_oversize);
        assert!(!out_fail.aggregate_exhausted);
        assert!(matches!(out_fail.read, ContainedAnchorRead::Unavailable { .. }));
        assert_eq!(out_fail.bytes_read, 333);
        assert_eq!(fr.bytes_yielded, 333);

        // A1d-A1e: Independent OS open/read counter matches `anchor_bytes_read` across files,
        // cache hits, child fallback, and across omitted stores without resetting counters
        let tmp = tempfile::TempDir::new().unwrap();
        let ws = tmp.path().join("ws_io");
        let child = ws.join("child_repo");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::create_dir_all(&child).unwrap();
        fs::write(ws.join("f1.rs"), vec![b'a'; 600]).unwrap();
        fs::write(ws.join("f2.rs"), vec![b'b'; 500]).unwrap();
        fs::write(ws.join("f_huge.rs"), vec![b'c'; 2000]).unwrap();

        let limits_hook = VerificationBudgetLimits {
            max_verified_shards: Some(16),
            max_discovery_dirs: Some(8),
            max_discovery_entries: Some(64),
            max_anchor_files_read: Some(16),
            max_single_anchor_file_bytes: Some(1000),
            fail_closed_on_single_file_oversize: false,
            max_aggregate_anchor_bytes: Some(1000),
            ..Default::default()
        };
        let mut counters = VerificationWorkCounters::default();
        let mut cache: HashMap<(PathBuf, String), ContainedAnchorRead> = HashMap::new();
        let mut child_cache: Option<(Vec<PathBuf>, bool)> = None;

        TEST_PHYSICAL_IO_OBSERVER.with(|slot| *slot.borrow_mut() = Some((0, 0)));

        let r1 = load_anchor_bytes_bounded(
            &ws,
            "f1.rs",
            &mut cache,
            &mut child_cache,
            &limits_hook,
            &mut counters,
        )
        .unwrap();
        assert!(matches!(
            r1,
            BoundedAnchorLookup::Cached(ContainedAnchorRead::Present(v)) if v.len() == 600
        ));

        // Cache hit on f1.rs triggers 0 extra opens / 0 extra OS reads / 0 double counting
        let r1_cached = load_anchor_bytes_bounded(
            &ws,
            "f1.rs",
            &mut cache,
            &mut child_cache,
            &limits_hook,
            &mut counters,
        )
        .unwrap();
        assert!(matches!(
            r1_cached,
            BoundedAnchorLookup::Cached(ContainedAnchorRead::Present(v)) if v.len() == 600
        ));

        // Oversized single file degrades on automatic path via metadata pre-check without wasting aggregate budget
        let r_huge = load_anchor_bytes_bounded(
            &ws,
            "f_huge.rs",
            &mut cache,
            &mut child_cache,
            &limits_hook,
            &mut counters,
        )
        .unwrap();
        assert!(matches!(
            r_huge,
            BoundedAnchorLookup::Cached(ContainedAnchorRead::Unavailable { .. })
        ));

        // Remaining aggregate budget is 400 B; f2.rs (500 B) is rejected BEFORE any File::read!
        let err_f2 = load_anchor_bytes_bounded(
            &ws,
            "f2.rs",
            &mut cache,
            &mut child_cache,
            &limits_hook,
            &mut counters,
        );
        assert!(matches!(err_f2, Err("max_aggregate_anchor_bytes")));

        // Subsequent file on the SAME VerificationWorkCounters still sees 600/1000 consumed (never reset!)
        fs::write(ws.join("f3.rs"), vec![b'd'; 450]).unwrap();
        let err_f3 = load_anchor_bytes_bounded(
            &ws,
            "f3.rs",
            &mut cache,
            &mut child_cache,
            &limits_hook,
            &mut counters,
        );
        assert!(matches!(err_f3, Err("max_aggregate_anchor_bytes")));

        let (obs_opens, obs_bytes) =
            TEST_PHYSICAL_IO_OBSERVER.with(|slot| slot.borrow_mut().take().unwrap());
        assert_eq!(counters.anchor_bytes_read, 600);
        assert_eq!(counters.aggregate_anchor_bytes, 600);
        assert_eq!(counters.anchor_bytes_retained, 600);
        assert_eq!(obs_bytes, 600, "f2/f3 pre-check must perform 0 physical File::read bytes");
        assert!(obs_opens <= counters.anchor_files_read);

        // A1f: Strict fail-closed mode aborts on oversized single file
        let limits_strict = VerificationBudgetLimits {
            max_single_anchor_file_bytes: Some(1000),
            fail_closed_on_single_file_oversize: true,
            max_aggregate_anchor_bytes: Some(5000),
            ..Default::default()
        };
        let mut strict_cache = HashMap::new();
        let mut strict_children = None;
        let mut strict_counters = VerificationWorkCounters::default();
        assert!(matches!(
            load_anchor_bytes_bounded(
                &ws,
                "f_huge.rs",
                &mut strict_cache,
                &mut strict_children,
                &limits_strict,
                &mut strict_counters,
            ),
            Err("max_single_anchor_file_bytes")
        ));

        // A1g: Explicit `read_contained_anchor_bytes` preserves full MAX_ANCHOR_VERIFY_BYTES (16 MiB) ceiling
        assert_eq!(MAX_ANCHOR_VERIFY_BYTES, 16 * 1024 * 1024);
        let med_buf = vec![b'm'; 1_200_000];
        fs::write(ws.join("f_1_2mib.rs"), &med_buf).unwrap();
        assert!(matches!(
            read_contained_anchor_bytes(&ws, "f_1_2mib.rs"),
            ContainedAnchorRead::Present(b) if b.len() == 1_200_000
        ));
    }

    #[test]
    fn memory_05a_r2_b4_b5_incomplete_child_fallback_conservative_and_read_work() {
        let tmp = tempfile::TempDir::new().unwrap();
        let ws = tmp.path().join("ws_b4_b5");
        let early_child = ws.join("000_early_repo");
        let late_child = ws.join("zzz_late_repo");
        fs::create_dir_all(early_child.join(".git")).unwrap();
        fs::create_dir_all(late_child.join(".git")).unwrap();
        for i in 0..80 {
            fs::write(ws.join(format!("noise_{i:03}.txt")), "n").unwrap();
        }
        let early_bytes = vec![b'e'; 256];
        fs::write(early_child.join("early.rs"), &early_bytes).unwrap();
        let late_bytes = vec![b't'; 256];
        fs::write(late_child.join("target_in_late.rs"), &late_bytes).unwrap();

        let resolver = priornoesis_symbol::LegacyV1Resolver {
            allow_python_bridge: false,
        };
        let mk_shard = |id: &str, rel_file: &str, src_bytes: &[u8]| {
            let built = resolver.build_anchor_from_bytes(rel_file, src_bytes, None).unwrap();
            MemoryShard {
                id: id.to_string(),
                store_key: "dir::test".to_string(),
                kind: ShardKind::HiddenInvariant,
                statement: format!("Shard for {rel_file}"),
                scope: ShardScope::Repository,
                trust: TrustTier::OwnerConfirmed,
                status: ShardStatus::Active,
                source_commit: None,
                recorded_branch: None,
                evidence_raw: "user_explicit".to_string(),
                evidence_meta: serde_json::json!({}),
                corroboration_count: 1,
                version: 1,
                superseded_by: None,
                created_at: 1_796_000_000.0,
                updated_at: 1_796_000_000.0,
                anchors: vec![crate::MemoryAnchor {
                    anchor_id: format!("anc_{id}"),
                    file_path: rel_file.to_string(),
                    symbol_name: built.symbol_name,
                    canonical_key: built.canonical_key,
                    signature_hash: built.signature_hash,
                    fp_v1_legacy: built.fp_v1_legacy,
                    fp_v2_ast: built.fp_v2_ast,
                    last_state: AnchorState::AnchorUnchanged,
                }],
                conflicts_with: vec![],
                supersedes_candidates: vec![],
                supersedes: vec![],
            }
        };

        let shard_late = mk_shard("s_late", "target_in_late.rs", &late_bytes);
        let shard_early = mk_shard("s_early", "early.rs", &early_bytes);

        // B4: Primary missing + truncated child discovery MUST yield VerificationUnavailable (NEVER TargetRemoved!)
        let mut fc_b4 = HashMap::new();
        let mut cc_b4 = None;
        let mut ctrs_b4 = VerificationWorkCounters::default();
        let limits_b4 = VerificationBudgetLimits {
            max_discovery_dirs: Some(4),
            max_discovery_entries: Some(12),
            fail_closed_on_incomplete_discovery: false,
            max_aggregate_anchor_bytes: Some(4096),
            ..Default::default()
        };
        let (st_b4, tag_b4) = verify_shard_against_disk_bounded(
            &shard_late,
            &ws,
            &resolver,
            &mut fc_b4,
            &mut cc_b4,
            &limits_b4,
            &mut ctrs_b4,
        )
        .unwrap();
        assert_eq!(st_b4, AnchorState::VerificationUnavailable);
        assert_eq!(tag_b4, "[VERIFICATION_UNAVAILABLE]");
        assert!(ctrs_b4.discovery_truncated);

        // With strict fail_closed_on_incomplete_discovery (queued revalidation mode), returns Err("max_discovery_bounds")
        let mut fc_strict = HashMap::new();
        let mut cc_strict = None;
        let mut ctrs_strict = VerificationWorkCounters::default();
        let limits_strict = VerificationBudgetLimits {
            fail_closed_on_incomplete_discovery: true,
            ..limits_b4
        };
        assert_eq!(
            verify_shard_against_disk_bounded(
                &shard_late,
                &ws,
                &resolver,
                &mut fc_strict,
                &mut cc_strict,
                &limits_strict,
                &mut ctrs_strict,
            ),
            Err("max_discovery_bounds")
        );

        // B5: Genuine complete child fallback reads early.rs and accounts actual bytes read in counters
        let mut fc_b5 = HashMap::new();
        let mut cc_b5 = None;
        let mut ctrs_b5 = VerificationWorkCounters::default();
        let limits_b5 = VerificationBudgetLimits {
            max_discovery_dirs: Some(8),
            max_discovery_entries: Some(256),
            max_aggregate_anchor_bytes: Some(4096),
            ..Default::default()
        };
        let (st_b5, _) = verify_shard_against_disk_bounded(
            &shard_early,
            &ws,
            &resolver,
            &mut fc_b5,
            &mut cc_b5,
            &limits_b5,
            &mut ctrs_b5,
        )
        .unwrap();
        assert_eq!(st_b5, AnchorState::AnchorUnchanged);
        assert_eq!(ctrs_b5.anchor_bytes_read, 256);
        assert_eq!(ctrs_b5.anchor_bytes_retained, 256);
        assert_eq!(ctrs_b5.aggregate_anchor_bytes, 256);
    }
}
