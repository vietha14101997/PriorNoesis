pub mod distill;
pub mod maintenance;
pub mod recall;
pub mod store;
pub mod write_gate;

pub use distill::{
    distill_capsule, distill_capsule_with_provenance_and_resolver,
    distill_capsule_with_resolver, DistillFailure, DistillItem, DistillSummary,
    DistillWrapperProvenance,
};
pub use maintenance::{
    doctor_relocations, doctor_relocations_with_resolver, export_shards, forget_shard,
    forget_shard_detailed, import_shards, import_shards_detailed_with_resolver,
    import_shards_with_resolver, list_shards, list_shards_with_applicability_with_resolver,
    list_shards_with_resolver, parse_import_jsonl, prune_shards, prune_shards_with_resolver,
    purge_shards, purge_shards_scoped, relocate_anchor_file, status_summary,
    status_summary_with_resolver, upgrade_legacy_anchors, AnchorUpgradeReport, DoctorCandidate,
    ForgetOutcome, ForgetReport, ImportReport, MemoryStatusSummary, PurgeReport, PurgeScope,
};
pub use recall::{
    bind_delivery_target_before_emission, classify_l4_authority, commit_bound_delivery_receipts,
    discover_anchor_keys_readonly, prepare_structured_file_recall_selection, AnchorKey,
    AnchorKeyDiscovery, RecallFileInput, RecallFileTier, StructuredRecallSelection,
    StructuredRecallStatus, MAX_ANCHOR_KEY_DISCOVERY_ROWS,
    commit_bound_delivery_receipts_detailed, compute_delivery_identity_v1,
    compute_l4_conservative_decay, evaluate_shard_applicability,
    evaluate_shard_applicability_in_repo, mark_shards_delivered, prepare_hook_file_recall,
    prepare_hook_file_recall_with_budget, prepare_hook_file_recall_with_resolver,
    prepare_hook_file_recall_with_work_budget, prepare_hook_session_recall,
    prepare_hook_session_recall_with_budget, prepare_hook_session_recall_with_resolver,
    prepare_hook_session_recall_with_work_budget, recall_shards, recall_shards_with_resolver,
    resolve_delivery_scope_identity, revalidate_queued_memory_delivery,
    revalidate_queued_memory_delivery_with_budget, round_half_away_to_6_decimals,
    verify_shard_against_disk, verify_shard_against_disk_with_resolver, BoundDeliveryTarget,
    DeliveredShardRef, DeliveryAnchorIdentity, DeliveryIdentityInput,
    DeliveryReceiptCommitReport, HookRecallResult, HookRecallWorkBudget, HookRecallWorkStats,
    HumanAuthorityStrength, L4AuthorityAssessment, L4ConservativeDecayResult,
    L4DecaySuppressionReason, QueuedMemoryRevalidation, QueuedRevalidationBudget,
    QueuedRevalidationReport, QueuedRevalidationStats, RecallQuery, RecalledShard,
    ShardApplicability, TechnicalEvidenceStrength, DELIVERY_IDENTITY_VERSION_PREFIX,
    L4_DECAY_HALF_LIFE_DAYS, L4_DECAY_PRUNE_THRESHOLD, L4_MAX_ALLOWED_FUTURE_SKEW_SECS,
};
pub use store::{
    has_legacy_protected_authority, has_verified_l5_authority,
    load_recall_candidate_shards_bounded_readonly,
    load_recall_candidate_shards_bounded_readonly_with_fingerprint,
    observe_memory_freshness_readonly, observe_memory_freshness_readonly_with_stats,
    observe_memory_revision_readonly, read_thread_fingerprint_work_stats,
    reset_thread_fingerprint_work_stats, upsert_memory_shard, upsert_memory_shard_with_resolver,
    BoundedLoadedMemory, BoundedMemoryLoadDiagnostics, BoundedReadOnlyLoadError,
    BoundedReadOnlyMemoryBudgets, ConflictPartnerSummary, FreshnessFingerprintWorkStats,
    LoadedMemoryLink, LoadedShardRaw, MemoryFreshnessObservation, MemoryFreshnessReadResult,
    MemoryRevisionObservation, MemoryRevisionReadResult, UpsertOutcome, UpsertRequest,
    MAX_EVIDENCE_OBSERVATIONS, MAX_FRESHNESS_ANCHOR_FIELD_BYTES,
    MAX_FRESHNESS_EVIDENCE_META_BYTES, MAX_FRESHNESS_EVIDENCE_RAW_BYTES,
    MAX_FRESHNESS_ID_FIELD_BYTES, MAX_FRESHNESS_STATEMENT_BYTES, MEMORY_STATE_FINGERPRINT_PREFIX,
};

pub use priornoesis_symbol::{AnchorResolver, AnchorState, LegacyV1Resolver};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const VERIFIED_HALF_LIFE_DAYS: f64 = 90.0;
pub const TENTATIVE_HALF_LIFE_DAYS: f64 = 14.0;
pub const MAX_STATEMENT_CHARS: usize = 320;
pub const MAX_LOCATE_SHARDS: usize = 5;
pub const MAX_HOOK_FILE_SHARDS: usize = 3;
pub const MAX_SESSION_PREF_SHARDS: usize = 4;
pub const MAX_HOOK_SESSION_CANDIDATES: usize = 32;
pub const MAX_HOOK_FILE_CANDIDATES: usize = 32;
pub const MAX_HOOK_SESSION_BANNER_BYTES: usize = 2_048;
pub const MAX_HOOK_FILE_BANNER_BYTES: usize = 2_048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShardKind {
    OwnerPreference,
    HiddenInvariant,
    CostlyDeadEnd,
}

impl ShardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnerPreference => "OWNER_PREFERENCE",
            Self::HiddenInvariant => "HIDDEN_INVARIANT",
            Self::CostlyDeadEnd => "COSTLY_DEAD_END",
        }
    }

    pub fn parse_strict(s: &str) -> Result<Self, MemoryError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "OWNER_PREFERENCE" => Ok(Self::OwnerPreference),
            "HIDDEN_INVARIANT" => Ok(Self::HiddenInvariant),
            "COSTLY_DEAD_END" => Ok(Self::CostlyDeadEnd),
            other => Err(MemoryError::InvalidInput(format!(
                "Invalid kind '{other}'; expected OWNER_PREFERENCE, HIDDEN_INVARIANT, or COSTLY_DEAD_END."
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardScope {
    Repository,
    RevisionBound,
}

impl ShardScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::RevisionBound => "revision_bound",
        }
    }

    pub fn parse_strict(s: &str) -> Result<Self, MemoryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "repository" => Ok(Self::Repository),
            "revision_bound" => Ok(Self::RevisionBound),
            other => Err(MemoryError::InvalidInput(format!(
                "Invalid scope '{other}'; expected repository or revision_bound."
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustTier {
    Tentative,
    ReferenceConfirmed,
    OwnerConfirmed,
    EvidenceVerified,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tentative => "TENTATIVE",
            Self::ReferenceConfirmed => "REFERENCE_CONFIRMED",
            Self::OwnerConfirmed => "OWNER_CONFIRMED",
            Self::EvidenceVerified => "EVIDENCE_VERIFIED",
        }
    }

    pub fn parse_lossy(s: &str) -> Self {
        match s.trim() {
            "REFERENCE_CONFIRMED" => Self::ReferenceConfirmed,
            "OWNER_CONFIRMED" => Self::OwnerConfirmed,
            "EVIDENCE_VERIFIED" => Self::EvidenceVerified,
            _ => Self::Tentative,
        }
    }

    pub fn authority_rank(self) -> u8 {
        match self {
            Self::OwnerConfirmed | Self::EvidenceVerified => 3,
            Self::ReferenceConfirmed => 2,
            Self::Tentative => 1,
        }
    }

    pub fn half_life_days(self) -> f64 {
        match self {
            Self::Tentative => TENTATIVE_HALF_LIFE_DAYS,
            Self::ReferenceConfirmed | Self::OwnerConfirmed | Self::EvidenceVerified => {
                VERIFIED_HALF_LIFE_DAYS
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardStatus {
    Active,
    Superseded,
    Archived,
    Forgotten,
}

impl ShardStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Archived => "archived",
            Self::Forgotten => "forgotten",
        }
    }

    pub fn parse_lossy(s: &str) -> Self {
        match s.trim() {
            "superseded" => Self::Superseded,
            "archived" => Self::Archived,
            "forgotten" => Self::Forgotten,
            _ => Self::Active,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAnchor {
    pub anchor_id: String,
    pub file_path: String,
    pub symbol_name: Option<String>,
    pub canonical_key: Option<String>,
    pub signature_hash: Option<String>,
    pub fp_v1_legacy: Option<String>,
    pub fp_v2_ast: Option<String>,
    pub last_state: AnchorState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryShard {
    pub id: String,
    pub store_key: String,
    pub kind: ShardKind,
    pub statement: String,
    pub scope: ShardScope,
    pub trust: TrustTier,
    pub status: ShardStatus,
    pub source_commit: Option<String>,
    pub recorded_branch: Option<String>,
    pub evidence_raw: String,
    pub evidence_meta: Value,
    pub corroboration_count: u32,
    pub version: u32,
    pub superseded_by: Option<String>,
    pub created_at: f64,
    pub updated_at: f64,
    pub anchors: Vec<MemoryAnchor>,
    pub conflicts_with: Vec<String>,
    pub supersedes_candidates: Vec<String>,
    pub supersedes: Vec<String>,
}

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("storage error: {0}")]
    Storage(#[from] priornoesis_storage::StorageError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("optimistic concurrency retry exhausted")]
    CasConflictExhausted,
}

/// Time-decay retrieval weight preserved from v1.3.3 (`memory.py:797-804`).
pub fn decay_weight(trust: TrustTier, age_days: f64, corroboration_count: u32) -> f64 {
    let age = age_days.max(0.0);
    let corr_steps = corroboration_count.saturating_sub(1) as f64;
    let corr_boost = (1.0 + 0.08 * corr_steps).min(1.35);
    (corr_boost * (0.5_f64).powf(age / trust.half_life_days())).min(1.2)
}

/// Effective consumer trust for retrieval and presentation:
/// preserves `shard.trust` only when `has_verified_l5_authority(shard)` holds;
/// otherwise evaluates conservatively as `TrustTier::Tentative` (including unreplayed
/// legacy `EVIDENCE_VERIFIED` claims).
pub fn effective_consumer_trust(shard: &MemoryShard) -> TrustTier {
    if has_verified_l5_authority(shard) {
        shard.trust
    } else {
        TrustTier::Tentative
    }
}

/// Phase 3-L5 + MEMORY-02A conservative decay for consumers (`recall.rs`):
/// Downgrades unverified/legacy `OWNER_CONFIRMED`, `REFERENCE_CONFIRMED`, and unreplayed
/// `EVIDENCE_VERIFIED` shards lacking verified L5 provenance to strict Tentative 14-day
/// decay (`min(created_at, updated_at)` age, `c=1`).
pub fn effective_consumer_decay_weight(shard: &MemoryShard, now_secs: f64) -> f64 {
    if has_verified_l5_authority(shard) {
        let age_days = ((now_secs - shard.updated_at).max(0.0)) / 86_400.0;
        decay_weight(shard.trust, age_days, shard.corroboration_count)
    } else {
        let conservative_ts = shard.created_at.min(shard.updated_at);
        let age_days = ((now_secs - conservative_ts).max(0.0)) / 86_400.0;
        decay_weight(TrustTier::Tentative, age_days, 1)
    }
}

/// Decay weight for explicit `maintenance::prune_shards` retention:
/// preserves existing 90-day archival retention for verified L5 shards and protected
/// legacy `EVIDENCE_VERIFIED` records carrying non-empty `evidence_raw`, while
/// pruning unverified `OWNER_CONFIRMED` / `REFERENCE_CONFIRMED` and `TENTATIVE` shards
/// on the 14-day curve.
pub fn effective_prune_decay_weight(shard: &MemoryShard, now_secs: f64) -> f64 {
    if has_legacy_protected_authority(shard) {
        let age_days = ((now_secs - shard.updated_at).max(0.0)) / 86_400.0;
        decay_weight(shard.trust, age_days, shard.corroboration_count)
    } else {
        let conservative_ts = shard.created_at.min(shard.updated_at);
        let age_days = ((now_secs - conservative_ts).max(0.0)) / 86_400.0;
        decay_weight(TrustTier::Tentative, age_days, 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decay_matches_v133_half_lives() {
        let strong_90 = decay_weight(TrustTier::ReferenceConfirmed, 90.0, 1);
        assert!((strong_90 - 0.5).abs() < 1e-9);
        let tent_14 = decay_weight(TrustTier::Tentative, 14.0, 1);
        assert!((tent_14 - 0.5).abs() < 1e-9);
        let capped = decay_weight(TrustTier::OwnerConfirmed, 0.0, 20);
        assert!((capped - 1.2).abs() < 1e-9);
    }
}
