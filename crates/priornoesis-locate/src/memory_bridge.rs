use priornoesis_core::git::{check_git_ancestry_bounded, AncestryStatus};
use priornoesis_graph::{
    compute_source_content_blake3, CapabilitySupport, GraphIndexView, NodeAstFp,
    UnifiedSymbolResolver,
};
use priornoesis_memory::{
    classify_l4_authority, compute_l4_conservative_decay, evaluate_shard_applicability,
    load_recall_candidate_shards_bounded_readonly_with_fingerprint, BoundedMemoryLoadDiagnostics,
    BoundedReadOnlyLoadError, BoundedReadOnlyMemoryBudgets, ConflictPartnerSummary,
    HumanAuthorityStrength, L4ConservativeDecayResult, LoadedMemoryLink, LoadedShardRaw,
    MemoryRevisionObservation, ShardApplicability, ShardScope, TechnicalEvidenceStrength,
};
use priornoesis_storage::{
    open_contained_regular_file_nofollow, LockWaitBudget, ReadOnlyStateOpen,
    ReadOnlyUnavailableReason, StateDb,
};
use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const MIN_MEMORY_CANDIDATE_FILES: usize = 1;
pub const DEFAULT_MEMORY_CANDIDATE_FILES: usize = 32;
pub const HARD_MAX_MEMORY_CANDIDATE_FILES: usize = 128;

pub const MIN_MEMORY_CANDIDATE_PATH_BYTES: usize = 64;
pub const DEFAULT_MEMORY_CANDIDATE_PATH_BYTES: usize = 8_192;
pub const HARD_MAX_MEMORY_CANDIDATE_PATH_BYTES: usize = 32_768;

pub const MIN_MEMORY_SQL_SHARD_ROWS: usize = 1;
pub const DEFAULT_MEMORY_SQL_SHARD_ROWS: usize = 64;
pub const HARD_MAX_MEMORY_SQL_SHARD_ROWS: usize = 256;

pub const MIN_MEMORY_STATEMENT_BYTES: usize = 64;
pub const DEFAULT_MEMORY_STATEMENT_BYTES: usize = 1_024;
pub const HARD_MAX_MEMORY_STATEMENT_BYTES: usize = 4_096;

pub const MIN_MEMORY_EVIDENCE_RAW_BYTES: usize = 64;
pub const DEFAULT_MEMORY_EVIDENCE_RAW_BYTES: usize = 1_024;
pub const HARD_MAX_MEMORY_EVIDENCE_RAW_BYTES: usize = 4_096;

pub const MIN_MEMORY_EVIDENCE_META_BYTES: usize = 128;
pub const DEFAULT_MEMORY_EVIDENCE_META_BYTES: usize = 4_096;
pub const HARD_MAX_MEMORY_EVIDENCE_META_BYTES: usize = 16_384;

pub const MIN_MEMORY_IDENTITY_FIELD_BYTES: usize = 32;
pub const DEFAULT_MEMORY_IDENTITY_FIELD_BYTES: usize = 256;
pub const HARD_MAX_MEMORY_IDENTITY_FIELD_BYTES: usize = 1_024;

pub const MIN_MEMORY_ANCHOR_FIELD_BYTES: usize = 64;
pub const DEFAULT_MEMORY_ANCHOR_FIELD_BYTES: usize = 1_024;
pub const HARD_MAX_MEMORY_ANCHOR_FIELD_BYTES: usize = 4_096;

pub const MIN_MEMORY_ANCHORS_PER_SHARD: usize = 1;
pub const DEFAULT_MEMORY_ANCHORS_PER_SHARD: usize = 8;
pub const HARD_MAX_MEMORY_ANCHORS_PER_SHARD: usize = 32;

pub const MIN_MEMORY_TOTAL_ANCHORS_LOADED: usize = 1;
pub const DEFAULT_MEMORY_TOTAL_ANCHORS_LOADED: usize = 192;
pub const HARD_MAX_MEMORY_TOTAL_ANCHORS_LOADED: usize = 768;

pub const MIN_MEMORY_LINKS_PER_SHARD: usize = 0;
pub const DEFAULT_MEMORY_LINKS_PER_SHARD: usize = 16;
pub const HARD_MAX_MEMORY_LINKS_PER_SHARD: usize = 64;

pub const MIN_MEMORY_TOTAL_LINKS_LOADED: usize = 0;
pub const DEFAULT_MEMORY_TOTAL_LINKS_LOADED: usize = 256;
pub const HARD_MAX_MEMORY_TOTAL_LINKS_LOADED: usize = 1_024;

pub const MEMORY_MAX_RECURSIVE_LINK_HOPS: usize = 1;

pub const MIN_MEMORY_INTERMEDIATE_BYTES: usize = 1_024;
pub const DEFAULT_MEMORY_INTERMEDIATE_BYTES: usize = 262_144;
pub const HARD_MAX_MEMORY_INTERMEDIATE_BYTES: usize = 1_048_576;

pub const MIN_MEMORY_ADMITTED_SHARDS: usize = 0;
pub const DEFAULT_MEMORY_ADMITTED_SHARDS: usize = 8;
pub const HARD_MAX_MEMORY_ADMITTED_SHARDS: usize = 24;

pub const MIN_MEMORY_CONFLICT_PARTNERS_PER_SHARD: usize = 0;
pub const DEFAULT_MEMORY_CONFLICT_PARTNERS_PER_SHARD: usize = 4;
pub const HARD_MAX_MEMORY_CONFLICT_PARTNERS_PER_SHARD: usize = 8;

pub const MIN_MEMORY_ANCHOR_FILES_READ: usize = 0;
pub const DEFAULT_MEMORY_ANCHOR_FILES_READ: usize = 24;
pub const HARD_MAX_MEMORY_ANCHOR_FILES_READ: usize = 64;

pub const MIN_MEMORY_SINGLE_ANCHOR_FILE_BYTES: usize = 1_024;
pub const DEFAULT_MEMORY_SINGLE_ANCHOR_FILE_BYTES: usize = 1_048_576;
pub const HARD_MAX_MEMORY_SINGLE_ANCHOR_FILE_BYTES: usize = 4_194_304;

pub const MIN_MEMORY_AGGREGATE_ANCHOR_SOURCE_BYTES: usize = 1_024;
pub const DEFAULT_MEMORY_AGGREGATE_ANCHOR_SOURCE_BYTES: usize = 4_194_304;
pub const HARD_MAX_MEMORY_AGGREGATE_ANCHOR_SOURCE_BYTES: usize = 16_777_216;

pub const MIN_MEMORY_GIT_ANCESTRY_CHECKS: usize = 0;
pub const DEFAULT_MEMORY_GIT_ANCESTRY_CHECKS: usize = 16;
pub const HARD_MAX_MEMORY_GIT_ANCESTRY_CHECKS: usize = 64;

pub const MIN_MEMORY_GIT_STDOUT_BYTES: usize = 64;
pub const DEFAULT_MEMORY_GIT_STDOUT_BYTES: usize = 4_096;
pub const HARD_MAX_MEMORY_GIT_STDOUT_BYTES: usize = 16_384;

pub const MIN_MEMORY_GIT_SUBPROCESS_TIMEOUT_MS: u64 = 10;
pub const DEFAULT_MEMORY_GIT_SUBPROCESS_TIMEOUT_MS: u64 = 250;
pub const HARD_MAX_MEMORY_GIT_SUBPROCESS_TIMEOUT_MS: u64 = 1_000;

pub const MIN_MEMORY_SQLITE_BUSY_TIMEOUT_MS: u64 = 1;
pub const DEFAULT_MEMORY_SQLITE_BUSY_TIMEOUT_MS: u64 = 100;
pub const HARD_MAX_MEMORY_SQLITE_BUSY_TIMEOUT_MS: u64 = 500;

pub const MIN_MEMORY_SQLITE_QUERY_WORK_TIMEOUT_MS: u64 = 10;
pub const DEFAULT_MEMORY_SQLITE_QUERY_WORK_TIMEOUT_MS: u64 = 250;
pub const HARD_MAX_MEMORY_SQLITE_QUERY_WORK_TIMEOUT_MS: u64 = 2_000;

pub const MIN_MEMORY_DTO_BYTES: usize = 256;
pub const DEFAULT_MEMORY_DTO_BYTES: usize = 65_536;
pub const HARD_MAX_MEMORY_DTO_BYTES: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPolicy {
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
    pub max_intermediate_memory_retained_bytes: usize,
    pub max_admitted_shards: usize,
    pub max_conflict_partners_per_shard: usize,
    pub max_anchor_files_read: usize,
    pub max_single_anchor_file_bytes: usize,
    pub max_aggregate_anchor_source_bytes: usize,
    pub max_git_ancestry_checks: usize,
    pub max_git_stdout_bytes: usize,
    pub git_subprocess_timeout_ms: u64,
    pub sqlite_readonly_busy_timeout_ms: u64,
    pub sqlite_query_work_timeout_ms: u64,
    pub max_memory_dto_bytes: usize,
    pub include_preferences: bool,
    pub enable_git_ancestry_check: bool,
    #[serde(default)]
    pub allow_coordinated_wal_reader: bool,
}

impl Default for MemoryPolicy {
    fn default() -> Self {
        Self {
            max_candidate_files: DEFAULT_MEMORY_CANDIDATE_FILES,
            max_candidate_path_bytes: DEFAULT_MEMORY_CANDIDATE_PATH_BYTES,
            max_sql_shard_rows: DEFAULT_MEMORY_SQL_SHARD_ROWS,
            max_statement_bytes: DEFAULT_MEMORY_STATEMENT_BYTES,
            max_evidence_raw_bytes: DEFAULT_MEMORY_EVIDENCE_RAW_BYTES,
            max_evidence_meta_bytes: DEFAULT_MEMORY_EVIDENCE_META_BYTES,
            max_identity_field_bytes: DEFAULT_MEMORY_IDENTITY_FIELD_BYTES,
            max_anchor_field_bytes: DEFAULT_MEMORY_ANCHOR_FIELD_BYTES,
            max_anchors_per_shard: DEFAULT_MEMORY_ANCHORS_PER_SHARD,
            max_total_anchors_loaded: DEFAULT_MEMORY_TOTAL_ANCHORS_LOADED,
            max_links_per_shard: DEFAULT_MEMORY_LINKS_PER_SHARD,
            max_total_links_loaded: DEFAULT_MEMORY_TOTAL_LINKS_LOADED,
            max_intermediate_memory_retained_bytes: DEFAULT_MEMORY_INTERMEDIATE_BYTES,
            max_admitted_shards: DEFAULT_MEMORY_ADMITTED_SHARDS,
            max_conflict_partners_per_shard: DEFAULT_MEMORY_CONFLICT_PARTNERS_PER_SHARD,
            max_anchor_files_read: DEFAULT_MEMORY_ANCHOR_FILES_READ,
            max_single_anchor_file_bytes: DEFAULT_MEMORY_SINGLE_ANCHOR_FILE_BYTES,
            max_aggregate_anchor_source_bytes: DEFAULT_MEMORY_AGGREGATE_ANCHOR_SOURCE_BYTES,
            max_git_ancestry_checks: DEFAULT_MEMORY_GIT_ANCESTRY_CHECKS,
            max_git_stdout_bytes: DEFAULT_MEMORY_GIT_STDOUT_BYTES,
            git_subprocess_timeout_ms: DEFAULT_MEMORY_GIT_SUBPROCESS_TIMEOUT_MS,
            sqlite_readonly_busy_timeout_ms: DEFAULT_MEMORY_SQLITE_BUSY_TIMEOUT_MS,
            sqlite_query_work_timeout_ms: DEFAULT_MEMORY_SQLITE_QUERY_WORK_TIMEOUT_MS,
            max_memory_dto_bytes: DEFAULT_MEMORY_DTO_BYTES,
            include_preferences: true,
            enable_git_ancestry_check: false,
            allow_coordinated_wal_reader: false,
        }
    }
}

impl MemoryPolicy {
    /// Phase 3-L5 production memory policy enabling strict read-only coordinated WAL reading
    /// and bounded Git ancestry checks for revision-bound applicability.
    pub fn l5_production_wal() -> Self {
        Self {
            allow_coordinated_wal_reader: true,
            enable_git_ancestry_check: true,
            ..Self::default()
        }
    }
    pub fn validate(&self) -> Result<(), MemoryBridgeError> {
        let checks = [
            (
                "max_candidate_files",
                self.max_candidate_files,
                MIN_MEMORY_CANDIDATE_FILES,
                HARD_MAX_MEMORY_CANDIDATE_FILES,
            ),
            (
                "max_candidate_path_bytes",
                self.max_candidate_path_bytes,
                MIN_MEMORY_CANDIDATE_PATH_BYTES,
                HARD_MAX_MEMORY_CANDIDATE_PATH_BYTES,
            ),
            (
                "max_sql_shard_rows",
                self.max_sql_shard_rows,
                MIN_MEMORY_SQL_SHARD_ROWS,
                HARD_MAX_MEMORY_SQL_SHARD_ROWS,
            ),
            (
                "max_statement_bytes",
                self.max_statement_bytes,
                MIN_MEMORY_STATEMENT_BYTES,
                HARD_MAX_MEMORY_STATEMENT_BYTES,
            ),
            (
                "max_evidence_raw_bytes",
                self.max_evidence_raw_bytes,
                MIN_MEMORY_EVIDENCE_RAW_BYTES,
                HARD_MAX_MEMORY_EVIDENCE_RAW_BYTES,
            ),
            (
                "max_evidence_meta_bytes",
                self.max_evidence_meta_bytes,
                MIN_MEMORY_EVIDENCE_META_BYTES,
                HARD_MAX_MEMORY_EVIDENCE_META_BYTES,
            ),
            (
                "max_identity_field_bytes",
                self.max_identity_field_bytes,
                MIN_MEMORY_IDENTITY_FIELD_BYTES,
                HARD_MAX_MEMORY_IDENTITY_FIELD_BYTES,
            ),
            (
                "max_anchor_field_bytes",
                self.max_anchor_field_bytes,
                MIN_MEMORY_ANCHOR_FIELD_BYTES,
                HARD_MAX_MEMORY_ANCHOR_FIELD_BYTES,
            ),
            (
                "max_anchors_per_shard",
                self.max_anchors_per_shard,
                MIN_MEMORY_ANCHORS_PER_SHARD,
                HARD_MAX_MEMORY_ANCHORS_PER_SHARD,
            ),
            (
                "max_total_anchors_loaded",
                self.max_total_anchors_loaded,
                MIN_MEMORY_TOTAL_ANCHORS_LOADED,
                HARD_MAX_MEMORY_TOTAL_ANCHORS_LOADED,
            ),
            (
                "max_links_per_shard",
                self.max_links_per_shard,
                MIN_MEMORY_LINKS_PER_SHARD,
                HARD_MAX_MEMORY_LINKS_PER_SHARD,
            ),
            (
                "max_total_links_loaded",
                self.max_total_links_loaded,
                MIN_MEMORY_TOTAL_LINKS_LOADED,
                HARD_MAX_MEMORY_TOTAL_LINKS_LOADED,
            ),
            (
                "max_intermediate_memory_retained_bytes",
                self.max_intermediate_memory_retained_bytes,
                MIN_MEMORY_INTERMEDIATE_BYTES,
                HARD_MAX_MEMORY_INTERMEDIATE_BYTES,
            ),
            (
                "max_admitted_shards",
                self.max_admitted_shards,
                MIN_MEMORY_ADMITTED_SHARDS,
                HARD_MAX_MEMORY_ADMITTED_SHARDS,
            ),
            (
                "max_conflict_partners_per_shard",
                self.max_conflict_partners_per_shard,
                MIN_MEMORY_CONFLICT_PARTNERS_PER_SHARD,
                HARD_MAX_MEMORY_CONFLICT_PARTNERS_PER_SHARD,
            ),
            (
                "max_anchor_files_read",
                self.max_anchor_files_read,
                MIN_MEMORY_ANCHOR_FILES_READ,
                HARD_MAX_MEMORY_ANCHOR_FILES_READ,
            ),
            (
                "max_single_anchor_file_bytes",
                self.max_single_anchor_file_bytes,
                MIN_MEMORY_SINGLE_ANCHOR_FILE_BYTES,
                HARD_MAX_MEMORY_SINGLE_ANCHOR_FILE_BYTES,
            ),
            (
                "max_aggregate_anchor_source_bytes",
                self.max_aggregate_anchor_source_bytes,
                MIN_MEMORY_AGGREGATE_ANCHOR_SOURCE_BYTES,
                HARD_MAX_MEMORY_AGGREGATE_ANCHOR_SOURCE_BYTES,
            ),
            (
                "max_git_ancestry_checks",
                self.max_git_ancestry_checks,
                MIN_MEMORY_GIT_ANCESTRY_CHECKS,
                HARD_MAX_MEMORY_GIT_ANCESTRY_CHECKS,
            ),
            (
                "max_git_stdout_bytes",
                self.max_git_stdout_bytes,
                MIN_MEMORY_GIT_STDOUT_BYTES,
                HARD_MAX_MEMORY_GIT_STDOUT_BYTES,
            ),
            (
                "git_subprocess_timeout_ms",
                self.git_subprocess_timeout_ms as usize,
                MIN_MEMORY_GIT_SUBPROCESS_TIMEOUT_MS as usize,
                HARD_MAX_MEMORY_GIT_SUBPROCESS_TIMEOUT_MS as usize,
            ),
            (
                "sqlite_readonly_busy_timeout_ms",
                self.sqlite_readonly_busy_timeout_ms as usize,
                MIN_MEMORY_SQLITE_BUSY_TIMEOUT_MS as usize,
                HARD_MAX_MEMORY_SQLITE_BUSY_TIMEOUT_MS as usize,
            ),
            (
                "sqlite_query_work_timeout_ms",
                self.sqlite_query_work_timeout_ms as usize,
                MIN_MEMORY_SQLITE_QUERY_WORK_TIMEOUT_MS as usize,
                HARD_MAX_MEMORY_SQLITE_QUERY_WORK_TIMEOUT_MS as usize,
            ),
            (
                "max_memory_dto_bytes",
                self.max_memory_dto_bytes,
                MIN_MEMORY_DTO_BYTES,
                HARD_MAX_MEMORY_DTO_BYTES,
            ),
        ];
        for (resource, actual, min, hard_max) in checks {
            if actual < min || actual > hard_max {
                return Err(MemoryBridgeError::InvalidBudget {
                    resource,
                    actual,
                    min,
                    hard_max,
                });
            }
        }
        Ok(())
    }

    pub fn to_readonly_budgets(&self) -> BoundedReadOnlyMemoryBudgets {
        BoundedReadOnlyMemoryBudgets {
            max_candidate_files: self.max_candidate_files,
            max_candidate_path_bytes: self.max_candidate_path_bytes,
            max_sql_shard_rows: self.max_sql_shard_rows,
            max_statement_bytes: self.max_statement_bytes,
            max_evidence_raw_bytes: self.max_evidence_raw_bytes,
            max_evidence_meta_bytes: self.max_evidence_meta_bytes,
            max_identity_field_bytes: self.max_identity_field_bytes,
            max_anchor_field_bytes: self.max_anchor_field_bytes,
            max_anchors_per_shard: self.max_anchors_per_shard,
            max_total_anchors_loaded: self.max_total_anchors_loaded,
            max_links_per_shard: self.max_links_per_shard,
            max_total_links_loaded: self.max_total_links_loaded,
            max_conflict_partners_per_shard: self.max_conflict_partners_per_shard,
            max_intermediate_memory_retained_bytes: self.max_intermediate_memory_retained_bytes,
            sqlite_query_work_timeout_ms: self.sqlite_query_work_timeout_ms,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MemoryBridgeError {
    #[error(
        "memory budget '{resource}' invalid: actual {actual} outside allowed domain [{min}, {hard_max}]"
    )]
    InvalidBudget {
        resource: &'static str,
        actual: usize,
        min: usize,
        hard_max: usize,
    },
    #[error("memory DTO budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryValidationStatus {
    Available,
    EmptyCompleteWithinStoreKey,
    StoreAbsent,
    UnavailableWalDeferredToL5,
    UnavailableWalRecoveryRequired,
    UnavailableReadOnlyError,
    UnavailableQueryWorkBudgetExceeded,
    PartialBudgetOrRowSkipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionCoherenceState {
    CoherentWithStage0Capture,
    CallerSuppliedDigestMatchedUnverified,
    SessionDriftDetected,
    RemovedInSession,
    SourceReadBudgetExceeded,
    UnverifiedExternalSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolverAuthority {
    VerifiedNativeUnifiedResolver,
    NativeResolverUnverifiedSession,
    ExternalUnverifiedResolver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorVerificationQuality {
    FullAstV2Verified,
    UnverifiedExternalFullAstV2Match,
    FullAstV2Mismatch,
    InsufficientPrefix64Only,
    LegacyV1Only,
    ExternalResolverUnverified,
    VerificationUnavailable,
    Unanchored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SemanticConsistencyState {
    NotEvaluatedFreeText,
    StructuredAnchorPresenceMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryInfluenceState {
    AdmittedAdvisory,
    AdvisoryCandidate,
    AdvisoryWithCaveat,
    SuppressedStaleDecay,
    UnavailableUnverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LocateGitAncestryState {
    #[default]
    NotRequired,
    Ancestor,
    NonAncestor,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MemoryReasonCode {
    CallerAssertedOwnerDowngraded,
    UnverifiedExternalSessionAuthority,
    FreeTextNotSemanticallyEvaluated,
    StructuredAnchorPresenceMismatch,
    TargetRemoved,
    Full128BitAstV2Match,
    AnchorStabilityDoesNotProveClaimTruth,
    Full128BitAstV2Mismatch,
    AstV2EpochOrNormalizerMismatch,
    Stage0CaptureDigestMismatch,
    MalformedOrUnverifiedMetadata,
    ExternalResolverDowngraded,
    RemovedInSession,
    AnchorSourceReadBudgetExceeded,
    CorroborationRefreshSuspect,
    BelowDecayPruneThreshold,
    ConflictGroupPreserved,
    WalModeDeferredToL5ReadOnlyUnavailable,
    GitAncestryCheckSkippedOrUnavailable,
    RevisionNotAncestor,
    RevisionNotApplicable,
    AmbiguousAnchorTarget,
}

impl MemoryReasonCode {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::CallerAssertedOwnerDowngraded => "CallerAssertedOwnerDowngraded",
            Self::UnverifiedExternalSessionAuthority => "UnverifiedExternalSessionAuthority",
            Self::FreeTextNotSemanticallyEvaluated => "FreeTextNotSemanticallyEvaluated",
            Self::StructuredAnchorPresenceMismatch => "StructuredAnchorPresenceMismatch",
            Self::TargetRemoved => "TargetRemoved",
            Self::Full128BitAstV2Match => "Full128BitAstV2Match",
            Self::AnchorStabilityDoesNotProveClaimTruth => "AnchorStabilityDoesNotProveClaimTruth",
            Self::Full128BitAstV2Mismatch => "Full128BitAstV2Mismatch",
            Self::AstV2EpochOrNormalizerMismatch => "AstV2EpochOrNormalizerMismatch",
            Self::Stage0CaptureDigestMismatch => "Stage0CaptureDigestMismatch",
            Self::MalformedOrUnverifiedMetadata => "MalformedOrUnverifiedMetadata",
            Self::ExternalResolverDowngraded => "ExternalResolverDowngraded",
            Self::RemovedInSession => "RemovedInSession",
            Self::AnchorSourceReadBudgetExceeded => "AnchorSourceReadBudgetExceeded",
            Self::CorroborationRefreshSuspect => "CorroborationRefreshSuspect",
            Self::BelowDecayPruneThreshold => "BelowDecayPruneThreshold",
            Self::ConflictGroupPreserved => "ConflictGroupPreserved",
            Self::WalModeDeferredToL5ReadOnlyUnavailable => {
                "WalModeDeferredToL5ReadOnlyUnavailable"
            }
            Self::GitAncestryCheckSkippedOrUnavailable => "GitAncestryCheckSkippedOrUnavailable",
            Self::RevisionNotAncestor => "RevisionNotAncestor",
            Self::RevisionNotApplicable => "RevisionNotApplicable",
            Self::AmbiguousAnchorTarget => "AmbiguousAnchorTarget",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryValidationVector {
    pub store_access: MemoryValidationStatus,
    pub session_coherence: SessionCoherenceState,
    pub resolver_authority: ResolverAuthority,
    pub anchor_verification_quality: AnchorVerificationQuality,
    pub anchor_state: AnchorState,
    #[serde(default)]
    pub applicability: ShardApplicability,
    #[serde(default)]
    pub git_ancestry: LocateGitAncestryState,
    pub technical_evidence: TechnicalEvidenceStrength,
    pub human_authority: HumanAuthorityStrength,
    pub binding_authority_granted: bool,
    pub semantic_consistency: SemanticConsistencyState,
    pub decay: L4ConservativeDecayResult,
    pub influence_state: MemoryInfluenceState,
    pub may_override_graph: bool,
    pub reason_codes: Vec<MemoryReasonCode>,
    pub caveats: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedAnchorRecord {
    pub anchor_id: String,
    pub file_path: String,
    pub symbol_name: Option<String>,
    pub canonical_key: Option<String>,
    pub signature_hash: Option<String>,
    pub fp_v1_legacy: Option<String>,
    pub fp_v2_ast: Option<String>,
    pub last_state_in_db: AnchorState,
    pub verified_state: AnchorState,
    pub session_coherence: SessionCoherenceState,
    pub verification_quality: AnchorVerificationQuality,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedMemoryAdvisory {
    pub store_key: String,
    pub shard_id: String,
    pub kind_raw: String,
    #[serde(default)]
    pub scope_raw: String,
    pub trust_raw: String,
    pub status_raw: String,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub recorded_branch: Option<String>,
    pub statement: String,
    pub evidence_raw: String,
    pub evidence_meta_json: String,
    pub anchor_display: String,
    pub anchors: Vec<ValidatedAnchorRecord>,
    pub links: Vec<LoadedMemoryLink>,
    pub conflict_partners: Vec<ConflictPartnerSummary>,
    pub validation: MemoryValidationVector,
}

fn anchor_state_tag(s: AnchorState) -> &'static str {
    match s {
        AnchorState::AnchorUnchanged => "ANCHOR_UNCHANGED",
        AnchorState::CodeModifiedSinceSaved => "CODE_MODIFIED_SINCE_SAVED",
        AnchorState::PartialAnchorRemoved => "PARTIAL_ANCHOR_REMOVED",
        AnchorState::TargetRemoved => "TARGET_REMOVED",
        AnchorState::RelocationCandidate => "RELOCATION_CANDIDATE",
        AnchorState::AmbiguousTarget => "AMBIGUOUS_TARGET",
        AnchorState::VerificationUnavailable => "VERIFICATION_UNAVAILABLE",
    }
}

pub fn validated_memory_advisory_logical_bytes(a: &ValidatedMemoryAdvisory) -> usize {
    let mut total: usize = 128usize
        .saturating_add(a.store_key.len())
        .saturating_add(a.shard_id.len())
        .saturating_add(a.kind_raw.len())
        .saturating_add(a.scope_raw.len())
        .saturating_add(a.source_commit.as_deref().map_or(0, str::len))
        .saturating_add(a.recorded_branch.as_deref().map_or(0, str::len))
        .saturating_add(a.statement.len())
        .saturating_add(a.evidence_raw.len())
        .saturating_add(a.evidence_meta_json.len())
        .saturating_add(a.anchor_display.len());

    for anc in &a.anchors {
        total = total
            .saturating_add(64)
            .saturating_add(anc.anchor_id.len())
            .saturating_add(anc.file_path.len())
            .saturating_add(anc.symbol_name.as_deref().map_or(0, str::len))
            .saturating_add(anc.canonical_key.as_deref().map_or(0, str::len))
            .saturating_add(anc.signature_hash.as_deref().map_or(0, str::len))
            .saturating_add(anc.fp_v1_legacy.as_deref().map_or(0, str::len))
            .saturating_add(anc.fp_v2_ast.as_deref().map_or(0, str::len))
            .saturating_add(anchor_state_tag(anc.last_state_in_db).len());
    }
    for lnk in &a.links {
        total = total
            .saturating_add(48)
            .saturating_add(lnk.src_shard_id.len())
            .saturating_add(lnk.dst_shard_id.len())
            .saturating_add(lnk.link_type.len());
    }
    for cp in &a.conflict_partners {
        total = total
            .saturating_add(32)
            .saturating_add(cp.partner_id.len())
            .saturating_add(cp.statement.len());
    }
    for rc in &a.validation.reason_codes {
        total = total.saturating_add(16).saturating_add(rc.as_tag().len());
    }
    for cav in &a.validation.caveats {
        total = total.saturating_add(16).saturating_add(cav.len());
    }
    total
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryContextDiagnostics {
    pub status: MemoryValidationStatus,
    pub status_reason: String,
    pub live_wal_deferred_to_l5: bool,
    pub regime_b_activated: bool,
    pub production_memory_availability_completed_by_l4: bool,
    pub load_diagnostics: BoundedMemoryLoadDiagnostics,
    pub anchor_files_read: usize,
    pub clean_anchor_source_bytes_read: usize,
    pub dirty_anchor_source_bytes_charged: usize,
    pub aggregate_anchor_source_bytes_read: usize,
    pub anchor_source_budget_rejections: usize,
    pub git_ancestry_checks_run: usize,
    pub truncated_by_dto_budget: bool,
    pub dto_logical_bytes: usize,
    pub notes: Vec<String>,
    #[serde(default)]
    pub observed_store_key: String,
    #[serde(default = "MemoryRevisionObservation::unestablished")]
    pub observed_memory_revision: MemoryRevisionObservation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_memory_state_fingerprint: Option<String>,
}

pub fn memory_diagnostics_logical_bytes(d: &MemoryContextDiagnostics) -> usize {
    let mut total: usize = 96usize
        .saturating_add(d.status_reason.len())
        .saturating_add(d.observed_store_key.len())
        .saturating_add(
            d.observed_memory_state_fingerprint
                .as_deref()
                .map_or(0, str::len),
        );
    for note in &d.notes {
        total = total.saturating_add(note.len());
    }
    total
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L4MemoryContext {
    pub advisories: Vec<ValidatedMemoryAdvisory>,
    pub diagnostics: MemoryContextDiagnostics,
}

pub fn memory_context_logical_bytes(ctx: &L4MemoryContext) -> usize {
    let mut total = memory_diagnostics_logical_bytes(&ctx.diagnostics);
    for adv in &ctx.advisories {
        total = total.saturating_add(validated_memory_advisory_logical_bytes(adv));
    }
    total
}

#[derive(Debug, Clone)]
enum CachedSourceResult {
    Coherent(Vec<u8>),
    DriftDetected(String),
    RemovedInSession(String),
    BudgetExceeded(String),
    NoCaptureAvailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionVerificationAuthority {
    VerifiedStage0Session,
    UnverifiedExternalEntrypoint,
}

pub(crate) type CaptureDigestLookup<'a> = &'a dyn Fn(&str) -> Option<([u8; 32], usize)>;
pub(crate) type DirtySourceLookup<'a> = &'a dyn Fn(&str) -> Option<&'a [u8]>;

pub(crate) struct MemorySessionView<'a> {
    pub session_authority: SessionVerificationAuthority,
    pub worktree_root: Option<&'a Path>,
    pub view: &'a dyn GraphIndexView,
    pub captured_digests: Option<&'a BTreeMap<String, ([u8; 32], usize)>>,
    pub lookup_captured_digest: Option<CaptureDigestLookup<'a>>,
    pub lookup_dirty_source: Option<DirtySourceLookup<'a>>,
    pub external_resolver: Option<&'a dyn AnchorResolver>,
    pub now_unix_secs: Option<f64>,
}

impl<'a> MemorySessionView<'a> {
    fn captured_digest(&self, rel_path: &str) -> Option<([u8; 32], usize)> {
        if let Some(f) = self.lookup_captured_digest {
            return f(rel_path);
        }
        self.captured_digests.and_then(|m| m.get(rel_path).copied())
    }

    fn dirty_source(&self, rel_path: &str) -> Option<&'a [u8]> {
        self.lookup_dirty_source.and_then(|f| f(rel_path))
    }
}

/// Strictly bounded read of a contained regular file under BOTH single-file and remaining aggregate budgets.
/// Never reads an uncharged `remaining + 1` byte and unconditionally charges every byte read from OS.
fn read_bounded_regular_file(
    mut file: std::fs::File,
    rel_path: &str,
    expected_len: usize,
    remaining_agg_bytes: usize,
    max_single_file_bytes: usize,
    clean_bytes_read: &mut usize,
    agg_bytes_read: &mut usize,
) -> Result<Vec<u8>, CachedSourceResult> {
    if let Ok(meta) = file.metadata() {
        let live_len = meta.len();
        if live_len != expected_len as u64 {
            return Err(CachedSourceResult::DriftDetected(format!(
                "Stage 0 capture length drift for '{rel_path}': expected {expected_len}, live {live_len}"
            )));
        }
    }

    let effective_cap = remaining_agg_bytes.min(max_single_file_bytes);
    // Allow at most 1 sentinel byte ONLY if it fits strictly inside `effective_cap <= remaining_agg_bytes`.
    let read_limit = if expected_len < effective_cap {
        expected_len.saturating_add(1)
    } else {
        effective_cap
    };

    let mut buf = Vec::with_capacity(expected_len.min(read_limit));
    let mut chunk = [0u8; 4096];
    let mut read_err: Option<std::io::Error> = None;

    while buf.len() < read_limit {
        let left = read_limit - buf.len();
        let to_read = left.min(chunk.len());
        match file.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }

    // Charge actual bytes read unconditionally (including partial, drifted, or oversized reads).
    *clean_bytes_read = clean_bytes_read.saturating_add(buf.len());
    *agg_bytes_read = agg_bytes_read.saturating_add(buf.len());

    if let Some(e) = read_err {
        return Err(CachedSourceResult::DriftDetected(format!(
            "failed reading contained file '{rel_path}': {e}"
        )));
    }
    if buf.len() != expected_len {
        return Err(CachedSourceResult::DriftDetected(format!(
            "Stage 0 capture length mismatch for '{rel_path}': expected {expected_len}, read {}",
            buf.len()
        )));
    }
    if read_limit == expected_len {
        if let Ok(post_meta) = file.metadata() {
            let post_len = post_meta.len();
            if post_len != expected_len as u64 {
                return Err(CachedSourceResult::DriftDetected(format!(
                    "Stage 0 capture post-read length drift for '{rel_path}': expected {expected_len}, live {post_len}"
                )));
            }
        }
    }

    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn load_coherent_source_for_anchor(
    rel_path: &str,
    ctx: &MemorySessionView<'_>,
    policy: &MemoryPolicy,
    cache: &mut BTreeMap<String, CachedSourceResult>,
    files_read: &mut usize,
    clean_bytes_read: &mut usize,
    dirty_bytes_charged: &mut usize,
    agg_bytes_read: &mut usize,
    budget_rejections: &mut usize,
) -> CachedSourceResult {
    if let Some(existing) = cache.get(rel_path) {
        return existing.clone();
    }

    let result = if ctx.session_authority
        == SessionVerificationAuthority::UnverifiedExternalEntrypoint
        && ctx.captured_digests.is_none()
        && ctx.lookup_captured_digest.is_none()
    {
        CachedSourceResult::NoCaptureAvailable(format!(
            "no Stage 0 or caller-supplied capture digest map for external entrypoint on '{rel_path}'"
        ))
    } else if let Some(dirty_bytes) = ctx.dirty_source(rel_path) {
        let remaining = policy
            .max_aggregate_anchor_source_bytes
            .saturating_sub(*agg_bytes_read);
        if remaining == 0
            || dirty_bytes.len() > policy.max_single_anchor_file_bytes
            || dirty_bytes.len() > remaining
        {
            *budget_rejections = budget_rejections.saturating_add(1);
            CachedSourceResult::BudgetExceeded(format!(
                "dirty anchor source '{rel_path}' ({} bytes) rejected under remaining aggregate budget ({remaining}) / single-file limit ({})",
                dirty_bytes.len(),
                policy.max_single_anchor_file_bytes
            ))
        } else {
            *dirty_bytes_charged = dirty_bytes_charged.saturating_add(dirty_bytes.len());
            *agg_bytes_read = agg_bytes_read.saturating_add(dirty_bytes.len());
            CachedSourceResult::Coherent(dirty_bytes.to_vec())
        }
    } else if let Some((expected_hash, expected_len)) = ctx.captured_digest(rel_path) {
        let remaining = policy
            .max_aggregate_anchor_source_bytes
            .saturating_sub(*agg_bytes_read);
        if *files_read >= policy.max_anchor_files_read {
            *budget_rejections = budget_rejections.saturating_add(1);
            CachedSourceResult::BudgetExceeded(format!(
                "max_anchor_files_read ({}) reached before '{rel_path}'",
                policy.max_anchor_files_read
            ))
        } else if remaining == 0 {
            *budget_rejections = budget_rejections.saturating_add(1);
            CachedSourceResult::BudgetExceeded(format!(
                "max_aggregate_anchor_source_bytes ({}) exhausted before '{rel_path}'",
                policy.max_aggregate_anchor_source_bytes
            ))
        } else if expected_len > policy.max_single_anchor_file_bytes {
            *budget_rejections = budget_rejections.saturating_add(1);
            CachedSourceResult::BudgetExceeded(format!(
                "captured anchor '{rel_path}' expected_len ({expected_len}) exceeds max_single_anchor_file_bytes ({})",
                policy.max_single_anchor_file_bytes
            ))
        } else if expected_len > remaining {
            *budget_rejections = budget_rejections.saturating_add(1);
            CachedSourceResult::BudgetExceeded(format!(
                "captured anchor '{rel_path}' expected_len ({expected_len}) exceeds remaining aggregate source budget ({remaining})"
            ))
        } else if let Some(root) = ctx.worktree_root {
            *files_read = files_read.saturating_add(1);
            match open_contained_regular_file_nofollow(root, rel_path) {
                Ok(file) => match read_bounded_regular_file(
                    file,
                    rel_path,
                    expected_len,
                    remaining,
                    policy.max_single_anchor_file_bytes,
                    clean_bytes_read,
                    agg_bytes_read,
                ) {
                    Ok(buf) => {
                        let actual_hash = compute_source_content_blake3(&buf);
                        if actual_hash == expected_hash && buf.len() == expected_len {
                            CachedSourceResult::Coherent(buf)
                        } else {
                            CachedSourceResult::DriftDetected(format!(
                                "Stage 0 capture BLAKE3 mismatch for '{rel_path}'"
                            ))
                        }
                    }
                    Err(err_res) => err_res,
                },
                Err(e) => CachedSourceResult::DriftDetected(format!(
                    "contained file check rejected '{rel_path}': {e}"
                )),
            }
        } else {
            CachedSourceResult::DriftDetected(format!(
                "no worktree_root available to read captured anchor '{rel_path}'"
            ))
        }
    } else {
        CachedSourceResult::RemovedInSession(format!(
            "anchor file '{rel_path}' absent from Stage 0 capture"
        ))
    };

    cache.insert(rel_path.to_string(), result.clone());
    result
}

fn check_structured_symbol_present_in_view(
    view: &dyn GraphIndexView,
    rel_path: &str,
    symbol_name: Option<&str>,
    canonical_key: Option<&str>,
) -> Option<bool> {
    view.file_id(rel_path)?;
    if let Some(cap) = view.file_capability(rel_path) {
        if cap.parse_status != "ok" {
            return None;
        }
    }
    if let Some(ck) = canonical_key.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(parsed) = SymbolKey::from_canonical_string(ck) {
            if parsed.rel_path != rel_path {
                return Some(false);
            }
        }
        return Some(view.lookup_symbol(ck).is_some());
    }
    if let Some(sym) = symbol_name.map(str::trim).filter(|s| !s.is_empty()) {
        let syms = view.symbols_in_file_bounded(rel_path, 256);
        if syms.capability_support == CapabilitySupport::Unsupported {
            return None;
        }
        let found = syms.symbols.iter().any(|n| {
            if n.name == sym || n.canonical_key == sym {
                return true;
            }
            if let Some((container, name)) = sym.rsplit_once('.') {
                if let Some(sk) = SymbolKey::from_canonical_string(&n.canonical_key) {
                    return sk.name == name && sk.container.as_deref() == Some(container);
                }
            }
            false
        });
        if found {
            return Some(true);
        }
        return if syms.truncated { None } else { Some(false) };
    }
    None
}

fn empty_memory_context(
    status: MemoryValidationStatus,
    status_reason: String,
    policy: &MemoryPolicy,
    load_diagnostics: BoundedMemoryLoadDiagnostics,
    notes: Vec<String>,
    observed_store_key: String,
    observed_memory_revision: MemoryRevisionObservation,
) -> Result<L4MemoryContext, MemoryBridgeError> {
    let mut ctx = L4MemoryContext {
        advisories: Vec::new(),
        diagnostics: MemoryContextDiagnostics {
            status,
            status_reason,
            live_wal_deferred_to_l5: !policy.allow_coordinated_wal_reader,
            regime_b_activated: false,
            production_memory_availability_completed_by_l4: false,
            load_diagnostics,
            anchor_files_read: 0,
            clean_anchor_source_bytes_read: 0,
            dirty_anchor_source_bytes_charged: 0,
            aggregate_anchor_source_bytes_read: 0,
            anchor_source_budget_rejections: 0,
            git_ancestry_checks_run: 0,
            truncated_by_dto_budget: false,
            dto_logical_bytes: 0,
            notes,
            observed_store_key,
            observed_memory_revision,
            observed_memory_state_fingerprint: None,
        },
    };
    enforce_memory_cap(&mut ctx, policy.max_memory_dto_bytes, "max_memory_dto_bytes")?;
    Ok(ctx)
}

pub(crate) fn evaluate_memory_context(
    db_path: Option<&Path>,
    store_key: &str,
    candidate_files: &[String],
    ctx: &MemorySessionView<'_>,
    policy: &MemoryPolicy,
) -> Result<L4MemoryContext, MemoryBridgeError> {
    policy.validate()?;

    let Some(path) = db_path else {
        return empty_memory_context(
            MemoryValidationStatus::StoreAbsent,
            "No memory database path configured for read-only lookup.".to_string(),
            policy,
            BoundedMemoryLoadDiagnostics::default(),
            Vec::new(),
            store_key.to_string(),
            MemoryRevisionObservation::Unestablished,
        );
    };

    let budget = LockWaitBudget::RecallMs(policy.sqlite_readonly_busy_timeout_ms);
    let open_res = if policy.allow_coordinated_wal_reader {
        StateDb::open_coordinated_wal_reader(path, budget)
    } else {
        StateDb::open_readonly(path, budget)
    };
    let db = match open_res {
        ReadOnlyStateOpen::Absent => {
            return empty_memory_context(
                MemoryValidationStatus::StoreAbsent,
                "Memory database absent; read-only lookup performed zero creation or mutation."
                    .to_string(),
                policy,
                BoundedMemoryLoadDiagnostics::default(),
                Vec::new(),
                store_key.to_string(),
                MemoryRevisionObservation::StoreAbsent,
            );
        }
        ReadOnlyStateOpen::Unavailable { reason, detail } => {
            let (status, note) = match reason {
                ReadOnlyUnavailableReason::WalModeDeferredToL5ReadOnlyUnavailable => (
                    MemoryValidationStatus::UnavailableWalDeferredToL5,
                    "Live WAL access deferred to L5; L4 read-only mode authorizes rollback mode [1, 1] only.".to_string(),
                ),
                ReadOnlyUnavailableReason::WalRecoveryRequiresWriter => (
                    MemoryValidationStatus::UnavailableWalRecoveryRequired,
                    "WAL recovery requires writer authority; read-only consumer refused WAL index recovery.".to_string(),
                ),
                ReadOnlyUnavailableReason::QueryWorkBudgetExceeded => (
                    MemoryValidationStatus::UnavailableQueryWorkBudgetExceeded,
                    "SQLite query work budget exceeded during read-only memory open.".to_string(),
                ),
                _ => (
                    MemoryValidationStatus::UnavailableReadOnlyError,
                    format!("Read-only memory open unavailable: {detail}"),
                ),
            };
            return empty_memory_context(
                status,
                detail,
                policy,
                BoundedMemoryLoadDiagnostics::default(),
                vec![note],
                store_key.to_string(),
                MemoryRevisionObservation::Unestablished,
            );
        }
        ReadOnlyStateOpen::Opened(db) => db,
    };

    let ro_budgets = policy.to_readonly_budgets();
    let loaded = match load_recall_candidate_shards_bounded_readonly_with_fingerprint(
        &db,
        store_key,
        candidate_files,
        policy.include_preferences,
        &ro_budgets,
    ) {
        Ok(l) => l,
        Err(BoundedReadOnlyLoadError::QueryWorkBudgetExceeded) => {
            return empty_memory_context(
                MemoryValidationStatus::UnavailableQueryWorkBudgetExceeded,
                "SQLite query work budget exceeded during bounded read-only memory load."
                    .to_string(),
                policy,
                BoundedMemoryLoadDiagnostics::default(),
                Vec::new(),
                store_key.to_string(),
                MemoryRevisionObservation::Unestablished,
            );
        }
        Err(e) => {
            return empty_memory_context(
                MemoryValidationStatus::UnavailableReadOnlyError,
                format!("Read-only memory load failed: {e}"),
                policy,
                BoundedMemoryLoadDiagnostics::default(),
                Vec::new(),
                store_key.to_string(),
                MemoryRevisionObservation::Unestablished,
            );
        }
    };

    let native_resolver = UnifiedSymbolResolver::new();
    let now_secs = ctx.now_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    });

    let mut source_cache: BTreeMap<String, CachedSourceResult> = BTreeMap::new();
    let mut ancestry_cache: BTreeMap<String, AncestryStatus> = BTreeMap::new();
    let mut files_read: usize = 0;
    let mut clean_bytes_read: usize = 0;
    let mut dirty_bytes_charged: usize = 0;
    let mut agg_bytes_read: usize = 0;
    let mut budget_rejections: usize = 0;
    let mut git_checks_run: usize = 0;
    let mut advisories = Vec::new();
    let mut any_truncated = loaded.diagnostics.truncated_by_budget_or_malformed;

    let admitted_cap = policy.max_admitted_shards;
    if loaded.shards.len() > admitted_cap {
        any_truncated = true;
    }

    for raw in loaded.shards.into_iter().take(admitted_cap) {
        let adv = validate_single_shard(
            raw,
            ctx,
            policy,
            &native_resolver,
            now_secs,
            &mut source_cache,
            &mut ancestry_cache,
            &mut files_read,
            &mut clean_bytes_read,
            &mut dirty_bytes_charged,
            &mut agg_bytes_read,
            &mut budget_rejections,
            &mut git_checks_run,
        );
        advisories.push(adv);
    }

    if budget_rejections > 0 {
        any_truncated = true;
    }

    let status = if any_truncated {
        MemoryValidationStatus::PartialBudgetOrRowSkipped
    } else if advisories.is_empty() {
        MemoryValidationStatus::EmptyCompleteWithinStoreKey
    } else {
        MemoryValidationStatus::Available
    };

    let status_reason = match status {
        MemoryValidationStatus::EmptyCompleteWithinStoreKey => {
            "Read-only rollback-mode lookup completed cleanly with zero matching active shards in store_key."
                .to_string()
        }
        MemoryValidationStatus::PartialBudgetOrRowSkipped => {
            "Read-only memory load encountered bounded row/byte/anchor/link caps, source-read limits, or malformed skipped rows."
                .to_string()
        }
        _ => match ctx.session_authority {
            SessionVerificationAuthority::VerifiedStage0Session => format!(
                "Read-only rollback-mode lookup validated {} shard(s) against Stage 0 session.",
                advisories.len()
            ),
            SessionVerificationAuthority::UnverifiedExternalEntrypoint => format!(
                "Read-only rollback-mode lookup evaluated {} shard(s) via unverified external entrypoint (no verified Stage 0 session authority).",
                advisories.len()
            ),
        },
    };

    let mut mem_ctx = L4MemoryContext {
        advisories,
        diagnostics: MemoryContextDiagnostics {
            status,
            status_reason,
            live_wal_deferred_to_l5: !policy.allow_coordinated_wal_reader,
            regime_b_activated: false,
            production_memory_availability_completed_by_l4: false,
            load_diagnostics: loaded.diagnostics,
            anchor_files_read: files_read,
            clean_anchor_source_bytes_read: clean_bytes_read,
            dirty_anchor_source_bytes_charged: dirty_bytes_charged,
            aggregate_anchor_source_bytes_read: agg_bytes_read,
            anchor_source_budget_rejections: budget_rejections,
            git_ancestry_checks_run: git_checks_run,
            truncated_by_dto_budget: false,
            dto_logical_bytes: 0,
            notes: Vec::new(),
            observed_store_key: store_key.to_string(),
            observed_memory_revision: loaded.observed_revision,
            observed_memory_state_fingerprint: loaded.observed_state_fingerprint,
        },
    };
    enforce_memory_cap(&mut mem_ctx, policy.max_memory_dto_bytes, "max_memory_dto_bytes")?;
    Ok(mem_ctx)
}

#[allow(clippy::too_many_arguments)]
fn validate_single_shard(
    raw: LoadedShardRaw,
    ctx: &MemorySessionView<'_>,
    policy: &MemoryPolicy,
    native_resolver: &UnifiedSymbolResolver,
    now_secs: f64,
    source_cache: &mut BTreeMap<String, CachedSourceResult>,
    ancestry_cache: &mut BTreeMap<String, AncestryStatus>,
    files_read: &mut usize,
    clean_bytes_read: &mut usize,
    dirty_bytes_charged: &mut usize,
    agg_bytes_read: &mut usize,
    budget_rejections: &mut usize,
    git_checks_run: &mut usize,
) -> ValidatedMemoryAdvisory {
    let authority = classify_l4_authority(
        &raw.trust_raw,
        &raw.shard.evidence_raw,
        &raw.evidence_meta_json,
    );
    let decay = compute_l4_conservative_decay(
        raw.shard.created_at,
        raw.shard.updated_at,
        now_secs,
        raw.shard.corroboration_count,
    );

    let is_verified_session =
        ctx.session_authority == SessionVerificationAuthority::VerifiedStage0Session;

    let resolver_authority = if ctx.external_resolver.is_some() {
        ResolverAuthority::ExternalUnverifiedResolver
    } else if is_verified_session {
        ResolverAuthority::VerifiedNativeUnifiedResolver
    } else {
        ResolverAuthority::NativeResolverUnverifiedSession
    };

    let mut reason_set: BTreeSet<MemoryReasonCode> = BTreeSet::new();
    let mut caveat_set: BTreeSet<String> = BTreeSet::new();
    reason_set.insert(MemoryReasonCode::FreeTextNotSemanticallyEvaluated);
    if !is_verified_session {
        reason_set.insert(MemoryReasonCode::UnverifiedExternalSessionAuthority);
    }

    if authority.malformed_metadata || raw.evidence_meta_parse_error {
        caveat_set.insert("MalformedOrUnverifiedMetadata".to_string());
        reason_set.insert(MemoryReasonCode::MalformedOrUnverifiedMetadata);
    }
    if authority.human_authority == HumanAuthorityStrength::CallerAssertedOwnerFlagOnly {
        reason_set.insert(MemoryReasonCode::CallerAssertedOwnerDowngraded);
    }
    if decay.corroboration_refresh_suspect {
        reason_set.insert(MemoryReasonCode::CorroborationRefreshSuspect);
    }
    if decay.below_threshold {
        reason_set.insert(MemoryReasonCode::BelowDecayPruneThreshold);
    }
    if !raw.conflict_partner_summaries.is_empty() {
        reason_set.insert(MemoryReasonCode::ConflictGroupPreserved);
    }
    if resolver_authority == ResolverAuthority::ExternalUnverifiedResolver {
        reason_set.insert(MemoryReasonCode::ExternalResolverDowngraded);
    }

    let (parsed_scope_opt, scope_malformed) = match ShardScope::parse_strict(&raw.scope_raw) {
        Ok(sc) => (Some(sc), false),
        Err(_) => {
            caveat_set.insert("MalformedOrUnverifiedMetadata".to_string());
            reason_set.insert(MemoryReasonCode::MalformedOrUnverifiedMetadata);
            (None, true)
        }
    };

    let (git_ancestry, ancestry_status_opt) = match parsed_scope_opt {
        Some(ShardScope::RevisionBound) => {
            let oid_opt = raw
                .shard
                .source_commit
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let status = match oid_opt {
                None => {
                    caveat_set.insert(
                        "RevisionBound shard missing source_commit; git ancestry unknown".to_string(),
                    );
                    AncestryStatus::Unknown
                }
                Some(oid) => {
                    if let Some(&cached) = ancestry_cache.get(oid) {
                        cached
                    } else if !policy.enable_git_ancestry_check {
                        caveat_set.insert(
                            "Git ancestry check disabled by MemoryPolicy; applicability uncertain"
                                .to_string(),
                        );
                        AncestryStatus::Unknown
                    } else if let Some(root) = ctx.worktree_root {
                        if *git_checks_run >= policy.max_git_ancestry_checks {
                            caveat_set.insert(
                                "Git ancestry check budget exhausted; applicability uncertain"
                                    .to_string(),
                            );
                            AncestryStatus::Unknown
                        } else {
                            *git_checks_run = git_checks_run.saturating_add(1);
                            let st = check_git_ancestry_bounded(
                                root,
                                oid,
                                "HEAD",
                                policy.git_subprocess_timeout_ms,
                                policy.max_git_stdout_bytes,
                            );
                            ancestry_cache.insert(oid.to_string(), st);
                            st
                        }
                    } else {
                        caveat_set.insert(
                            "No worktree_root available for git ancestry check; applicability uncertain"
                                .to_string(),
                        );
                        AncestryStatus::Unknown
                    }
                }
            };
            let loc_state = match status {
                AncestryStatus::Ancestor => LocateGitAncestryState::Ancestor,
                AncestryStatus::NonAncestor => {
                    reason_set.insert(MemoryReasonCode::RevisionNotAncestor);
                    caveat_set.insert(
                        "RevisionBound source_commit is not an ancestor of current HEAD"
                            .to_string(),
                    );
                    LocateGitAncestryState::NonAncestor
                }
                AncestryStatus::Unknown => {
                    reason_set.insert(MemoryReasonCode::GitAncestryCheckSkippedOrUnavailable);
                    LocateGitAncestryState::Unknown
                }
            };
            (loc_state, Some(status))
        }
        Some(ShardScope::Repository) => (LocateGitAncestryState::NotRequired, None),
        None => (LocateGitAncestryState::Unknown, None),
    };

    let mut validated_anchors = Vec::with_capacity(raw.shard.anchors.len());
    let mut any_drift = false;
    let mut any_budget_exceeded = false;
    let mut any_no_capture = false;
    let mut removed_count: usize = 0;
    let mut removed_in_session_count: usize = 0;
    let mut any_partial_removed = false;
    let mut any_structured_mismatch = false;
    let mut any_epoch_mismatch = false;
    let mut any_modified = false;
    let mut any_ambiguous = false;
    let mut any_unavailable = false;
    let mut matched_full_v2_count: usize = 0;

    for anc in &raw.shard.anchors {
        let anc_coherence: SessionCoherenceState;
        let mut anc_quality = AnchorVerificationQuality::VerificationUnavailable;
        let mut anc_state = AnchorState::VerificationUnavailable;

        let loaded_src = load_coherent_source_for_anchor(
            &anc.file_path,
            ctx,
            policy,
            source_cache,
            files_read,
            clean_bytes_read,
            dirty_bytes_charged,
            agg_bytes_read,
            budget_rejections,
        );

        let view_sym_present = check_structured_symbol_present_in_view(
            ctx.view,
            &anc.file_path,
            anc.symbol_name.as_deref(),
            anc.canonical_key.as_deref(),
        );

        match loaded_src {
            CachedSourceResult::NoCaptureAvailable(msg) => {
                any_no_capture = true;
                any_unavailable = true;
                anc_coherence = SessionCoherenceState::UnverifiedExternalSession;
                anc_state = AnchorState::VerificationUnavailable;
                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                caveat_set.insert(msg);
            }
            CachedSourceResult::DriftDetected(msg) => {
                any_drift = true;
                any_unavailable = true;
                anc_coherence = SessionCoherenceState::SessionDriftDetected;
                anc_state = AnchorState::VerificationUnavailable;
                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                reason_set.insert(MemoryReasonCode::Stage0CaptureDigestMismatch);
                caveat_set.insert(msg);
            }
            CachedSourceResult::RemovedInSession(msg) => {
                removed_count = removed_count.saturating_add(1);
                removed_in_session_count = removed_in_session_count.saturating_add(1);
                any_structured_mismatch = true;
                anc_coherence = SessionCoherenceState::RemovedInSession;
                anc_state = AnchorState::TargetRemoved;
                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                reason_set.insert(MemoryReasonCode::RemovedInSession);
                reason_set.insert(MemoryReasonCode::TargetRemoved);
                reason_set.insert(MemoryReasonCode::StructuredAnchorPresenceMismatch);
                caveat_set.insert(msg);
            }
            CachedSourceResult::BudgetExceeded(msg) => {
                any_budget_exceeded = true;
                any_unavailable = true;
                anc_coherence = SessionCoherenceState::SourceReadBudgetExceeded;
                anc_state = AnchorState::VerificationUnavailable;
                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                reason_set.insert(MemoryReasonCode::AnchorSourceReadBudgetExceeded);
                caveat_set.insert(msg);
            }
            CachedSourceResult::Coherent(source_bytes) => {
                anc_coherence = if is_verified_session {
                    SessionCoherenceState::CoherentWithStage0Capture
                } else {
                    SessionCoherenceState::CallerSuppliedDigestMatchedUnverified
                };

                if view_sym_present == Some(false) {
                    removed_count = removed_count.saturating_add(1);
                    any_structured_mismatch = true;
                    anc_state = AnchorState::TargetRemoved;
                    reason_set.insert(MemoryReasonCode::StructuredAnchorPresenceMismatch);
                    reason_set.insert(MemoryReasonCode::TargetRemoved);
                }

                if let Some(ext_resolver) = ctx.external_resolver {
                    let input = AnchorVerifyInput {
                        rel_path: &anc.file_path,
                        symbol_name: anc.symbol_name.as_deref(),
                        canonical_key: anc.canonical_key.as_deref(),
                        signature_hash: anc.signature_hash.as_deref(),
                        fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
                        fp_v2_ast: anc.fp_v2_ast.as_deref(),
                    };
                    let _ext_ver = ext_resolver.verify_anchor_bytes(&input, &source_bytes);
                    anc_quality = AnchorVerificationQuality::ExternalResolverUnverified;
                    if anc_state != AnchorState::TargetRemoved {
                        anc_state = AnchorState::VerificationUnavailable;
                    }
                    any_unavailable = true;
                } else if let Some(saved_v2) =
                    anc.fp_v2_ast.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    let parsed_saved = Fingerprint::parse_ast_v2(saved_v2);
                    let exp_lang =
                        UnifiedSymbolResolver::expected_ast_v2_lang_for_path(&anc.file_path);
                    let lang_ok = exp_lang.is_some_and(|exp| {
                        parsed_saved
                            .as_ref()
                            .is_some_and(|m| m.lang == exp)
                    });
                    let parser_compiled_for_lang = exp_lang.is_some_and(|exp| {
                        let probe = format!(
                            "ast-v2:{exp}:1:1:00000000000000000000000000000000"
                        );
                        native_resolver.is_ast_v2_compatible(&probe)
                    });
                    let metadata_ok = if parser_compiled_for_lang {
                        lang_ok && native_resolver.is_ast_v2_compatible(saved_v2)
                    } else {
                        lang_ok
                            && parsed_saved
                                .as_ref()
                                .is_some_and(|m| m.normalizer_ver == 1 && m.grammar_epoch == 1)
                    };

                    if !metadata_ok {
                        any_epoch_mismatch = true;
                        any_unavailable = true;
                        anc_state = AnchorState::VerificationUnavailable;
                        anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                        reason_set.insert(MemoryReasonCode::AstV2EpochOrNormalizerMismatch);
                    } else if anc_state != AnchorState::TargetRemoved {
                        let input = AnchorVerifyInput {
                            rel_path: &anc.file_path,
                            symbol_name: anc.symbol_name.as_deref(),
                            canonical_key: anc.canonical_key.as_deref(),
                            signature_hash: anc.signature_hash.as_deref(),
                            fp_v1_legacy: anc.fp_v1_legacy.as_deref(),
                            fp_v2_ast: Some(saved_v2),
                        };
                        let ver = native_resolver.verify_anchor_bytes(&input, &source_bytes);
                        match ver.state {
                            AnchorState::AnchorUnchanged => {
                                anc_state = AnchorState::AnchorUnchanged;
                                anc_quality = if is_verified_session {
                                    AnchorVerificationQuality::FullAstV2Verified
                                } else {
                                    AnchorVerificationQuality::UnverifiedExternalFullAstV2Match
                                };
                                matched_full_v2_count = matched_full_v2_count.saturating_add(1);
                                reason_set.insert(MemoryReasonCode::Full128BitAstV2Match);
                                reason_set
                                    .insert(MemoryReasonCode::AnchorStabilityDoesNotProveClaimTruth);
                            }
                            AnchorState::CodeModifiedSinceSaved => {
                                anc_state = AnchorState::CodeModifiedSinceSaved;
                                any_modified = true;
                                reason_set.insert(MemoryReasonCode::Full128BitAstV2Mismatch);
                                let sym_hint = anc
                                    .canonical_key
                                    .as_deref()
                                    .or(anc.symbol_name.as_deref());
                                let prefix64_matched = native_resolver
                                    .build_anchor_from_bytes(&anc.file_path, &source_bytes, sym_hint)
                                    .ok()
                                    .and_then(|spec| spec.fp_v2_ast)
                                    .and_then(|cur| Fingerprint::parse_ast_v2(&cur))
                                    .zip(parsed_saved.as_ref())
                                    .is_some_and(|(cur_meta, saved_meta)| {
                                        cur_meta.hash_hex.len() == 32
                                            && saved_meta.hash_hex.len() == 32
                                            && cur_meta.hash_hex[..16] == saved_meta.hash_hex[..16]
                                    });
                                anc_quality = if prefix64_matched {
                                    AnchorVerificationQuality::InsufficientPrefix64Only
                                } else {
                                    AnchorVerificationQuality::FullAstV2Mismatch
                                };
                            }
                            AnchorState::AmbiguousTarget => {
                                anc_state = AnchorState::AmbiguousTarget;
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                any_ambiguous = true;
                                reason_set.insert(MemoryReasonCode::AmbiguousAnchorTarget);
                            }
                            AnchorState::TargetRemoved => {
                                anc_state = AnchorState::TargetRemoved;
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                removed_count = removed_count.saturating_add(1);
                                any_structured_mismatch = true;
                                reason_set.insert(MemoryReasonCode::TargetRemoved);
                                reason_set
                                    .insert(MemoryReasonCode::StructuredAnchorPresenceMismatch);
                            }
                            AnchorState::PartialAnchorRemoved => {
                                anc_state = AnchorState::PartialAnchorRemoved;
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                any_partial_removed = true;
                                any_structured_mismatch = true;
                                reason_set
                                    .insert(MemoryReasonCode::StructuredAnchorPresenceMismatch);
                            }
                            other => {
                                anc_state = other;
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                any_unavailable = true;
                                // Check whether view carries a 64-bit CSR prefix; never promote prefix64 to full verification.
                                if let Some(ck) = anc.canonical_key.as_deref() {
                                    if let Some(node) = ctx.view.lookup_symbol(ck) {
                                        if matches!(
                                            ctx.view.node_ast_fp(node.id),
                                            NodeAstFp::Prefix64PreFilterOnly { .. }
                                        ) {
                                            anc_quality =
                                                AnchorVerificationQuality::InsufficientPrefix64Only;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(saved_v1) = anc
                    .fp_v1_legacy
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if anc_state != AnchorState::TargetRemoved {
                        let input = AnchorVerifyInput {
                            rel_path: &anc.file_path,
                            symbol_name: anc.symbol_name.as_deref(),
                            canonical_key: anc.canonical_key.as_deref(),
                            signature_hash: anc.signature_hash.as_deref(),
                            fp_v1_legacy: Some(saved_v1),
                            fp_v2_ast: None,
                        };
                        let ver = native_resolver.verify_anchor_bytes(&input, &source_bytes);
                        anc_state = ver.state;
                        match ver.state {
                            AnchorState::AnchorUnchanged => {
                                anc_quality = AnchorVerificationQuality::LegacyV1Only;
                            }
                            AnchorState::CodeModifiedSinceSaved => {
                                anc_quality = AnchorVerificationQuality::LegacyV1Only;
                                any_modified = true;
                            }
                            AnchorState::AmbiguousTarget => {
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                any_ambiguous = true;
                                reason_set.insert(MemoryReasonCode::AmbiguousAnchorTarget);
                            }
                            AnchorState::TargetRemoved => {
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                removed_count = removed_count.saturating_add(1);
                                any_structured_mismatch = true;
                                reason_set.insert(MemoryReasonCode::TargetRemoved);
                                reason_set
                                    .insert(MemoryReasonCode::StructuredAnchorPresenceMismatch);
                            }
                            AnchorState::PartialAnchorRemoved => {
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                any_partial_removed = true;
                                any_structured_mismatch = true;
                                reason_set
                                    .insert(MemoryReasonCode::StructuredAnchorPresenceMismatch);
                            }
                            AnchorState::VerificationUnavailable
                            | AnchorState::RelocationCandidate => {
                                anc_quality = AnchorVerificationQuality::VerificationUnavailable;
                                any_unavailable = true;
                            }
                        }
                    }
                } else {
                    any_unavailable = true;
                }
            }
        }

        validated_anchors.push(ValidatedAnchorRecord {
            anchor_id: anc.anchor_id.clone(),
            file_path: anc.file_path.clone(),
            symbol_name: anc.symbol_name.clone(),
            canonical_key: anc.canonical_key.clone(),
            signature_hash: anc.signature_hash.clone(),
            fp_v1_legacy: anc.fp_v1_legacy.clone(),
            fp_v2_ast: anc.fp_v2_ast.clone(),
            last_state_in_db: anc.last_state,
            verified_state: anc_state,
            session_coherence: anc_coherence,
            verification_quality: anc_quality,
        });
    }

    let all_anchors_full_v2_matched =
        !validated_anchors.is_empty() && matched_full_v2_count == validated_anchors.len();

    let (mut overall_quality, mut overall_state) = if let Some(first) = validated_anchors.first() {
        (first.verification_quality, first.verified_state)
    } else {
        (
            AnchorVerificationQuality::Unanchored,
            AnchorState::VerificationUnavailable,
        )
    };

    if validated_anchors.len() > 1 {
        if removed_count == validated_anchors.len() {
            overall_state = AnchorState::TargetRemoved;
        } else if removed_count > 0 || any_partial_removed || any_structured_mismatch {
            overall_state = AnchorState::PartialAnchorRemoved;
        } else if any_modified {
            overall_state = AnchorState::CodeModifiedSinceSaved;
        } else if any_ambiguous {
            overall_state = AnchorState::AmbiguousTarget;
        } else if any_unavailable {
            overall_state = AnchorState::VerificationUnavailable;
        } else {
            overall_state = AnchorState::AnchorUnchanged;
        }
        if !all_anchors_full_v2_matched {
            if resolver_authority == ResolverAuthority::ExternalUnverifiedResolver {
                overall_quality = AnchorVerificationQuality::ExternalResolverUnverified;
            } else if validated_anchors.iter().any(|a| {
                a.verification_quality == AnchorVerificationQuality::InsufficientPrefix64Only
            }) {
                overall_quality = AnchorVerificationQuality::InsufficientPrefix64Only;
            } else if validated_anchors
                .iter()
                .any(|a| a.verification_quality == AnchorVerificationQuality::FullAstV2Mismatch)
            {
                overall_quality = AnchorVerificationQuality::FullAstV2Mismatch;
            } else {
                overall_quality = AnchorVerificationQuality::VerificationUnavailable;
            }
        }
    }

    let overall_coherence = if any_drift {
        SessionCoherenceState::SessionDriftDetected
    } else if any_budget_exceeded {
        SessionCoherenceState::SourceReadBudgetExceeded
    } else if !validated_anchors.is_empty() && removed_in_session_count == validated_anchors.len() {
        SessionCoherenceState::RemovedInSession
    } else if !is_verified_session {
        if !any_no_capture
            && validated_anchors.iter().any(|a| {
                a.session_coherence == SessionCoherenceState::CallerSuppliedDigestMatchedUnverified
            })
        {
            SessionCoherenceState::CallerSuppliedDigestMatchedUnverified
        } else {
            SessionCoherenceState::UnverifiedExternalSession
        }
    } else {
        SessionCoherenceState::CoherentWithStage0Capture
    };

    let semantic_consistency = if any_structured_mismatch {
        SemanticConsistencyState::StructuredAnchorPresenceMismatch
    } else {
        SemanticConsistencyState::NotEvaluatedFreeText
    };

    let effective_anchor_state = if validated_anchors.is_empty() {
        AnchorState::AnchorUnchanged
    } else {
        overall_state
    };
    let applicability = match parsed_scope_opt {
        Some(sc) => evaluate_shard_applicability(sc, effective_anchor_state, ancestry_status_opt),
        None => ShardApplicability::Uncertain,
    };
    if applicability == ShardApplicability::NotApplicable {
        reason_set.insert(MemoryReasonCode::RevisionNotApplicable);
        caveat_set.insert(
            "RevisionBound shard is not applicable to current HEAD revision".to_string(),
        );
    }
    let revision_scope_caveat = parsed_scope_opt == Some(ShardScope::RevisionBound)
        && applicability != ShardApplicability::Applicable;

    let influence_state = if decay.below_threshold {
        MemoryInfluenceState::SuppressedStaleDecay
    } else if any_drift
        || any_epoch_mismatch
        || any_budget_exceeded
        || resolver_authority == ResolverAuthority::ExternalUnverifiedResolver
    {
        MemoryInfluenceState::UnavailableUnverified
    } else if any_structured_mismatch
        || any_modified
        || any_ambiguous
        || scope_malformed
        || revision_scope_caveat
        || authority.malformed_metadata
        || raw.evidence_meta_parse_error
    {
        MemoryInfluenceState::AdvisoryWithCaveat
    } else if is_verified_session
        && all_anchors_full_v2_matched
        && overall_coherence == SessionCoherenceState::CoherentWithStage0Capture
        && resolver_authority == ResolverAuthority::VerifiedNativeUnifiedResolver
        && overall_quality == AnchorVerificationQuality::FullAstV2Verified
        && authority.human_authority == HumanAuthorityStrength::None
        && applicability == ShardApplicability::Applicable
    {
        MemoryInfluenceState::AdmittedAdvisory
    } else {
        MemoryInfluenceState::AdvisoryCandidate
    };

    let anchor_display = validated_anchors
        .first()
        .map(|a| match &a.canonical_key {
            Some(ck) => ck.clone(),
            None => a.file_path.clone(),
        })
        .unwrap_or_default();

    ValidatedMemoryAdvisory {
        store_key: raw.shard.store_key,
        shard_id: raw.shard.id,
        kind_raw: raw.kind_raw,
        scope_raw: raw.scope_raw,
        trust_raw: raw.trust_raw,
        status_raw: raw.status_raw,
        source_commit: raw.shard.source_commit,
        recorded_branch: raw.shard.recorded_branch,
        statement: raw.shard.statement,
        evidence_raw: raw.shard.evidence_raw,
        evidence_meta_json: raw.evidence_meta_json,
        anchor_display,
        anchors: validated_anchors,
        links: raw.links,
        conflict_partners: raw.conflict_partner_summaries,
        validation: MemoryValidationVector {
            store_access: MemoryValidationStatus::Available,
            session_coherence: overall_coherence,
            resolver_authority,
            anchor_verification_quality: overall_quality,
            anchor_state: overall_state,
            applicability,
            git_ancestry,
            technical_evidence: authority.technical_evidence,
            human_authority: authority.human_authority,
            binding_authority_granted: false,
            semantic_consistency,
            decay,
            influence_state,
            may_override_graph: false,
            reason_codes: reason_set.into_iter().collect(),
            caveats: caveat_set.into_iter().collect(),
        },
    }
}

pub(crate) fn enforce_memory_cap(
    ctx: &mut L4MemoryContext,
    limit: usize,
    resource_name: &'static str,
) -> Result<(), MemoryBridgeError> {
    let mut trimmed = false;
    while memory_context_logical_bytes(ctx) > limit {
        // Drop whole trailing advisories rather than stripping conflict_partners, links, or anchors
        // from retained advisories so material conflict/trust qualifications remain intact (MEMORY-04C).
        if !ctx.advisories.is_empty() {
            ctx.advisories.pop();
            trimmed = true;
            continue;
        }
        if !ctx.diagnostics.notes.is_empty() {
            ctx.diagnostics.notes.pop();
            trimmed = true;
            continue;
        }
        let actual = memory_context_logical_bytes(ctx);
        return Err(MemoryBridgeError::BudgetExceeded {
            resource: resource_name,
            actual,
            limit,
        });
    }
    if trimmed {
        ctx.diagnostics.truncated_by_dto_budget = true;
        if ctx.diagnostics.status == MemoryValidationStatus::Available
            || ctx.diagnostics.status == MemoryValidationStatus::EmptyCompleteWithinStoreKey
        {
            ctx.diagnostics.status = MemoryValidationStatus::PartialBudgetOrRowSkipped;
        }
    }
    ctx.diagnostics.dto_logical_bytes = memory_context_logical_bytes(ctx);
    Ok(())
}
