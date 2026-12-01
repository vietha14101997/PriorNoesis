pub mod freshness;
pub mod harvest;

/// Default Stage-1/2/3 parameters preserved from JEV Suite v1.3.3.
pub const DEFAULT_TOP_FILES: usize = 6;
pub const DEFAULT_WIDE_LIMIT: usize = 40;
pub const DEFAULT_DEEP_LIMIT: usize = 10;
pub const DEFAULT_THRESHOLD: f64 = 0.32;
pub const ARTIFACT_TTL_SECONDS: u64 = 24 * 3600;

pub use freshness::{
    evaluate_freshness_and_open, evaluate_freshness_and_open_with_hook, FreshnessPolicy,
    FreshnessStateKind, GraphFreshnessState, HarvestProvenanceAuthority, HarvestProvenanceSummary,
    HarvestViewHandle, IncompatibleReason, MissingReason, OpenViewMode, SnapshotIdentity,
    Stage0ActiveView, Stage0Session, StaleReason, UnavailableReason, UnsupportedReason,
    HARD_MAX_OBSERVED_SOURCE_BYTES, HARD_MAX_OBSERVED_WORKTREE_FILES, HARD_MAX_REVALIDATION_RETRIES,
};
pub use harvest::{
    harvest_from_session, harvest_with_handle, CandidateSource, CommunityMetadata, HarvestBudgets,
    HarvestCandidate, HarvestChannel, HarvestDiagnostics, HarvestError, HarvestRequest,
    HarvestResult, LexicalScoreRecord, MatchedSymbol, ScoreComparability, SearchTermMode,
    DEFAULT_MAX_INTERMEDIATE_RETAINED_BYTES, DEFAULT_MAX_SCOPE_PREFIX_BYTES,
    DEFAULT_MAX_TOTAL_INPUT_BYTES, HARD_MAX_INPUT_ITEMS_PER_FIELD,
    HARD_MAX_INTERMEDIATE_RETAINED_BYTES, HARD_MAX_PER_CHANNEL_RAW_LIMIT, HARD_MAX_QUERY_BYTES,
    HARD_MAX_RESULT_DTO_BYTES, HARD_MAX_SCOPE_PREFIX_BYTES, HARD_MAX_SYMBOLS_PER_CANDIDATE,
    HARD_MAX_TOTAL_INPUT_BYTES, HARD_MAX_UNIQUE_FILES_CONSIDERED, HARD_MAX_WIDE_LIMIT,
};
