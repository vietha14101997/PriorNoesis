pub mod freshness;
pub mod harvest;
pub mod judge;
pub mod rank;
pub mod shortlist;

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
    evaluate_unverified_external_harvest, harvest_from_session, harvest_verified_from_session,
    harvest_verified_with_handle, harvest_with_handle, CandidateSource, ChannelCoverageRecord,
    ChannelExecutionState, CommunityMetadata, DocstringCoverageRecord, DocstringDiscoveryPolicy,
    DocstringEvidenceRecord, HarvestBudgets, HarvestCandidate, HarvestChannel, HarvestDiagnostics,
    HarvestError, HarvestL3Policy, HarvestRequest, HarvestResult, LexicalScoreRecord,
    MatchedSymbol, PartitionCoverageRecord, RetrievalCompleteness, RetrievalSummaryStatus,
    RetrievalVocabularyScope, ScoreComparability, SearchTermMode, VerifiedHarvest,
    DEFAULT_MAX_INTERMEDIATE_RETAINED_BYTES, DEFAULT_MAX_SCOPE_PREFIX_BYTES,
    DEFAULT_MAX_TOTAL_INPUT_BYTES, HARD_MAX_INPUT_ITEMS_PER_FIELD,
    HARD_MAX_INTERMEDIATE_RETAINED_BYTES, HARD_MAX_PER_CHANNEL_RAW_LIMIT, HARD_MAX_QUERY_BYTES,
    HARD_MAX_RESULT_DTO_BYTES, HARD_MAX_SCOPE_PREFIX_BYTES, HARD_MAX_SYMBOLS_PER_CANDIDATE,
    HARD_MAX_TOTAL_INPUT_BYTES, HARD_MAX_UNIQUE_FILES_CONSIDERED, HARD_MAX_WIDE_LIMIT,
};
pub use judge::{
    build_metadata_only_decision_request, judge_unverified_synthetic, judge_verified, JudgeError,
    JudgedResultDto, JudgmentConfig, JudgmentDiagnostics, JudgmentPolicy, JudgmentStatus,
    PreparedDecisionRequest, UnverifiedSyntheticJudged, VerifiedJudged,
    DEFAULT_MAX_CANDIDATE_META_BYTES, DEFAULT_MAX_JUDGE_CANDIDATES,
    DEFAULT_MAX_JUDGE_QUERY_BYTES, DEFAULT_MAX_JUDGE_REQUEST_BYTES,
    DEFAULT_MAX_JUDGE_STATE_BYTES, DEFAULT_MAX_JUDGE_SYMBOLS_PER_CAND,
    HARD_MAX_CANDIDATE_META_BYTES, HARD_MAX_JUDGE_CANDIDATES, HARD_MAX_JUDGE_MODEL_BYTES,
    HARD_MAX_JUDGE_QUERY_BYTES, HARD_MAX_JUDGE_REQUEST_BYTES, HARD_MAX_JUDGE_STATE_BYTES,
    HARD_MAX_JUDGE_SYMBOLS_PER_CAND, HARD_MAX_JUDGE_SYMBOL_FIELD_BYTES,
    HARD_MAX_JUDGE_VIEW_GEN_BYTES, HARD_MAX_RESPONSE_INSPECTED_BYTES, HARD_MAX_RESPONSE_JSON_DEPTH,
    HARD_MAX_RESPONSE_JSON_NODES,
};
pub use rank::{
    rank_unverified_synthetic, rank_verified, RankError, RankPolicy, RankTier, RankedCandidate,
    RankedResultDto, UnverifiedSyntheticRankCandidate, UnverifiedSyntheticRankInput,
    UnverifiedSyntheticRanked, VerifiedRanked,
};
pub use shortlist::{
    build_shortlist_unverified_synthetic, build_shortlist_verified, candidate_mandatory_bytes,
    locate_from_session, locate_unverified_external, LocateError, LocatePolicy,
    OmittedPartitionRecord, OmittedReason, ShortlistCandidate, ShortlistDiagnostics,
    ShortlistError, ShortlistExpansionReason, ShortlistPolicy, ShortlistResult,
    CANDIDATE_FIXED_OVERHEAD, DEFAULT_CONTEXT_BYTE_BUDGET, DEFAULT_MAX_SHORTLIST,
    DEFAULT_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE, DEFAULT_MIN_SHORTLIST,
    HARD_MAX_CONTEXT_BYTE_BUDGET, HARD_MAX_SHORTLIST, HARD_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE,
    MAX_TIE_GROUP_EXPANSION, MIN_CONTEXT_BYTE_BUDGET,
};
