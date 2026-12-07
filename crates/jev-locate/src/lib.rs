pub mod freshness;
pub mod harvest;
pub mod impact;
pub mod judge;
pub mod l4;
pub mod memory_bridge;
pub mod rank;
pub mod shortlist;

/// Default Stage-1/2/3 parameters preserved from JEV Suite v1.3.3.
pub const DEFAULT_TOP_FILES: usize = 6;
pub const DEFAULT_WIDE_LIMIT: usize = 40;
pub const DEFAULT_DEEP_LIMIT: usize = 10;
pub const DEFAULT_THRESHOLD: f64 = 0.32;
pub const ARTIFACT_TTL_SECONDS: u64 = 24 * 3600;

pub use freshness::{
    build_captured_file_blake3_map, evaluate_freshness_and_open,
    evaluate_freshness_and_open_with_hook, FreshnessPolicy, FreshnessStateKind,
    GraphFreshnessState, HarvestProvenanceAuthority, HarvestProvenanceSummary, HarvestViewHandle,
    IncompatibleReason, LiveSessionIdentityValidator, MissingReason, OpenViewMode,
    SnapshotIdentity, SourceApplicabilitySnapshot, Stage0ActiveView, Stage0Session, StaleReason,
    UnavailableReason, UnsupportedReason, DEFAULT_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES,
    HARD_MAX_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES, HARD_MAX_OBSERVED_SOURCE_BYTES,
    HARD_MAX_OBSERVED_WORKTREE_FILES, HARD_MAX_REVALIDATION_RETRIES,
    MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES,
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
    build_metadata_only_decision_request, judge_unverified_synthetic, judge_verified,
    verify_active_sealed_locate_dispatch, JudgeError,
    JudgedResultDto, JudgmentConfig, JudgmentDiagnostics, JudgmentPolicy, JudgmentStatus,
    PreparedDecisionRequest, ProductionLocateJevAdapter, SealedLocateMetadataRequest,
    UnverifiedSyntheticJudged, VerifiedJudged, VerifiedLocateSessionAuthority,
    DEFAULT_MAX_CANDIDATE_META_BYTES, DEFAULT_MAX_JUDGE_CANDIDATES,
    DEFAULT_MAX_JUDGE_QUERY_BYTES, DEFAULT_MAX_JUDGE_REQUEST_BYTES, DEFAULT_MAX_JUDGE_STATE_BYTES,
    DEFAULT_MAX_JUDGE_SYMBOLS_PER_CAND, HARD_MAX_CANDIDATE_META_BYTES, HARD_MAX_JUDGE_CANDIDATES,
    HARD_MAX_JUDGE_MODEL_BYTES, HARD_MAX_JUDGE_QUERY_BYTES, HARD_MAX_JUDGE_REQUEST_BYTES,
    HARD_MAX_JUDGE_STATE_BYTES, HARD_MAX_JUDGE_SYMBOLS_PER_CAND,
    HARD_MAX_JUDGE_SYMBOL_FIELD_BYTES, HARD_MAX_JUDGE_VIEW_GEN_BYTES,
    HARD_MAX_RESPONSE_INSPECTED_BYTES, HARD_MAX_RESPONSE_JSON_DEPTH,
    HARD_MAX_RESPONSE_JSON_NODES,
};
pub use rank::{
    rank_unverified_synthetic, rank_verified, RankError, RankPolicy, RankTier, RankedCandidate,
    RankedResultDto, UnverifiedSyntheticRankCandidate, UnverifiedSyntheticRankInput,
    UnverifiedSyntheticRanked, VerifiedRanked,
};
pub use shortlist::{
    build_shortlist_unverified_synthetic, build_shortlist_verified,
    build_shortlist_verified_sealed, candidate_mandatory_bytes, locate_from_session,
    locate_unverified_external, locate_verified_from_session, shortlist_result_logical_bytes,
    LocateError, LocatePolicy, OmittedPartitionRecord, OmittedReason, ShortlistCandidate,
    ShortlistDiagnostics, ShortlistError, ShortlistExpansionReason, ShortlistPolicy,
    ShortlistResult, VerifiedShortlist, CANDIDATE_FIXED_OVERHEAD, DEFAULT_CONTEXT_BYTE_BUDGET,
    DEFAULT_MAX_SHORTLIST, DEFAULT_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE, DEFAULT_MIN_SHORTLIST,
    HARD_MAX_CONTEXT_BYTE_BUDGET, HARD_MAX_SHORTLIST, HARD_MAX_SYMBOLS_PER_SHORTLIST_CANDIDATE,
    MAX_TIE_GROUP_EXPANSION, MIN_CONTEXT_BYTE_BUDGET,
};
pub use impact::{
    analyze_impact_on_overlay, analyze_impact_on_view, historical_report_logical_bytes,
    impact_diagnostics_logical_bytes,
    impact_relation_logical_bytes, impact_result_logical_bytes, impact_seed_logical_bytes,
    HistoricalBaseImpactReport, HistoricalBaseLookupStatus, HistoricalBaseSeedRef,
    ImpactDiagnostics, ImpactDirection, ImpactError, ImpactPolicy, ImpactRelation,
    ImpactRelationProvenance, ImpactSeed, ImpactUnresolvedReason, L4ImpactResult,
    SeedUnresolvedSummary, DEFAULT_HISTORICAL_BASE_RELATIONS,
    DEFAULT_IMPACT_AGGREGATE_RAW_EDGE_RECORDS, DEFAULT_IMPACT_DTO_BYTES,
    DEFAULT_IMPACT_EDGES_PER_SEED_PER_DIRECTION, DEFAULT_IMPACT_INTERMEDIATE_BYTES,
    DEFAULT_IMPACT_RAW_EDGE_RECORDS_PER_CALL, DEFAULT_IMPACT_SEED_FILES,
    DEFAULT_IMPACT_SEED_NODES_PER_FILE, DEFAULT_PEER_METADATA_LOOKUPS,
    DEFAULT_TOTAL_IMPACT_RELATIONS, HARD_MAX_HISTORICAL_BASE_RELATIONS,
    HARD_MAX_IMPACT_AGGREGATE_RAW_EDGE_RECORDS, HARD_MAX_IMPACT_DTO_BYTES,
    HARD_MAX_IMPACT_EDGES_PER_SEED_PER_DIRECTION, HARD_MAX_IMPACT_INTERMEDIATE_BYTES,
    HARD_MAX_IMPACT_RAW_EDGE_RECORDS_PER_CALL, HARD_MAX_IMPACT_SEED_FILES,
    HARD_MAX_IMPACT_SEED_NODES_PER_FILE, HARD_MAX_PEER_METADATA_LOOKUPS,
    HARD_MAX_TOTAL_IMPACT_RELATIONS, IMPACT_RECURSIVE_TRAVERSAL_HOPS_MAX,
    MIN_HISTORICAL_BASE_RELATIONS, MIN_IMPACT_AGGREGATE_RAW_EDGE_RECORDS, MIN_IMPACT_DTO_BYTES,
    MIN_IMPACT_EDGES_PER_SEED_PER_DIRECTION, MIN_IMPACT_INTERMEDIATE_BYTES,
    MIN_IMPACT_RAW_EDGE_RECORDS_PER_CALL, MIN_IMPACT_SEED_FILES, MIN_IMPACT_SEED_NODES_PER_FILE,
    MIN_PEER_METADATA_LOOKUPS, MIN_TOTAL_IMPACT_RELATIONS,
};
pub use l4::{
    analyze_l4_unverified_external, analyze_l4_verified, check_locate_result_applicability,
    check_pre_clone_shortlist_budget, compute_l4_result_logical_bytes, compute_locate_result_id,
    L4Error, L4Policy, L4Request, L4ResourceAccounting, L4Result, LocateResultIdentityInputs,
    LocateResultOptionsBinding, StoredApplicabilityBinding, DEFAULT_TOTAL_L4_DTO_BYTES,
    HARD_MAX_TOTAL_L4_DTO_BYTES, L4_DOCUMENTED_LIMITATIONS, L4_ENVELOPE_FIXED_BYTES,
    LOCATE_RESULT_SCHEMA_VERSION, LOCATE_RESULT_TTL_SECS, MIN_TOTAL_L4_DTO_BYTES,
};
pub use memory_bridge::{
    memory_context_logical_bytes, memory_diagnostics_logical_bytes,
    validated_memory_advisory_logical_bytes, AnchorVerificationQuality, L4MemoryContext,
    LocateGitAncestryState, MemoryBridgeError, MemoryContextDiagnostics, MemoryInfluenceState,
    MemoryPolicy, MemoryReasonCode, MemoryValidationStatus, MemoryValidationVector,
    ResolverAuthority, SemanticConsistencyState, SessionCoherenceState, ValidatedAnchorRecord,
    ValidatedMemoryAdvisory,
};
