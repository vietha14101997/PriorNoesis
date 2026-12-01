pub mod freshness;
pub mod harvest;

/// Default Stage-1/2/3 parameters preserved from JEV Suite v1.3.3.
pub const DEFAULT_TOP_FILES: usize = 6;
pub const DEFAULT_WIDE_LIMIT: usize = 40;
pub const DEFAULT_DEEP_LIMIT: usize = 10;
pub const DEFAULT_THRESHOLD: f64 = 0.32;
pub const ARTIFACT_TTL_SECONDS: u64 = 24 * 3600;

pub use freshness::{
    evaluate_freshness_and_open, FreshnessPolicy, FreshnessStateKind, GraphFreshnessState,
    HarvestProvenanceContext, IncompatibleReason, MissingReason, OpenViewMode,
    ProvenanceBindingError, SnapshotIdentity, Stage0ActiveView, Stage0Session, StaleReason,
    UnavailableReason, UnsupportedReason,
};
pub use harvest::{
    harvest_candidates, CandidateSource, CommunityMetadata, HarvestBudgets, HarvestCandidate,
    HarvestChannel, HarvestDiagnostics, HarvestError, HarvestRequest, HarvestResult,
    LexicalScoreRecord, MatchedSymbol, ScoreComparability, SearchTermMode,
};
