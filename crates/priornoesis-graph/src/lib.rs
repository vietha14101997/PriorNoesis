#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub mod ast_v2;
pub mod arena;
#[cfg(feature = "lang-bash")]
pub mod bash_ir;
#[cfg(feature = "lang-bash")]
pub mod bash_lang;
#[cfg(feature = "lang-c")]
pub mod c_ir;
#[cfg(feature = "lang-c")]
pub mod c_lang;
pub mod cc_preproc;
#[cfg(feature = "lang-cpp")]
pub mod cpp_ir;
#[cfg(feature = "lang-cpp")]
pub mod cpp_lang;
pub mod compact_ir;
pub mod csr;
pub mod delta_view;
pub mod dep_store;
#[cfg(feature = "lang-csharp")]
pub mod csharp_ir;
#[cfg(feature = "lang-csharp")]
pub mod csharp_lang;
#[cfg(feature = "lang-go")]
pub mod go_ir;
#[cfg(feature = "lang-go")]
pub mod go_lang;
pub mod ir;
pub mod ir_cache;
#[cfg(any(feature = "lang-rust", feature = "lang-python", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-java", feature = "lang-kotlin", feature = "lang-go", feature = "lang-bash", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp"))]
mod export_index;
#[cfg(feature = "lang-java")]
pub mod java_ir;
#[cfg(feature = "lang-java")]
pub mod java_lang;
#[cfg(feature = "lang-kotlin")]
pub mod kotlin_ir;
#[cfg(feature = "lang-kotlin")]
pub mod kotlin_lang;
pub mod lang_registry;
pub mod leiden;
pub mod mmap_view;
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
mod partition_driver;
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub mod publish;
pub mod resource;
#[cfg(feature = "lang-python")]
pub mod python;
#[cfg(feature = "lang-python")]
pub mod python_ir;
#[cfg(feature = "lang-rust")]
pub mod rust_ir;
#[cfg(feature = "lang-rust")]
pub mod rust_lang;
pub mod scanner;
#[cfg(feature = "lang-swift")]
pub mod swift_ir;
#[cfg(feature = "lang-swift")]
pub mod swift_lang;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub mod ts_js;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub mod ts_js_ir;
pub mod unified;
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub mod workspace_ir;

#[cfg(feature = "compact-test-support")]
pub use csr::compact_csr::compile_compact_store_to_csr_with_handoff_and_index_limits_for_test;
#[cfg(feature = "compact-test-support")]
pub use csr::compile_graph_ir_to_csr_with_communities_and_index_limits_for_test;
#[cfg(feature = "compact-test-support")]
pub use csr::serialize_framed_snapshot_to_seekable_writer_for_test;

#[cfg(any(test, feature = "compact-test-support"))]
pub use csr::{compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities};

pub use csr::{
    quantize_posting_score_q16,
    compact_csr::compile_compact_store_to_csr_with_handoff,
    serialize_framed_snapshot, tokenize_index_terms, truncate_utf8_max_bytes,
    validate_framed_snapshot, CompactEdge, CompactFileCapability, CsrBuildError, CsrGraphSnapshot,
    CsrHeaderMetadata, FileKind, FileRecord, IndexHeader, ManifestExpectation, NodeRecord,
    OwnedCsrView, SnapshotValidationError, CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER,
    JEVIDX_FORMAT_VERSION, JEVIDX_MAGIC, MAX_POSTING_SCORE_Q16, PREAMBLE_SIZE,
};
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub use delta_view::compile_dirty_overlay;
pub use delta_view::{
    compute_effective_generation_id_v2, compute_external_base_content_binding,
    compute_external_view_content_binding, BasePlusDeltaView, DeltaViewError, DeltaViewProvenance,
    DirtyChangeSet, DirtyFileChange, OverlayBudgets, TopologyCompleteness, BASE_TAG,
    DEFAULT_MAX_AGGREGATE_DELTA_SOURCE_BYTES, DEFAULT_MAX_DELTA_EDGES, DEFAULT_MAX_DELTA_NODES,
    DEFAULT_MAX_DELTA_POSTINGS, DEFAULT_MAX_DELTA_STRING_ARENA_BYTES, DEFAULT_MAX_DIRTY_OPS,
    DEFAULT_MAX_MANIFEST_BYTES_SINGLE, DEFAULT_MAX_OVERLAY_FILES, DEFAULT_MAX_SINGLE_FILE_BYTES,
    DEFAULT_MAX_TOTAL_MANIFEST_BYTES, DELTA_TAG, HARD_MAX_AGGREGATE_DELTA_SOURCE_BYTES,
    HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY, HARD_MAX_DELTA_EDGES, HARD_MAX_DELTA_NODES,
    HARD_MAX_DELTA_POSTINGS, HARD_MAX_DELTA_STRING_ARENA_BYTES, HARD_MAX_DIRTY_OPS,
    HARD_MAX_OVERLAY_FILES, HARD_MAX_SINGLE_FILE_BYTES, HARD_MAX_SINGLE_MANIFEST_BYTES,
    HARD_MAX_TOTAL_MANIFEST_BYTES, ID_PAYLOAD_MASK,
};
pub use priornoesis_symbol::NodeId;
pub use ir_cache::{
    CacheLoadOutcome, CachePolicy, CacheWriteStatus, IrCache, IrCacheCompatKey, IrCacheError,
    PublishCacheStats, IR_CODEC_VERSION,
};
pub use lang_registry::{
    all_registered_languages, compiled_grammars_mask, descriptor_for,
    enabled_implemented_langs_mask, implemented_grammar_epochs, verify_compiled_grammar_abi,
    LanguageDescriptor, LanguageId, LanguageSupportStatus, LanguageTier,
};
pub use leiden::{
    decide_or_recompute_compact, decide_or_recompute_compact_with_projection,
    detect_communities_compact, detect_communities_compact_with_projection,
    project_compact_graph,
    CommunityAssignment, CommunityCacheState, CommunityDecision, CommunityPolicy,
    CompactCommunityAssignment, CompactCommunityDecision, CompactLeidenError,
    CompactLeidenHandoff, CompactLeidenProjection, FlatAdj, LeidenConfig, LeidenError,
    LeidenGraph, W_SEM, W_STRUCT,
};
pub use mmap_view::{GraphOpenError, MmapCsrView, MAX_READER_GC_RETRIES};
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub use publish::{GraphPublisher, PublishError, PublishOptions, PublishOutcome, PublishResult};

#[cfg(feature = "lang-bash")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use bash_ir::BashGraphBuilder;
#[cfg(feature = "lang-c")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use c_ir::CGraphBuilder;
#[cfg(feature = "lang-cpp")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use cpp_ir::CppGraphBuilder;
#[cfg(feature = "lang-csharp")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use csharp_ir::CSharpGraphBuilder;
#[cfg(feature = "lang-go")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use go_ir::GoGraphBuilder;
#[cfg(feature = "lang-java")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use java_ir::JavaGraphBuilder;
#[cfg(feature = "lang-kotlin")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use kotlin_ir::KotlinGraphBuilder;
#[cfg(feature = "lang-swift")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use swift_ir::SwiftGraphBuilder;
#[cfg(feature = "lang-swift")]
pub use scanner::SwiftPhysicalInventory;
#[cfg(any(test, feature = "compact-test-support"))]
pub use ir::{GraphIr, IrEdge, IrNode};
pub use ir::{
    EdgeProvenance, EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary,
    IncrementalUpdateReport, InvalidationReason, IrIdentityStability, IrInvariantError,
    IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
#[cfg(feature = "lang-python")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use python_ir::PythonGraphBuilder;
#[cfg(feature = "lang-rust")]
#[cfg(any(test, feature = "compact-test-support"))]
pub use rust_ir::RustGraphBuilder;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
#[cfg(any(test, feature = "compact-test-support"))]
pub use ts_js_ir::TsJsGraphBuilder;
pub use unified::UnifiedSymbolResolver;
pub use scanner::{
    compute_dirty_sig_v2_from_inputs, compute_dirty_sig_v2_with_borrowed_inputs,
    scan_workspace_worktree_digest_only_with_limits, scan_workspace_worktree_with_limits,
    ScanLimits, SnapshotScanError, WorktreeSigV2BorrowedInputs, WorktreeSigV2Inputs,
};
#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
#[cfg(any(test, feature = "compact-test-support"))]
pub use workspace_ir::WorkspaceGraphBuilder;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Ephemeral integer file address inside one CSR graph generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileId(pub u32);

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
#[rkyv(derive(Clone, Copy))]
#[repr(u8)]
pub enum RelationKind {
    Calls = 0,
    ImportsFrom = 1,
    Inherits = 2,
    References = 3,
    IndirectCall = 4,
    RationaleFor = 5,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
#[rkyv(derive(Clone, Copy))]
#[repr(u8)]
pub enum Confidence {
    Extracted = 0,
    Inferred = 1,
}

/// Per-file analysis capability metadata returned in Locate outputs (ADR-008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCapability {
    pub language: String,
    pub analysis_tier: u8,
    pub parse_status: String,
    pub symbol_resolution: String,
    pub call_graph: String,
    pub unresolved_references: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNodeRef {
    pub id: NodeId,
    pub file_id: FileId,
    pub canonical_key: String,
    pub name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdgeRef {
    pub src: NodeId,
    pub dst: NodeId,
    pub relation: RelationKind,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub node_id: NodeId,
    pub score: f32,
}

/// Capability support indicator distinguishing supported features from unsupported/unavailable ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySupport {
    Supported,
    Unsupported,
}

/// Implementation and snapshot capability summary for a [`GraphIndexView`] (Option C1).
///
/// Separates view/format structural capabilities (`node_by_id`, `file_enumeration`,
/// `short_name_lookup`, `prefix_lookup`, `ast_fp_prefilter`, `unresolved_items`) from
/// snapshot-populated data availability (`communities`, `source_revision`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GraphViewCapabilities {
    pub node_by_id: CapabilitySupport,
    pub file_enumeration: CapabilitySupport,
    pub short_name_lookup: CapabilitySupport,
    pub prefix_lookup: CapabilitySupport,
    pub ast_fp_prefilter: CapabilitySupport,
    pub unresolved_items: CapabilitySupport,
    /// `Supported` when the underlying snapshot populated community assignments;
    /// `Unsupported` when no community assignment was embedded (`community_names()` empty;
    /// legacy `node_community_id`/`file_community_id` still return `Some(0)` for valid IDs/paths).
    pub communities: CapabilitySupport,
    /// `Supported` when a git revision OID was embedded in the snapshot header; `Unsupported` otherwise.
    pub source_revision: CapabilitySupport,
}

/// Honest provenance wrapper around CSR `NodeRecord.ast_fp` (ADR-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NodeAstFp {
    /// 64-bit prefix of `ast-v2` BLAKE3-128 for CSR fast pre-filter only (ADR-003).
    /// `lang`, `normalizer_ver`, `grammar_epoch`, and low 64 bits are not persisted in JEVIDX v2.
    Prefix64PreFilterOnly { prefix: [u8; 8] },
    /// Synthetic `<module>` node (`is_file_node == true`); invariant enforces `[0; 8]`.
    NotApplicableModuleNode,
    /// Zeroed `[0; 8]` on a symbol node (`has_parse_error`, absent/invalid `ast_v2_fp`, or all-zero prefix).
    /// JEVIDX v2 does not record per-node suppression cause separately from `[0; 8]`.
    AbsentOrSuppressed,
    /// Requested `NodeId` is out of bounds for this snapshot.
    NodeNotFound,
    /// View implementation does not expose CSR `ast_fp` metadata.
    UnsupportedByView,
}

/// Explicit reason why structured per-file unresolved items are unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnresolvedItemsUnavailableReason {
    /// Snapshot format does not persist structured `UnresolvedReference` records (e.g. JEVIDX v2).
    NotPersistedInSnapshotFormat { format_version: u32 },
    /// Requested path is not present in the indexed snapshot file table.
    FileNotIndexed,
    /// View implementation does not support structured unresolved item retrieval.
    UnsupportedByView,
}

/// Capability-honest result of querying structured unresolved references for a file.
///
/// Under JEVIDX v2 (Option C1), indexed files always return `Unavailable` with
/// `known_count: Some(cap.unresolved_references)` and `NotPersistedInSnapshotFormat { format_version: 2 }`
/// — never `Available { items: [] }`, even when `known_count == Some(0)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FileUnresolvedItems {
    Available { items: Vec<UnresolvedReference> },
    Unavailable {
        known_count: Option<u32>,
        #[serde(flatten)]
        reason: UnresolvedItemsUnavailableReason,
    },
}

pub const HARD_MAX_PARTITION_TOTAL_LIMIT: usize = 1_024;
pub const HARD_MAX_PARTITION_RAW_FETCH: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LexicalPartition {
    Delta,
    Base,
    UnverifiedExternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionedSearchQuota {
    pub total_limit: usize,
    pub min_delta_quota: usize,
    pub min_base_quota: usize,
    pub per_partition_raw_limit: usize,
    pub max_corpus_files_scanned: usize,
}

impl Default for PartitionedSearchQuota {
    fn default() -> Self {
        Self {
            total_limit: 40,
            min_delta_quota: 10,
            min_base_quota: 10,
            per_partition_raw_limit: 256,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        }
    }
}

impl PartitionedSearchQuota {
    /// Validate quota bounds and floors with checked arithmetic before any index work.
    pub fn validate(&self) -> Result<(), PartitionedSearchError> {
        if self.total_limit > HARD_MAX_PARTITION_TOTAL_LIMIT {
            return Err(PartitionedSearchError::BudgetExceeded {
                resource: "total_limit",
                actual: self.total_limit,
                limit: HARD_MAX_PARTITION_TOTAL_LIMIT,
            });
        }
        if self.per_partition_raw_limit > HARD_MAX_PARTITION_RAW_FETCH {
            return Err(PartitionedSearchError::BudgetExceeded {
                resource: "per_partition_raw_limit",
                actual: self.per_partition_raw_limit,
                limit: HARD_MAX_PARTITION_RAW_FETCH,
            });
        }
        if self.max_corpus_files_scanned > HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY {
            return Err(PartitionedSearchError::BudgetExceeded {
                resource: "max_corpus_files_scanned",
                actual: self.max_corpus_files_scanned,
                limit: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
            });
        }
        let floor_sum = self
            .min_delta_quota
            .checked_add(self.min_base_quota)
            .ok_or(PartitionedSearchError::QuotaOverflow)?;
        if floor_sum > self.total_limit {
            return Err(PartitionedSearchError::FloorsExceedTotalLimit {
                min_delta: self.min_delta_quota,
                min_base: self.min_base_quota,
                total_limit: self.total_limit,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartitionHit {
    pub node_id: NodeId,
    pub file_id: Option<FileId>,
    pub rel_path: String,
    pub score: f32,
    pub partition: LexicalPartition,
    pub partition_local_rank: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionCoverage {
    pub partition: LexicalPartition,
    pub executed: bool,
    pub floor_requested: usize,
    pub floor_satisfied: usize,
    pub allocated_slots: usize,
    pub raw_eligible_returned: usize,
    pub exact_eligible_total: Option<usize>,
    pub fetch_limit: usize,
    pub proven_truncated_at_fetch: bool,
    pub hit_cap_possibly_saturated: bool,
    pub raw_fetch_limit_zero: bool,
    pub floor_limited_by_raw_fetch: bool,
    pub scope_filter_applied_post_fetch: bool,
}

impl PartitionCoverage {
    pub(crate) fn unexecuted(partition: LexicalPartition, floor_requested: usize) -> Self {
        Self {
            partition,
            executed: false,
            floor_requested,
            floor_satisfied: 0,
            allocated_slots: 0,
            raw_eligible_returned: 0,
            exact_eligible_total: Some(0),
            fetch_limit: 0,
            proven_truncated_at_fetch: false,
            hit_cap_possibly_saturated: false,
            raw_fetch_limit_zero: false,
            floor_limited_by_raw_fetch: false,
            scope_filter_applied_post_fetch: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartitionedSearchResult {
    pub hits: Vec<PartitionHit>,
    pub delta_coverage: PartitionCoverage,
    pub base_coverage: PartitionCoverage,
    pub external_coverage: Option<PartitionCoverage>,
    pub unverified_external: bool,
    pub upstream_truncated: bool,
    pub upstream_saturated_or_truncated: bool,
    pub scope_filter_applied_post_fetch: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PartitionedSearchError {
    #[error("partitioned search budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error("partitioned search quota floor addition overflowed usize")]
    QuotaOverflow,
    #[error("partitioned search floors min_delta ({min_delta}) + min_base ({min_base}) exceed total_limit ({total_limit})")]
    FloorsExceedTotalLimit {
        min_delta: usize,
        min_base: usize,
        total_limit: usize,
    },
    #[error("corpus file count {file_count} in partition {partition:?} exceeds max_corpus_files_scanned ({limit})")]
    CorpusBoundExceeded {
        partition: LexicalPartition,
        file_count: usize,
        limit: usize,
    },
    #[error("invalid lexical score (bits=0x{bits:08x}) on '{rel_path}' in partition {partition:?}")]
    InvalidLexicalScore {
        partition: LexicalPartition,
        rel_path: String,
        bits: u32,
    },
}

pub const DEFAULT_MAX_DOCSTRING_QUERY_TERMS: usize = 64;
pub const HARD_MAX_DOCSTRING_QUERY_TERMS: usize = 128;
pub const DEFAULT_MAX_DOCSTRING_QUERY_BYTES: usize = 4_096;
pub const HARD_MAX_DOCSTRING_QUERY_BYTES: usize = 16_384;
pub const HARD_MAX_DOCSTRING_SCOPE_PREFIX_BYTES: usize = 4_096;
pub const DEFAULT_MAX_DOCSTRING_NODES_INSPECTED: usize = 65_536;
pub const HARD_MAX_DOCSTRING_NODES_INSPECTED: usize = 262_144;
pub const DEFAULT_MAX_DOCSTRING_BYTES_INSPECTED: usize = 8_388_608;
pub const HARD_MAX_DOCSTRING_BYTES_INSPECTED: usize = 33_554_432;
pub const DEFAULT_MAX_DOCSTRING_BYTES_PER_NODE: usize = 8_192;
pub const HARD_MAX_DOCSTRING_BYTES_PER_NODE: usize = u16::MAX as usize;
pub const DEFAULT_MAX_DOCSTRING_TOKENS_PER_NODE: usize = 1_024;
pub const HARD_MAX_DOCSTRING_TOKENS_PER_NODE: usize = 4_096;
pub const DEFAULT_MAX_DOCSTRING_RAW_MATCHES: usize = 256;
pub const HARD_MAX_DOCSTRING_RAW_MATCHES: usize = 1_024;
pub const DEFAULT_MAX_DOCSTRING_FILE_CANDIDATES: usize = 64;
pub const HARD_MAX_DOCSTRING_FILE_CANDIDATES: usize = 256;
pub const DEFAULT_MAX_DOCSTRING_INTERMEDIATE_BYTES: usize = 524_288;
pub const HARD_MAX_DOCSTRING_INTERMEDIATE_BYTES: usize = 2_097_152;
pub const DEFAULT_MAX_DOCSTRING_SYMBOLS_PER_FILE: usize = 4;
pub const HARD_MAX_DOCSTRING_SYMBOLS_PER_FILE: usize = 16;
pub const DEFAULT_MAX_DOCSTRING_RETURNED_BYTES: usize = 262_144;
pub const HARD_MAX_DOCSTRING_RETURNED_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocstringPartition {
    Delta,
    Base,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocstringScanStatus {
    NotRequested,
    DisabledByPolicy,
    CompleteScan,
    PossiblySaturated,
    BudgetLimited,
    UnsupportedCapability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocstringLimitHit {
    MaxNodesInspected,
    MaxDocstringBytesInspected,
    MaxBytesPerNodeDocstring,
    MaxTokensPerNodeDocstring,
    MaxRawMatches,
    MaxFileCandidates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocstringSearchLimits {
    pub max_query_terms: usize,
    pub max_total_query_term_bytes: usize,
    pub max_nodes_inspected: usize,
    pub max_docstring_bytes_inspected: usize,
    pub max_bytes_per_node_docstring: usize,
    pub max_tokens_per_node_docstring: usize,
    pub max_raw_matches: usize,
    pub max_file_candidates: usize,
    pub max_intermediate_retained_bytes: usize,
    pub max_matched_symbols_per_file: usize,
    pub max_returned_evidence_bytes: usize,
}

impl Default for DocstringSearchLimits {
    fn default() -> Self {
        Self {
            max_query_terms: DEFAULT_MAX_DOCSTRING_QUERY_TERMS,
            max_total_query_term_bytes: DEFAULT_MAX_DOCSTRING_QUERY_BYTES,
            max_nodes_inspected: DEFAULT_MAX_DOCSTRING_NODES_INSPECTED,
            max_docstring_bytes_inspected: DEFAULT_MAX_DOCSTRING_BYTES_INSPECTED,
            max_bytes_per_node_docstring: DEFAULT_MAX_DOCSTRING_BYTES_PER_NODE,
            max_tokens_per_node_docstring: DEFAULT_MAX_DOCSTRING_TOKENS_PER_NODE,
            max_raw_matches: DEFAULT_MAX_DOCSTRING_RAW_MATCHES,
            max_file_candidates: DEFAULT_MAX_DOCSTRING_FILE_CANDIDATES,
            max_intermediate_retained_bytes: DEFAULT_MAX_DOCSTRING_INTERMEDIATE_BYTES,
            max_matched_symbols_per_file: DEFAULT_MAX_DOCSTRING_SYMBOLS_PER_FILE,
            max_returned_evidence_bytes: DEFAULT_MAX_DOCSTRING_RETURNED_BYTES,
        }
    }
}

impl DocstringSearchLimits {
    /// Enforce non-bypassable hard upper ceilings for stored-docstring scanning.
    pub fn validate(&self) -> Result<(), DocstringSearchError> {
        let checks = [
            ("max_query_terms", self.max_query_terms, HARD_MAX_DOCSTRING_QUERY_TERMS),
            (
                "max_total_query_term_bytes",
                self.max_total_query_term_bytes,
                HARD_MAX_DOCSTRING_QUERY_BYTES,
            ),
            (
                "max_nodes_inspected",
                self.max_nodes_inspected,
                HARD_MAX_DOCSTRING_NODES_INSPECTED,
            ),
            (
                "max_docstring_bytes_inspected",
                self.max_docstring_bytes_inspected,
                HARD_MAX_DOCSTRING_BYTES_INSPECTED,
            ),
            (
                "max_bytes_per_node_docstring",
                self.max_bytes_per_node_docstring,
                HARD_MAX_DOCSTRING_BYTES_PER_NODE,
            ),
            (
                "max_tokens_per_node_docstring",
                self.max_tokens_per_node_docstring,
                HARD_MAX_DOCSTRING_TOKENS_PER_NODE,
            ),
            ("max_raw_matches", self.max_raw_matches, HARD_MAX_DOCSTRING_RAW_MATCHES),
            (
                "max_file_candidates",
                self.max_file_candidates,
                HARD_MAX_DOCSTRING_FILE_CANDIDATES,
            ),
            (
                "max_intermediate_retained_bytes",
                self.max_intermediate_retained_bytes,
                HARD_MAX_DOCSTRING_INTERMEDIATE_BYTES,
            ),
            (
                "max_matched_symbols_per_file",
                self.max_matched_symbols_per_file,
                HARD_MAX_DOCSTRING_SYMBOLS_PER_FILE,
            ),
            (
                "max_returned_evidence_bytes",
                self.max_returned_evidence_bytes,
                HARD_MAX_DOCSTRING_RETURNED_BYTES,
            ),
        ];
        for (resource, actual, limit) in checks {
            if actual > limit {
                return Err(DocstringSearchError::BudgetExceeded {
                    resource,
                    actual,
                    limit,
                });
            }
        }
        Ok(())
    }

    /// Enforce query-term count, byte sum, and scope prefix limits strictly BEFORE allocating sets.
    pub fn validate_query_inputs(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
    ) -> Result<(), DocstringSearchError> {
        if terms.len() > self.max_query_terms {
            return Err(DocstringSearchError::BudgetExceeded {
                resource: "max_query_terms",
                actual: terms.len(),
                limit: self.max_query_terms,
            });
        }
        let mut total_bytes: usize = 0;
        for t in terms {
            total_bytes = total_bytes.saturating_add(t.len());
            if total_bytes > self.max_total_query_term_bytes {
                return Err(DocstringSearchError::BudgetExceeded {
                    resource: "max_total_query_term_bytes",
                    actual: total_bytes,
                    limit: self.max_total_query_term_bytes,
                });
            }
        }
        if let Some(sp) = scope_prefix {
            if sp.len() > HARD_MAX_DOCSTRING_SCOPE_PREFIX_BYTES {
                return Err(DocstringSearchError::BudgetExceeded {
                    resource: "scope_prefix_bytes",
                    actual: sp.len(),
                    limit: HARD_MAX_DOCSTRING_SCOPE_PREFIX_BYTES,
                });
            }
        }
        Ok(())
    }
}

pub(crate) fn normalize_docstring_query_terms(
    terms: &[String],
    scope_prefix: Option<&str>,
    limits: &DocstringSearchLimits,
) -> Result<BTreeSet<String>, DocstringSearchError> {
    limits.validate()?;
    limits.validate_query_inputs(terms, scope_prefix)?;
    let mut set = BTreeSet::new();
    for t in terms {
        let trimmed = t.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_ascii_lowercase());
            if set.len() > limits.max_query_terms {
                return Err(DocstringSearchError::BudgetExceeded {
                    resource: "max_query_terms",
                    actual: set.len(),
                    limit: limits.max_query_terms,
                });
            }
        }
    }
    Ok(set)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocstringMatchedSymbol {
    pub node_id: NodeId,
    pub canonical_key: String,
    pub name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocstringSearchHit {
    pub file_id: FileId,
    pub rel_path: String,
    pub partition: DocstringPartition,
    pub matched_term_count: usize,
    pub matched_node_count: usize,
    pub matched_terms: Vec<String>,
    pub matched_symbols: Vec<DocstringMatchedSymbol>,
}

/// Logical UTF-8 payload byte charge for one `DocstringSearchHit`.
pub fn docstring_hit_estimated_bytes(hit: &DocstringSearchHit) -> usize {
    let term_bytes: usize = hit.matched_terms.iter().map(|t| 16 + t.len()).sum();
    let sym_bytes: usize = hit
        .matched_symbols
        .iter()
        .map(|s| 48 + s.canonical_key.len() + s.name.len() + s.kind.len())
        .sum();
    96 + hit.rel_path.len() + term_bytes + sym_bytes
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocstringSearchResult {
    pub capability_support: CapabilitySupport,
    pub status: DocstringScanStatus,
    pub hits: Vec<DocstringSearchHit>,
    pub limit_hit: Option<DocstringLimitHit>,
    pub nodes_inspected: usize,
    pub non_empty_docstrings_inspected: usize,
    pub docstring_bytes_inspected: usize,
    pub per_node_truncations: usize,
    pub raw_matches_observed: usize,
    pub matching_files_observed: usize,
    pub truncated_file_candidates: usize,
    pub estimated_returned_bytes: usize,
}

impl DocstringSearchResult {
    pub fn unsupported() -> Self {
        Self {
            capability_support: CapabilitySupport::Unsupported,
            status: DocstringScanStatus::UnsupportedCapability,
            hits: Vec::new(),
            limit_hit: None,
            nodes_inspected: 0,
            non_empty_docstrings_inspected: 0,
            docstring_bytes_inspected: 0,
            per_node_truncations: 0,
            raw_matches_observed: 0,
            matching_files_observed: 0,
            truncated_file_candidates: 0,
            estimated_returned_bytes: 0,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DocstringSearchError {
    #[error("docstring search budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
}

pub(crate) type ScopedSearchHitItem = (SearchHit, Option<FileId>, String);

pub(crate) struct TwoWayPartitionAllocInput<'a> {
    pub(crate) d_cand: Vec<ScopedSearchHitItem>,
    pub(crate) b_cand: Vec<ScopedSearchHitItem>,
    pub(crate) d_eligible_total: Option<usize>,
    pub(crate) b_eligible_total: Option<usize>,
    pub(crate) d_executed: bool,
    pub(crate) b_executed: bool,
    pub(crate) scope_post_fetch: bool,
    pub(crate) quota: &'a PartitionedSearchQuota,
    pub(crate) eff_fetch: usize,
    pub(crate) terms_empty: bool,
}

/// Shared 2-way quota allocation & Delta-first borrowing algorithm (`ER-L3-02`).
pub(crate) fn allocate_two_way_partition_hits(
    input: TwoWayPartitionAllocInput<'_>,
) -> Result<PartitionedSearchResult, PartitionedSearchError> {
    let TwoWayPartitionAllocInput {
        d_cand,
        b_cand,
        d_eligible_total,
        b_eligible_total,
        d_executed,
        b_executed,
        scope_post_fetch,
        quota,
        eff_fetch,
        terms_empty,
    } = input;
    for (h, _, rp) in &d_cand {
        if !h.score.is_finite() || h.score < 0.0 {
            return Err(PartitionedSearchError::InvalidLexicalScore {
                partition: LexicalPartition::Delta,
                rel_path: rp.clone(),
                bits: h.score.to_bits(),
            });
        }
    }
    for (h, _, rp) in &b_cand {
        if !h.score.is_finite() || h.score < 0.0 {
            return Err(PartitionedSearchError::InvalidLexicalScore {
                partition: LexicalPartition::Base,
                rel_path: rp.clone(),
                bits: h.score.to_bits(),
            });
        }
    }

    let n_d = d_cand.len();
    let n_b = b_cand.len();
    let floor_d_cap = quota.min_delta_quota.min(eff_fetch);
    let floor_b_cap = quota.min_base_quota.min(eff_fetch);
    let d_floor = n_d.min(floor_d_cap);
    let b_floor = n_b.min(floor_b_cap);
    let rem = quota.total_limit.saturating_sub(d_floor + b_floor);
    let d_extra = (n_d.saturating_sub(d_floor)).min(rem);
    let rem_after_d = rem.saturating_sub(d_extra);
    let b_extra = (n_b.saturating_sub(b_floor)).min(rem_after_d);
    let d_take = d_floor + d_extra;
    let b_take = b_floor + b_extra;

    let mut hits = Vec::with_capacity(d_take + b_take);
    for (idx, (h, fid, rp)) in d_cand.into_iter().take(d_take).enumerate() {
        hits.push(PartitionHit {
            node_id: h.node_id,
            file_id: fid,
            rel_path: rp,
            score: h.score,
            partition: LexicalPartition::Delta,
            partition_local_rank: idx + 1,
        });
    }
    for (idx, (h, fid, rp)) in b_cand.into_iter().take(b_take).enumerate() {
        hits.push(PartitionHit {
            node_id: h.node_id,
            file_id: fid,
            rel_path: rp,
            score: h.score,
            partition: LexicalPartition::Base,
            partition_local_rank: idx + 1,
        });
    }

    let d_proven_trunc = d_eligible_total.is_some_and(|tot| tot > n_d) || n_d > d_take;
    let b_proven_trunc = b_eligible_total.is_some_and(|tot| tot > n_b) || n_b > b_take;
    let d_hit_cap = d_executed && eff_fetch > 0 && n_d >= eff_fetch;
    let b_hit_cap = b_executed && eff_fetch > 0 && n_b >= eff_fetch;
    let d_floor_limited = !terms_empty && d_executed && quota.min_delta_quota > eff_fetch;
    let b_floor_limited = !terms_empty && b_executed && quota.min_base_quota > eff_fetch;

    let delta_coverage = if d_executed {
        PartitionCoverage {
            partition: LexicalPartition::Delta,
            executed: true,
            floor_requested: quota.min_delta_quota,
            floor_satisfied: d_floor,
            allocated_slots: d_take,
            raw_eligible_returned: n_d,
            exact_eligible_total: d_eligible_total,
            fetch_limit: eff_fetch,
            proven_truncated_at_fetch: d_proven_trunc,
            hit_cap_possibly_saturated: d_hit_cap,
            raw_fetch_limit_zero: false,
            floor_limited_by_raw_fetch: d_floor_limited,
            scope_filter_applied_post_fetch: scope_post_fetch,
        }
    } else {
        PartitionCoverage::unexecuted(LexicalPartition::Delta, quota.min_delta_quota)
    };

    let base_coverage = if b_executed {
        PartitionCoverage {
            partition: LexicalPartition::Base,
            executed: true,
            floor_requested: quota.min_base_quota,
            floor_satisfied: b_floor,
            allocated_slots: b_take,
            raw_eligible_returned: n_b,
            exact_eligible_total: b_eligible_total,
            fetch_limit: eff_fetch,
            proven_truncated_at_fetch: b_proven_trunc,
            hit_cap_possibly_saturated: b_hit_cap,
            raw_fetch_limit_zero: false,
            floor_limited_by_raw_fetch: b_floor_limited,
            scope_filter_applied_post_fetch: scope_post_fetch,
        }
    } else {
        PartitionCoverage::unexecuted(LexicalPartition::Base, quota.min_base_quota)
    };

    let upstream_truncated = d_proven_trunc || b_proven_trunc;
    let upstream_saturated_or_truncated =
        upstream_truncated || d_hit_cap || b_hit_cap;

    Ok(PartitionedSearchResult {
        hits,
        delta_coverage,
        base_coverage,
        external_coverage: None,
        unverified_external: false,
        upstream_truncated,
        upstream_saturated_or_truncated,
        scope_filter_applied_post_fetch: scope_post_fetch,
    })
}

pub const HARD_MAX_EDGES_PER_SEED_PER_DIRECTION: usize = 128;
pub const DEFAULT_MAX_EDGES_PER_SEED_PER_DIRECTION: usize = 32;
pub const HARD_MAX_RAW_EDGE_RECORDS_INSPECTED_PER_CALL: usize = 2_048;
pub const DEFAULT_MAX_RAW_EDGE_RECORDS_INSPECTED_PER_CALL: usize = 512;
pub const MIN_AGGREGATE_RAW_EDGE_RECORDS_INSPECTED: usize = 64;
pub const DEFAULT_AGGREGATE_RAW_EDGE_RECORDS_INSPECTED: usize = 2_048;
pub const HARD_MAX_AGGREGATE_RAW_EDGE_RECORDS_INSPECTED: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderingScope {
    CompleteObservedOrder,
    BoundedObservedSubsetOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactCompletenessStatus {
    ObservedRelationsCompleteInSupportedView,
    PartialDirtyTopology,
    BudgetLimitedEnumeration,
    PartialDirtyAndBudgetLimited,
    UnsupportedByView,
    UnverifiedExternalView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedEdgeQueryBudgets {
    pub max_edges_returned: usize,
    pub max_raw_edge_records_inspected: usize,
}

impl Default for BoundedEdgeQueryBudgets {
    fn default() -> Self {
        Self {
            max_edges_returned: DEFAULT_MAX_EDGES_PER_SEED_PER_DIRECTION,
            max_raw_edge_records_inspected: DEFAULT_MAX_RAW_EDGE_RECORDS_INSPECTED_PER_CALL,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateImpactBudgetState {
    pub max_aggregate_raw_edge_records_inspected: usize,
    pub total_raw_edge_records_inspected: usize,
}

impl Default for AggregateImpactBudgetState {
    fn default() -> Self {
        Self {
            max_aggregate_raw_edge_records_inspected: DEFAULT_AGGREGATE_RAW_EDGE_RECORDS_INSPECTED,
            total_raw_edge_records_inspected: 0,
        }
    }
}

impl AggregateImpactBudgetState {
    pub fn new(max_aggregate_raw_edge_records_inspected: usize) -> Self {
        Self {
            max_aggregate_raw_edge_records_inspected,
            total_raw_edge_records_inspected: 0,
        }
    }

    pub fn remaining(&self) -> usize {
        self.max_aggregate_raw_edge_records_inspected
            .saturating_sub(self.total_raw_edge_records_inspected)
    }

    pub fn consume(&mut self, n: usize) {
        self.total_raw_edge_records_inspected =
            self.total_raw_edge_records_inspected.saturating_add(n);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedEdgeEntry {
    pub src: NodeId,
    pub dst: NodeId,
    pub relation: RelationKind,
    pub confidence: Confidence,
    pub source_line: u32,
    pub site_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedEdgesResult {
    pub capability_support: CapabilitySupport,
    pub edges: Vec<BoundedEdgeEntry>,
    pub raw_records_inspected: usize,
    pub unique_edges_observed_before_limit: usize,
    pub truncated_by_raw_budget: bool,
    pub truncated_by_edge_limit: bool,
    pub ordering_scope: OrderingScope,
    pub completeness_status: ImpactCompletenessStatus,
    pub shadowed_records_filtered: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedSymbolsResult {
    pub capability_support: CapabilitySupport,
    pub symbols: Vec<GraphNodeRef>,
    pub total_symbols_in_file: Option<usize>,
    pub truncated: bool,
}

pub const DEFAULT_MAX_COMMUNITY_PEERS_PER_SEED: usize = 16;
pub const HARD_MAX_COMMUNITY_PEERS_PER_SEED: usize = 64;
pub const DEFAULT_MAX_COMMUNITY_PEERS_TOTAL: usize = 32;
pub const HARD_MAX_COMMUNITY_PEERS_TOTAL: usize = 128;
pub const DEFAULT_MAX_COMMUNITY_FILE_RECORDS_INSPECTED: usize = 4096;
pub const HARD_MAX_COMMUNITY_FILE_RECORDS_INSPECTED: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommunityProvenance {
    CurrentBaseSnapshot,
    InheritedBaseDirtyExistingFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCommunityWithProvenance {
    pub community_id: u32,
    pub community_name: Option<String>,
    pub provenance: CommunityProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommunityPeerScope {
    SameCommunityAll,
    SameDirectoryPrefix(String),
    SameLanguage(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommunityPeerStatus {
    Supported,
    Empty,
    Truncated,
    Unknown,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerTruncationReason {
    MaxPeers,
    MaxFileRecordsInspected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityPeerEntry {
    pub file_id: FileId,
    pub rel_path: String,
    pub community_id: u32,
    pub provenance: CommunityProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityPeersResult {
    pub seed_rel_path: String,
    pub community_id: Option<u32>,
    pub community_name: Option<String>,
    pub status: CommunityPeerStatus,
    pub peers: Vec<CommunityPeerEntry>,
    pub file_records_inspected: usize,
    pub truncated: bool,
    pub truncation_reason: Option<PeerTruncationReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RationaleProvenanceKind {
    CurrentVerifiedUnchangedContent,
    CurrentDirtyBufferDocstring,
    HistoricalBaseNonCurrent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RationaleProvenanceEntry {
    pub rel_path: String,
    pub canonical_key: String,
    pub symbol_name: String,
    pub symbol_kind: String,
    pub rationale_text: String,
    pub provenance: RationaleProvenanceKind,
    pub is_current: bool,
}

pub fn compute_source_content_blake3(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Abstraction over graph snapshot views (`MmapCsrView` in v2.0; extensible to `BasePlusDeltaView`).
pub trait GraphIndexView {
    fn generation_id(&self) -> &str;
    fn source_revision(&self) -> Option<&str>;
    fn node_count(&self) -> usize;
    fn edge_count(&self) -> usize;
    fn lookup_symbol(&self, canonical_key: &str) -> Option<GraphNodeRef>;
    fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef>;
    /// Return the exact view `FileId` for `rel_path` without materializing its symbol list (`RC-FINAL-01`).
    fn file_id(&self, rel_path: &str) -> Option<FileId> {
        self.symbols_in_file(rel_path).first().map(|s| s.file_id)
    }
    /// Return the first representative non-module symbol for `rel_path` in deterministic file order (`RC-FINAL-01`).
    fn representative_symbol_in_file(&self, rel_path: &str) -> Option<GraphNodeRef> {
        self.symbols_in_file(rel_path)
            .into_iter()
            .find(|s| s.kind != "module")
    }
    fn incoming_edges(&self, node: NodeId) -> Vec<GraphEdgeRef>;
    fn outgoing_edges(&self, node: NodeId) -> Vec<GraphEdgeRef>;
    fn search_terms(&self, terms: &[String], limit: usize) -> Vec<SearchHit>;
    fn search_terms_partitioned(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        quota: &PartitionedSearchQuota,
    ) -> Result<PartitionedSearchResult, PartitionedSearchError> {
        quota.validate()?;
        let scope = scope_prefix.filter(|s| !s.is_empty());
        if terms.is_empty() {
            return Ok(PartitionedSearchResult {
                hits: Vec::new(),
                delta_coverage: PartitionCoverage::unexecuted(
                    LexicalPartition::Delta,
                    quota.min_delta_quota,
                ),
                base_coverage: PartitionCoverage::unexecuted(
                    LexicalPartition::Base,
                    quota.min_base_quota,
                ),
                external_coverage: Some(PartitionCoverage::unexecuted(
                    LexicalPartition::UnverifiedExternal,
                    0,
                )),
                unverified_external: true,
                upstream_truncated: false,
                upstream_saturated_or_truncated: false,
                scope_filter_applied_post_fetch: false,
            });
        }

        let eff_fetch = quota.per_partition_raw_limit.min(quota.total_limit);
        if eff_fetch == 0 {
            let raw_zero = quota.per_partition_raw_limit == 0 && quota.total_limit > 0;
            let floor_lim = quota.min_delta_quota > 0 || quota.min_base_quota > 0;
            return Ok(PartitionedSearchResult {
                hits: Vec::new(),
                delta_coverage: PartitionCoverage::unexecuted(
                    LexicalPartition::Delta,
                    quota.min_delta_quota,
                ),
                base_coverage: PartitionCoverage::unexecuted(
                    LexicalPartition::Base,
                    quota.min_base_quota,
                ),
                external_coverage: Some(PartitionCoverage {
                    partition: LexicalPartition::UnverifiedExternal,
                    executed: false,
                    floor_requested: 0,
                    floor_satisfied: 0,
                    allocated_slots: 0,
                    raw_eligible_returned: 0,
                    exact_eligible_total: None,
                    fetch_limit: 0,
                    proven_truncated_at_fetch: false,
                    hit_cap_possibly_saturated: true,
                    raw_fetch_limit_zero: raw_zero,
                    floor_limited_by_raw_fetch: floor_lim,
                    scope_filter_applied_post_fetch: false,
                }),
                unverified_external: true,
                upstream_truncated: quota.total_limit == 0,
                upstream_saturated_or_truncated: true,
                scope_filter_applied_post_fetch: false,
            });
        }

        let raw = self.search_terms(terms, eff_fetch);
        let raw_len = raw.len();
        let mut candidates: Vec<(SearchHit, Option<FileId>, String)> = Vec::new();
        for h in raw {
            let node = self.node_by_id(h.node_id);
            let rp = node
                .as_ref()
                .and_then(|n| self.file_path(n.file_id))
                .unwrap_or_else(|| format!("<unknown_node_{}>", h.node_id.0));
            if !h.score.is_finite() || h.score < 0.0 {
                return Err(PartitionedSearchError::InvalidLexicalScore {
                    partition: LexicalPartition::UnverifiedExternal,
                    rel_path: rp,
                    bits: h.score.to_bits(),
                });
            }
            if let Some(pfx) = scope {
                if !rp.starts_with(pfx) {
                    continue;
                }
            }
            candidates.push((h, node.map(|n| n.file_id), rp));
        }

        candidates.sort_by(|a, b| {
            b.0.score
                .total_cmp(&a.0.score)
                .then_with(|| a.2.cmp(&b.2))
        });

        let eligible_in_scope = candidates.len();
        let take_n = eligible_in_scope.min(quota.total_limit);
        let hits: Vec<PartitionHit> = candidates
            .into_iter()
            .take(take_n)
            .enumerate()
            .map(|(idx, (h, fid, rp))| PartitionHit {
                node_id: h.node_id,
                file_id: fid,
                rel_path: rp,
                score: h.score,
                partition: LexicalPartition::UnverifiedExternal,
                partition_local_rank: idx + 1,
            })
            .collect();
        let hit_cap = raw_len >= eff_fetch;
        let proven_trunc = eligible_in_scope > hits.len();

        Ok(PartitionedSearchResult {
            hits,
            delta_coverage: PartitionCoverage::unexecuted(
                LexicalPartition::Delta,
                quota.min_delta_quota,
            ),
            base_coverage: PartitionCoverage::unexecuted(
                LexicalPartition::Base,
                quota.min_base_quota,
            ),
            external_coverage: Some(PartitionCoverage {
                partition: LexicalPartition::UnverifiedExternal,
                executed: true,
                floor_requested: 0,
                floor_satisfied: 0,
                allocated_slots: take_n,
                raw_eligible_returned: eligible_in_scope,
                exact_eligible_total: None,
                fetch_limit: eff_fetch,
                proven_truncated_at_fetch: proven_trunc,
                hit_cap_possibly_saturated: hit_cap,
                raw_fetch_limit_zero: false,
                floor_limited_by_raw_fetch: false,
                scope_filter_applied_post_fetch: true,
            }),
            unverified_external: true,
            upstream_truncated: proven_trunc,
            upstream_saturated_or_truncated: hit_cap || proven_trunc,
            scope_filter_applied_post_fetch: true,
        })
    }
    fn stored_docstring_capability(&self) -> CapabilitySupport {
        CapabilitySupport::Unsupported
    }
    fn search_stored_docstrings(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        limits: &DocstringSearchLimits,
    ) -> Result<DocstringSearchResult, DocstringSearchError> {
        let _ = normalize_docstring_query_terms(terms, scope_prefix, limits)?;
        Ok(DocstringSearchResult::unsupported())
    }
    fn file_capability(&self, rel_path: &str) -> Option<FileCapability>;
    fn capabilities(&self) -> GraphViewCapabilities;
    fn file_count(&self) -> usize;
    fn file_path(&self, file_id: FileId) -> Option<String>;
    fn files(&self) -> Vec<String>;
    fn files_with_prefix(&self, prefix: &str, limit: usize) -> Vec<String>;
    fn node_by_id(&self, node: NodeId) -> Option<GraphNodeRef>;
    fn lookup_symbols_by_name(&self, name: &str, limit: usize) -> Vec<GraphNodeRef>;
    fn lookup_symbols_by_prefix(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef>;
    fn community_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn node_community_id(&self, _node: NodeId) -> Option<u32> {
        None
    }
    fn file_community_id(&self, _rel_path: &str) -> Option<u32> {
        None
    }
    fn node_ast_fp(&self, _node: NodeId) -> NodeAstFp {
        NodeAstFp::UnsupportedByView
    }
    fn unresolved_items_in_file(&self, _rel_path: &str) -> FileUnresolvedItems {
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::UnsupportedByView,
        }
    }
    fn bounded_adjacency_capability(&self) -> CapabilitySupport {
        CapabilitySupport::Unsupported
    }
    fn edges_bounded(
        &self,
        _node: NodeId,
        _direction: EdgeDirection,
        _budgets: &BoundedEdgeQueryBudgets,
        _aggregate: &mut AggregateImpactBudgetState,
    ) -> BoundedEdgesResult {
        BoundedEdgesResult {
            capability_support: CapabilitySupport::Unsupported,
            edges: Vec::new(),
            raw_records_inspected: 0,
            unique_edges_observed_before_limit: 0,
            truncated_by_raw_budget: false,
            truncated_by_edge_limit: false,
            ordering_scope: OrderingScope::BoundedObservedSubsetOnly,
            completeness_status: ImpactCompletenessStatus::UnsupportedByView,
            shadowed_records_filtered: 0,
        }
    }
    fn symbols_in_file_bounded(&self, _rel_path: &str, _max_symbols: usize) -> BoundedSymbolsResult {
        BoundedSymbolsResult {
            capability_support: CapabilitySupport::Unsupported,
            symbols: Vec::new(),
            total_symbols_in_file: None,
            truncated: false,
        }
    }
    fn file_community_with_provenance(&self, rel_path: &str) -> Option<FileCommunityWithProvenance> {
        let cid = self.file_community_id(rel_path).filter(|&c| c > 0)?;
        let names = self.community_names();
        let community_name = (cid as usize).checked_sub(1).and_then(|i| names.get(i).cloned());
        Some(FileCommunityWithProvenance {
            community_id: cid,
            community_name,
            provenance: CommunityProvenance::CurrentBaseSnapshot,
        })
    }
    fn community_peers_bounded(
        &self,
        rel_path: &str,
        _scope: &CommunityPeerScope,
        _max_peers: usize,
        _max_file_records_inspected: usize,
    ) -> CommunityPeersResult {
        CommunityPeersResult {
            seed_rel_path: rel_path.to_string(),
            community_id: None,
            community_name: None,
            status: CommunityPeerStatus::Unsupported,
            peers: Vec::new(),
            file_records_inspected: 0,
            truncated: false,
            truncation_reason: None,
        }
    }
    fn file_rationale_with_provenance(&self, _rel_path: &str) -> Vec<RationaleProvenanceEntry> {
        Vec::new()
    }
}

const _: () = {
    fn _assert_graph_index_view_object_safe(_: &dyn GraphIndexView) {}
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CsrValidationError {
    #[error("offset array '{array}' length {actual} != expected {expected}")]
    InvalidOffsetLength {
        array: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("offset array '{array}' does not start at 0 (got {first})")]
    NonZeroStartOffset { array: &'static str, first: u32 },
    #[error("offset array '{array}' is not monotonic at index {index}: {prev} > {next}")]
    NonMonotonicOffset {
        array: &'static str,
        index: usize,
        prev: u32,
        next: u32,
    },
    #[error("offset array '{array}' final element {last} != edge count {edge_count}")]
    OffsetEdgeCountMismatch {
        array: &'static str,
        last: u32,
        edge_count: usize,
    },
    #[error("node_file_ids length {actual} != node_count {expected}")]
    NodeFileIdLengthMismatch { actual: usize, expected: usize },
    #[error("node {node} references out-of-bounds file_id {file_id} (file_count={file_count})")]
    FileIdOutOfBounds {
        node: usize,
        file_id: u32,
        file_count: usize,
    },
    #[error("edge list '{array}' at index {index} has out-of-bounds node {node} (node_count={node_count})")]
    NodeIdOutOfBounds {
        array: &'static str,
        index: usize,
        node: u32,
        node_count: usize,
    },
    #[error("string range ({start}, {end}) out of bounds for arena length {arena_len}")]
    StringRangeOutOfBounds {
        start: u32,
        end: u32,
        arena_len: usize,
    },
    #[error("outgoing edge count ({out_len}) != incoming edge count ({in_len})")]
    AdjacencyCountMismatch { out_len: usize, in_len: usize },
    #[error("outgoing and incoming adjacency multisets do not match")]
    AdjacencyMismatch,
}

fn check_offsets(array: &'static str, offsets: &[u32], node_count: usize, edge_count: usize) -> Result<(), CsrValidationError> {
    if offsets.len() != node_count + 1 {
        return Err(CsrValidationError::InvalidOffsetLength {
            array,
            actual: offsets.len(),
            expected: node_count + 1,
        });
    }
    if offsets[0] != 0 {
        return Err(CsrValidationError::NonZeroStartOffset {
            array,
            first: offsets[0],
        });
    }
    for i in 0..node_count {
        if offsets[i] > offsets[i + 1] {
            return Err(CsrValidationError::NonMonotonicOffset {
                array,
                index: i,
                prev: offsets[i],
                next: offsets[i + 1],
            });
        }
    }
    let last = offsets[node_count];
    if (last as usize) != edge_count {
        return Err(CsrValidationError::OffsetEdgeCountMismatch {
            array,
            last,
            edge_count,
        });
    }
    Ok(())
}

/// Business-level CSR structural invariant validator (to run after `rkyv::access()`).
#[allow(clippy::too_many_arguments)]
pub fn validate_csr_invariants(
    node_count: usize,
    file_count: usize,
    out_offsets: &[u32],
    out_targets: &[u32],
    in_offsets: &[u32],
    in_sources: &[u32],
    node_file_ids: &[u32],
    string_ranges: &[(u32, u32)],
    string_arena_len: usize,
) -> Result<(), CsrValidationError> {
    check_offsets("out_offsets", out_offsets, node_count, out_targets.len())?;
    check_offsets("in_offsets", in_offsets, node_count, in_sources.len())?;

    if out_targets.len() != in_sources.len() {
        return Err(CsrValidationError::AdjacencyCountMismatch {
            out_len: out_targets.len(),
            in_len: in_sources.len(),
        });
    }

    if node_file_ids.len() != node_count {
        return Err(CsrValidationError::NodeFileIdLengthMismatch {
            actual: node_file_ids.len(),
            expected: node_count,
        });
    }
    for (node, &fid) in node_file_ids.iter().enumerate() {
        if (fid as usize) >= file_count {
            return Err(CsrValidationError::FileIdOutOfBounds {
                node,
                file_id: fid,
                file_count,
            });
        }
    }

    for (idx, &t) in out_targets.iter().enumerate() {
        if (t as usize) >= node_count {
            return Err(CsrValidationError::NodeIdOutOfBounds {
                array: "out_targets",
                index: idx,
                node: t,
                node_count,
            });
        }
    }
    for (idx, &s) in in_sources.iter().enumerate() {
        if (s as usize) >= node_count {
            return Err(CsrValidationError::NodeIdOutOfBounds {
                array: "in_sources",
                index: idx,
                node: s,
                node_count,
            });
        }
    }

    for &(start, end) in string_ranges {
        if start > end || (end as usize) > string_arena_len {
            return Err(CsrValidationError::StringRangeOutOfBounds {
                start,
                end,
                arena_len: string_arena_len,
            });
        }
    }

    let mut out_pairs: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    for src in 0..node_count {
        let s = out_offsets[src] as usize;
        let e = out_offsets[src + 1] as usize;
        for &dst in &out_targets[s..e] {
            *out_pairs.entry((src as u32, dst)).or_insert(0) += 1;
        }
    }
    let mut in_pairs: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    for dst in 0..node_count {
        let s = in_offsets[dst] as usize;
        let e = in_offsets[dst + 1] as usize;
        for &src in &in_sources[s..e] {
            *in_pairs.entry((src, dst as u32)).or_insert(0) += 1;
        }
    }
    if out_pairs != in_pairs {
        return Err(CsrValidationError::AdjacencyMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csr_validator_accepts_valid_and_rejects_corrupted_arrays() {
        // 3 nodes, edges: 0->1, 0->2, 1->2
        assert!(validate_csr_invariants(
            3,
            2,
            &[0, 2, 3, 3],
            &[1, 2, 2],
            &[0, 0, 1, 3],
            &[0, 0, 1],
            &[0, 0, 1],
            &[(0, 4), (4, 10)],
            10,
        )
        .is_ok());

        // Non-monotonic offsets
        assert!(matches!(
            validate_csr_invariants(
                3,
                2,
                &[0, 3, 2, 3],
                &[1, 2, 2],
                &[0, 0, 1, 3],
                &[0, 0, 1],
                &[0, 0, 1],
                &[],
                0,
            ),
            Err(CsrValidationError::NonMonotonicOffset { .. })
        ));

        // Out-of-bounds target node
        assert!(matches!(
            validate_csr_invariants(
                3,
                2,
                &[0, 2, 3, 3],
                &[1, 9, 2],
                &[0, 0, 1, 3],
                &[0, 0, 1],
                &[0, 0, 1],
                &[],
                0,
            ),
            Err(CsrValidationError::NodeIdOutOfBounds { .. })
        ));

        // Out-of-bounds string range
        assert!(matches!(
            validate_csr_invariants(
                3,
                2,
                &[0, 2, 3, 3],
                &[1, 2, 2],
                &[0, 0, 1, 3],
                &[0, 0, 1],
                &[0, 0, 1],
                &[(5, 12)],
                10,
            ),
            Err(CsrValidationError::StringRangeOutOfBounds { .. })
        ));

        // Mismatched incoming/outgoing edges
        assert!(matches!(
            validate_csr_invariants(
                3,
                2,
                &[0, 2, 3, 3],
                &[1, 2, 2],
                &[0, 0, 1, 3],
                &[0, 1, 1],
                &[0, 0, 1],
                &[],
                0,
            ),
            Err(CsrValidationError::AdjacencyMismatch)
        ));
    }
}
