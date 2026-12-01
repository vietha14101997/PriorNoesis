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
pub mod csr;
pub mod delta_view;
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
pub mod publish;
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

pub use csr::{
    compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities, quantize_posting_score_q16,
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
pub use jev_symbol::NodeId;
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
    CommunityAssignment, CommunityCacheState, CommunityDecision, CommunityPolicy, LeidenConfig,
    LeidenError, LeidenGraph, W_SEM, W_STRUCT,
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
pub use bash_ir::BashGraphBuilder;
#[cfg(feature = "lang-c")]
pub use c_ir::CGraphBuilder;
#[cfg(feature = "lang-cpp")]
pub use cpp_ir::CppGraphBuilder;
#[cfg(feature = "lang-csharp")]
pub use csharp_ir::CSharpGraphBuilder;
#[cfg(feature = "lang-go")]
pub use go_ir::GoGraphBuilder;
#[cfg(feature = "lang-java")]
pub use java_ir::JavaGraphBuilder;
#[cfg(feature = "lang-kotlin")]
pub use kotlin_ir::KotlinGraphBuilder;
#[cfg(feature = "lang-swift")]
pub use swift_ir::SwiftGraphBuilder;
#[cfg(feature = "lang-swift")]
pub use scanner::SwiftPhysicalInventory;
pub use ir::{
    EdgeProvenance, EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr,
    IncrementalUpdateReport, InvalidationReason, IrEdge, IrIdentityStability, IrInvariantError,
    IrNode, IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
#[cfg(feature = "lang-python")]
pub use python_ir::PythonGraphBuilder;
#[cfg(feature = "lang-rust")]
pub use rust_ir::RustGraphBuilder;
#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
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
pub use workspace_ir::WorkspaceGraphBuilder;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
