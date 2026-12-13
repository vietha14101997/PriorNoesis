use crate::csr::{
    archived_community_peers_bounded, archived_edges_bounded_excluding,
    archived_file_rationale_entries, archived_lookup_symbols_by_name_excluding,
    archived_lookup_symbols_by_prefix_excluding, archived_search_terms_excluding,
    archived_search_terms_excluding_scoped, archived_symbols_in_file_bounded,
    ArchivedCsrGraphSnapshot, CsrBuildError, DocstringScanState, OwnedCsrView,
    SnapshotValidationError,
};
use crate::{
    allocate_two_way_partition_hits, normalize_docstring_query_terms, AggregateImpactBudgetState,
    BoundedEdgeQueryBudgets, BoundedEdgesResult, BoundedSymbolsResult, CapabilitySupport,
    CommunityPeerScope, CommunityPeerStatus, CommunityPeersResult, CommunityProvenance, Confidence,
    DocstringLimitHit, DocstringPartition, DocstringScanStatus, DocstringSearchError,
    DocstringSearchLimits, DocstringSearchResult, EdgeDirection, FileCapability,
    FileCommunityWithProvenance, FileId, FileUnresolvedItems, GraphEdgeRef, GraphIndexView,
    GraphNodeRef, GraphViewCapabilities, ImpactCompletenessStatus, LexicalPartition, MmapCsrView,
    NodeAstFp, OrderingScope, PartitionCoverage, PartitionedSearchError, PartitionedSearchQuota,
    PartitionedSearchResult, RationaleProvenanceEntry, RationaleProvenanceKind, RelationKind,
    SearchHit, TwoWayPartitionAllocInput, UnresolvedItemsUnavailableReason,
};
use priornoesis_symbol::NodeId;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use thiserror::Error;

pub const BASE_TAG: u32 = 1 << 31;
pub const DELTA_TAG: u32 = 1 << 30;
pub const ID_PAYLOAD_MASK: u32 = (1 << 30) - 1;
pub const MAX_PARTITION_ID_SPACE: usize = 1 << 30;
pub const HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY: usize = 200_000;

pub const DEFAULT_MAX_OVERLAY_FILES: usize = 64;
pub const HARD_MAX_OVERLAY_FILES: usize = 256;
pub const DEFAULT_MAX_DIRTY_OPS: usize = 128;
pub const HARD_MAX_DIRTY_OPS: usize = 512;
pub const DEFAULT_MAX_SINGLE_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const HARD_MAX_SINGLE_FILE_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_MAX_AGGREGATE_DELTA_SOURCE_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_AGGREGATE_DELTA_SOURCE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_MANIFEST_BYTES_SINGLE: usize = 1024 * 1024;
pub const HARD_MAX_SINGLE_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const HARD_MAX_TOTAL_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_MAX_DELTA_NODES: usize = 65_536;
pub const HARD_MAX_DELTA_NODES: usize = 131_072;
pub const DEFAULT_MAX_DELTA_EDGES: usize = 262_144;
pub const HARD_MAX_DELTA_EDGES: usize = 524_288;
pub const DEFAULT_MAX_DELTA_STRING_ARENA_BYTES: u32 = 16 * 1024 * 1024;
pub const HARD_MAX_DELTA_STRING_ARENA_BYTES: u32 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_DELTA_POSTINGS: u64 = 524_288;
pub const HARD_MAX_DELTA_POSTINGS: u64 = 1_048_576;

/// Enforceable finite resource budgets for dirty delta capture, compilation, and merging (ER-L2-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayBudgets {
    pub max_overlay_files: usize,
    pub max_dirty_ops: usize,
    pub max_single_file_bytes: usize,
    pub max_aggregate_delta_source_bytes: usize,
    pub max_single_manifest_bytes: usize,
    pub max_total_manifest_bytes: usize,
    /// Post-IR result admission limit gated upstream by source budgets (OD-L2-SUCC-03).
    pub max_delta_nodes: usize,
    /// Post-IR result admission limit gated upstream by source budgets (OD-L2-SUCC-03).
    pub max_delta_edges: usize,
    /// Post-CSR result admission limit gated upstream by source budgets (OD-L2-SUCC-03).
    pub max_delta_string_arena_bytes: u32,
    /// Post-CSR result admission limit gated upstream by source budgets (OD-L2-SUCC-03).
    pub max_delta_postings: u64,
}

impl Default for OverlayBudgets {
    fn default() -> Self {
        Self {
            max_overlay_files: DEFAULT_MAX_OVERLAY_FILES,
            max_dirty_ops: DEFAULT_MAX_DIRTY_OPS,
            max_single_file_bytes: DEFAULT_MAX_SINGLE_FILE_BYTES,
            max_aggregate_delta_source_bytes: DEFAULT_MAX_AGGREGATE_DELTA_SOURCE_BYTES,
            max_single_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES_SINGLE,
            max_total_manifest_bytes: DEFAULT_MAX_TOTAL_MANIFEST_BYTES,
            max_delta_nodes: DEFAULT_MAX_DELTA_NODES,
            max_delta_edges: DEFAULT_MAX_DELTA_EDGES,
            max_delta_string_arena_bytes: DEFAULT_MAX_DELTA_STRING_ARENA_BYTES,
            max_delta_postings: DEFAULT_MAX_DELTA_POSTINGS,
        }
    }
}

impl OverlayBudgets {
    /// Enforce non-bypassable hard upper ceilings before overlay capture, IR build, or CSR lowering (S03).
    pub fn validate(&self) -> Result<(), DeltaViewError> {
        let checks = [
            ("max_overlay_files", self.max_overlay_files, HARD_MAX_OVERLAY_FILES),
            ("max_dirty_ops", self.max_dirty_ops, HARD_MAX_DIRTY_OPS),
            ("max_single_file_bytes", self.max_single_file_bytes, HARD_MAX_SINGLE_FILE_BYTES),
            (
                "max_aggregate_delta_source_bytes",
                self.max_aggregate_delta_source_bytes,
                HARD_MAX_AGGREGATE_DELTA_SOURCE_BYTES,
            ),
            (
                "max_single_manifest_bytes",
                self.max_single_manifest_bytes,
                HARD_MAX_SINGLE_MANIFEST_BYTES,
            ),
            (
                "max_total_manifest_bytes",
                self.max_total_manifest_bytes,
                HARD_MAX_TOTAL_MANIFEST_BYTES,
            ),
            ("max_delta_nodes", self.max_delta_nodes, HARD_MAX_DELTA_NODES),
            ("max_delta_edges", self.max_delta_edges, HARD_MAX_DELTA_EDGES),
            (
                "max_delta_string_arena_bytes",
                self.max_delta_string_arena_bytes as usize,
                HARD_MAX_DELTA_STRING_ARENA_BYTES as usize,
            ),
        ];
        for (resource, actual, limit) in checks {
            if actual > limit {
                return Err(DeltaViewError::BudgetExceeded {
                    resource,
                    actual,
                    limit,
                });
            }
        }
        if self.max_delta_postings > HARD_MAX_DELTA_POSTINGS {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_delta_postings",
                actual: usize::try_from(self.max_delta_postings).unwrap_or(usize::MAX),
                limit: HARD_MAX_DELTA_POSTINGS as usize,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirtyFileChange {
    Modified {
        rel_path: String,
        new_bytes: Vec<u8>,
    },
    Added {
        rel_path: String,
        new_bytes: Vec<u8>,
    },
    Deleted {
        rel_path: String,
    },
    Renamed {
        old_rel_path: String,
        new_rel_path: String,
        new_bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NormalizedOp {
    Upsert(Vec<u8>),
    Tombstone,
}

/// Canonicalized, input-order-independent dirty change set with explicit tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyChangeSet {
    ops: BTreeMap<String, NormalizedOp>,
    shadowed_paths: BTreeSet<String>,
    digest_hex: String,
    aggregate_source_bytes: usize,
}

impl DirtyChangeSet {
    pub fn from_changes(
        changes: Vec<DirtyFileChange>,
        budgets: &OverlayBudgets,
    ) -> Result<Self, DeltaViewError> {
        budgets.validate()?;
        if changes.len() > budgets.max_dirty_ops {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_dirty_ops",
                actual: changes.len(),
                limit: budgets.max_dirty_ops,
            });
        }

        let mut ops: BTreeMap<String, NormalizedOp> = BTreeMap::new();
        let mut insert_op = |path: String, op: NormalizedOp| -> Result<(), DeltaViewError> {
            let norm = validate_normalized_rel_path(&path)?;
            if ops.contains_key(&norm) {
                return Err(DeltaViewError::ConflictingDirtyOps { rel_path: norm });
            }
            ops.insert(norm, op);
            Ok(())
        };

        for ch in changes {
            match ch {
                DirtyFileChange::Modified {
                    rel_path,
                    new_bytes,
                }
                | DirtyFileChange::Added {
                    rel_path,
                    new_bytes,
                } => {
                    if new_bytes.len() > budgets.max_single_file_bytes {
                        return Err(DeltaViewError::BudgetExceeded {
                            resource: "max_single_file_bytes",
                            actual: new_bytes.len(),
                            limit: budgets.max_single_file_bytes,
                        });
                    }
                    insert_op(rel_path, NormalizedOp::Upsert(new_bytes))?;
                }
                DirtyFileChange::Deleted { rel_path } => {
                    insert_op(rel_path, NormalizedOp::Tombstone)?;
                }
                DirtyFileChange::Renamed {
                    old_rel_path,
                    new_rel_path,
                    new_bytes,
                } => {
                    let old_norm = validate_normalized_rel_path(&old_rel_path)?;
                    let new_norm = validate_normalized_rel_path(&new_rel_path)?;
                    if old_norm == new_norm {
                        return Err(DeltaViewError::ConflictingDirtyOps { rel_path: new_norm });
                    }
                    if new_bytes.len() > budgets.max_single_file_bytes {
                        return Err(DeltaViewError::BudgetExceeded {
                            resource: "max_single_file_bytes",
                            actual: new_bytes.len(),
                            limit: budgets.max_single_file_bytes,
                        });
                    }
                    insert_op(old_norm, NormalizedOp::Tombstone)?;
                    insert_op(new_norm, NormalizedOp::Upsert(new_bytes))?;
                }
            }
        }

        if ops.len() > budgets.max_dirty_ops {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_dirty_ops",
                actual: ops.len(),
                limit: budgets.max_dirty_ops,
            });
        }
        let upsert_count = ops
            .values()
            .filter(|op| matches!(op, NormalizedOp::Upsert(_)))
            .count();
        if upsert_count > budgets.max_overlay_files || ops.len() > budgets.max_overlay_files * 2 {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_overlay_files",
                actual: upsert_count.max(ops.len()),
                limit: budgets.max_overlay_files,
            });
        }

        let mut agg_bytes: usize = 0;
        let mut h = blake3::Hasher::new();
        h.update(b"jev-l2-dirty-changeset-v1\0");
        h.update(&(ops.len() as u64).to_le_bytes());
        let mut shadowed_paths = BTreeSet::new();
        for (rel, op) in &ops {
            shadowed_paths.insert(rel.clone());
            h.update(&(rel.len() as u32).to_le_bytes());
            h.update(rel.as_bytes());
            match op {
                NormalizedOp::Tombstone => {
                    h.update(&[0u8]);
                }
                NormalizedOp::Upsert(bytes) => {
                    agg_bytes = agg_bytes.saturating_add(bytes.len());
                    if agg_bytes > budgets.max_aggregate_delta_source_bytes {
                        return Err(DeltaViewError::BudgetExceeded {
                            resource: "max_aggregate_delta_source_bytes",
                            actual: agg_bytes,
                            limit: budgets.max_aggregate_delta_source_bytes,
                        });
                    }
                    h.update(&[1u8]);
                    h.update(&(bytes.len() as u64).to_le_bytes());
                    h.update(blake3::hash(bytes).as_bytes());
                }
            }
        }
        let digest_hex = hex::encode(&h.finalize().as_bytes()[..16]);

        Ok(Self {
            ops,
            shadowed_paths,
            digest_hex,
            aggregate_source_bytes: agg_bytes,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn op_count(&self) -> usize {
        self.ops.len()
    }

    pub fn upsert_count(&self) -> usize {
        self.ops
            .values()
            .filter(|op| matches!(op, NormalizedOp::Upsert(_)))
            .count()
    }

    pub fn aggregate_source_bytes(&self) -> usize {
        self.aggregate_source_bytes
    }

    pub fn shadowed_paths(&self) -> &BTreeSet<String> {
        &self.shadowed_paths
    }

    pub fn change_set_digest_hex(&self) -> &str {
        &self.digest_hex
    }

    pub(crate) fn upserted_entries(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.ops.iter().filter_map(|(path, op)| match op {
            NormalizedOp::Upsert(bytes) => Some((path.as_str(), bytes.as_slice())),
            NormalizedOp::Tombstone => None,
        })
    }

    pub fn upserted_sources(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for (rel, op) in &self.ops {
            if let NormalizedOp::Upsert(bytes) = op {
                out.insert(rel.clone(), bytes.clone());
            }
        }
        out
    }

    pub fn tombstone_paths(&self) -> BTreeSet<String> {
        self.ops
            .iter()
            .filter_map(|(path, op)| match op {
                NormalizedOp::Tombstone => Some(path.clone()),
                NormalizedOp::Upsert(_) => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TopologyCompleteness {
    CompleteCleanSnapshot,
    PartialDirtyOverlay {
        dirty_file_count: usize,
        omitted_cross_boundary_edges_possible: bool,
        shadowed_base_edges_dropped: usize,
    },
    UnverifiedExternalView,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeltaViewError {
    #[error("nested composed BasePlusDeltaView ('+delta:') is not supported: {generation_id}")]
    NestedComposedViewUnsupported { generation_id: String },
    #[error("{label} ID space exceeded limit {limit}: actual {actual}")]
    IdSpaceExceeded {
        label: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error("invalid external FileId {file_id} (file_count={file_count})")]
    InvalidExternalFileId { file_id: u32, file_count: usize },
    #[error("invalid external NodeId {node_id} (node_count={node_count})")]
    InvalidExternalNodeId { node_id: u32, node_count: usize },
    #[error("dense FileId invariant violated at index {index}: expected '{expected}', got {actual:?}")]
    DenseFileIdInvariantViolated {
        index: usize,
        expected: String,
        actual: Option<String>,
    },
    #[error("view files() must be strictly sorted and unique ({reason})")]
    UnsortedOrDuplicateFiles { reason: String },
    #[error("duplicate canonical key '{canonical_key}' in partition")]
    DuplicateCanonicalKey { canonical_key: String },
    #[error("node canonical key '{canonical_key}' must be prefixed by '{expected_prefix}'")]
    InvalidCanonicalKey {
        canonical_key: String,
        expected_prefix: String,
    },
    #[error("delta canonical key '{canonical_key}' collides with unshadowed base node")]
    CanonicalKeyCollision { canonical_key: String },
    #[error("delta file '{rel_path}' is not included in shadowed_base_files")]
    UnshadowedDeltaFile { rel_path: String },
    #[error("invalid normalized relative path '{rel_path}'")]
    InvalidPath { rel_path: String },
    #[error("conflicting dirty operations for path '{rel_path}'")]
    ConflictingDirtyOps { rel_path: String },
    #[error("delta resource budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error("CSR build error: {0}")]
    CsrBuild(String),
    #[error("CSR validation error: {0}")]
    SnapshotValidation(String),
    #[error("resource budget rejection: {0}")]
    ResourceBudget(String),
}

impl From<CsrBuildError> for DeltaViewError {
    fn from(e: CsrBuildError) -> Self {
        Self::CsrBuild(e.to_string())
    }
}

impl From<crate::resource::ResourceBudgetError> for DeltaViewError {
    fn from(error: crate::resource::ResourceBudgetError) -> Self {
        Self::ResourceBudget(error.to_string())
    }
}

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)] // The public overlay entry point is language-feature gated.
enum DirtyOverlayFailure {
    #[error(transparent)]
    Legacy(#[from] DeltaViewError),
    #[error(transparent)]
    Resource(#[from] crate::resource::ResourceBudgetError),
}

impl DirtyOverlayFailure {
    #[allow(dead_code)] // The public overlay entry point is language-feature gated.
    fn into_public_error(self) -> DeltaViewError {
        match self {
            Self::Legacy(error) => error,
            Self::Resource(error) => error.into(),
        }
    }
}

impl From<CsrBuildError> for DirtyOverlayFailure {
    fn from(error: CsrBuildError) -> Self {
        Self::Legacy(error.into())
    }
}

impl From<crate::csr::compact_csr::CompactCsrFailure> for DirtyOverlayFailure {
    fn from(error: crate::csr::compact_csr::CompactCsrFailure) -> Self {
        use crate::csr::compact_csr::CompactCsrFailure;
        match error {
            CompactCsrFailure::Build(error) => error.into(),
            CompactCsrFailure::Resource(error) => error.into(),
        }
    }
}

impl From<SnapshotValidationError> for DirtyOverlayFailure {
    fn from(error: SnapshotValidationError) -> Self {
        Self::Legacy(error.into())
    }
}

impl From<SnapshotValidationError> for DeltaViewError {
    fn from(e: SnapshotValidationError) -> Self {
        Self::SnapshotValidation(e.to_string())
    }
}

pub fn validate_normalized_rel_path(path: &str) -> Result<String, DeltaViewError> {
    if path.is_empty()
        || path.contains('\0')
        || path.contains('\\')
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
    {
        return Err(DeltaViewError::InvalidPath {
            rel_path: path.to_string(),
        });
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(DeltaViewError::InvalidPath {
                rel_path: path.to_string(),
            });
        }
    }
    Ok(path.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaViewProvenance {
    pub effective_generation_id: String,
    pub base_generation_id: String,
    pub base_payload_binding_hex: String,
    pub delta_payload_binding_hex: String,
    pub dirty_change_set_digest_hex: String,
    pub admitted_delta_paths: BTreeSet<String>,
    pub shadowed_base_paths: BTreeSet<String>,
    pub unsupported_or_rejected_dirty_paths: BTreeSet<String>,
    pub topology_completeness: TopologyCompleteness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodedId {
    Base(u32),
    Delta(u32),
}

#[inline]
fn decode_tagged_u32(raw: u32) -> Option<DecodedId> {
    let has_base = (raw & BASE_TAG) != 0;
    let has_delta = (raw & DELTA_TAG) != 0;
    match (has_base, has_delta) {
        (true, false) => Some(DecodedId::Base(raw & ID_PAYLOAD_MASK)),
        (false, true) => Some(DecodedId::Delta(raw & ID_PAYLOAD_MASK)),
        _ => None,
    }
}

#[inline]
fn encode_base_u32(raw: u32) -> u32 {
    BASE_TAG | (raw & ID_PAYLOAD_MASK)
}

#[inline]
fn encode_delta_u32(raw: u32) -> u32 {
    DELTA_TAG | (raw & ID_PAYLOAD_MASK)
}

/// View over immutable base (`B: GraphIndexView`) + ephemeral dirty delta (`D: GraphIndexView`).
pub struct BasePlusDeltaView<B, D = OwnedCsrView> {
    base: B,
    delta: D,
    generation_id: String,
    base_payload_binding_hex: String,
    delta_payload_binding_hex: String,
    dirty_change_set_digest_hex: String,
    shadowed_base_files: BTreeSet<String>,
    shadowed_existing_base_fids: Vec<bool>,
    shadowed_existing_base_file_count: usize,
    unsupported_or_rejected_dirty_paths: BTreeSet<String>,
    delta_files_set: BTreeSet<String>,
    effective_files: Vec<String>,
    unshadowed_base_files: Vec<String>,
    effective_node_count: usize,
    effective_edge_count: usize,
    shadowed_base_edges_dropped: usize,
    base_file_count: usize,
    base_node_count: usize,
    delta_file_count: usize,
    delta_node_count: usize,
    is_dirty_overlay: bool,
    is_native_csr_backed: bool,
    capabilities: GraphViewCapabilities,
}

impl BasePlusDeltaView<OwnedCsrView, OwnedCsrView> {
    /// Construct from a validated CSR `OwnedCsrView` base and ephemeral `OwnedCsrView` delta,
    /// binding both 32-byte `payload_blake3` identities (`jev-l2-delta-gen-v2\0`).
    pub fn from_owned_base(
        base: OwnedCsrView,
        delta: OwnedCsrView,
        shadowed_base_files: BTreeSet<String>,
        unsupported_or_rejected_dirty_paths: BTreeSet<String>,
        dirty_change_set_digest_hex: String,
        enabled_langs_mask: u32,
        resolution_profile_id: u32,
    ) -> Result<Self, DeltaViewError> {
        let base_payload_hex = hex::encode(base.header().payload_blake3);
        let delta_payload_hex = hex::encode(delta.header().payload_blake3);
        Self::build_internal(
            base,
            delta,
            base_payload_hex,
            delta_payload_hex,
            shadowed_base_files,
            unsupported_or_rejected_dirty_paths,
            dirty_change_set_digest_hex,
            enabled_langs_mask,
            resolution_profile_id,
            false,
            true,
        )
    }
}

impl BasePlusDeltaView<MmapCsrView, OwnedCsrView> {
    /// Construct from a validated `MmapCsrView` base and ephemeral `OwnedCsrView` delta,
    /// binding both 32-byte `payload_blake3` identities (`jev-l2-delta-gen-v2\0`).
    pub fn from_mmap_base(
        base: MmapCsrView,
        delta: OwnedCsrView,
        shadowed_base_files: BTreeSet<String>,
        unsupported_or_rejected_dirty_paths: BTreeSet<String>,
        dirty_change_set_digest_hex: String,
        enabled_langs_mask: u32,
        resolution_profile_id: u32,
    ) -> Result<Self, DeltaViewError> {
        let base_payload_hex = hex::encode(base.header().payload_blake3);
        let delta_payload_hex = hex::encode(delta.header().payload_blake3);
        Self::build_internal(
            base,
            delta,
            base_payload_hex,
            delta_payload_hex,
            shadowed_base_files,
            unsupported_or_rejected_dirty_paths,
            dirty_change_set_digest_hex,
            enabled_langs_mask,
            resolution_profile_id,
            false,
            true,
        )
    }
}

impl<B: GraphIndexView, D: GraphIndexView> BasePlusDeltaView<B, D> {
    /// Generic constructor for external `GraphIndexView` implementors with exhaustive partition,
    /// dense ID, canonical-key uniqueness, non-nesting validation, and observable content binding.
    pub fn from_views(
        base: B,
        delta: D,
        shadowed_base_files: BTreeSet<String>,
        unsupported_or_rejected_dirty_paths: BTreeSet<String>,
        dirty_change_set_digest_hex: String,
        enabled_langs_mask: u32,
        resolution_profile_id: u32,
    ) -> Result<Self, DeltaViewError> {
        let base_payload_hex = compute_external_view_content_binding(&base);
        let delta_payload_hex = compute_external_view_content_binding(&delta);
        Self::build_internal(
            base,
            delta,
            base_payload_hex,
            delta_payload_hex,
            shadowed_base_files,
            unsupported_or_rejected_dirty_paths,
            dirty_change_set_digest_hex,
            enabled_langs_mask,
            resolution_profile_id,
            true,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        base: B,
        delta: D,
        base_payload_binding_hex: String,
        delta_payload_binding_hex: String,
        shadowed_base_files: BTreeSet<String>,
        unsupported_or_rejected_dirty_paths: BTreeSet<String>,
        dirty_change_set_digest_hex: String,
        enabled_langs_mask: u32,
        resolution_profile_id: u32,
        validate_base_exhaustively: bool,
        is_native_csr_backed: bool,
    ) -> Result<Self, DeltaViewError> {
        if base.generation_id().contains("+delta:") {
            return Err(DeltaViewError::NestedComposedViewUnsupported {
                generation_id: base.generation_id().to_string(),
            });
        }
        if delta.generation_id().contains("+delta:") {
            return Err(DeltaViewError::NestedComposedViewUnsupported {
                generation_id: delta.generation_id().to_string(),
            });
        }

        for p in &shadowed_base_files {
            validate_normalized_rel_path(p)?;
        }
        for p in &unsupported_or_rejected_dirty_paths {
            validate_normalized_rel_path(p)?;
        }

        let base_file_count = base.file_count();
        let base_node_count = base.node_count();
        let delta_file_count = delta.file_count();
        let delta_node_count = delta.node_count();

        if base_file_count > HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_base_corpus_files_for_overlay",
                actual: base_file_count,
                limit: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
            });
        }

        for (label, actual) in [
            ("base_files", base_file_count),
            ("base_nodes", base_node_count),
            ("delta_files", delta_file_count),
            ("delta_nodes", delta_node_count),
        ] {
            if actual >= MAX_PARTITION_ID_SPACE {
                return Err(DeltaViewError::IdSpaceExceeded {
                    label,
                    actual,
                    limit: MAX_PARTITION_ID_SPACE,
                });
            }
        }

        let base_files = validate_partition_files(&base)?;
        let delta_files = validate_partition_files(&delta)?;
        for df in &delta_files {
            if !shadowed_base_files.contains(df) {
                return Err(DeltaViewError::UnshadowedDeltaFile {
                    rel_path: df.clone(),
                });
            }
        }

        if validate_base_exhaustively {
            let _ = validate_partition_nodes(&base, &base_files)?;
        }
        let delta_keys = validate_partition_nodes(&delta, &delta_files)?;

        for dk in &delta_keys {
            if let Some(bn) = base.lookup_symbol(dk) {
                if let Some(bf) = base.file_path(bn.file_id) {
                    if !shadowed_base_files.contains(&bf) {
                        return Err(DeltaViewError::CanonicalKeyCollision {
                            canonical_key: dk.clone(),
                        });
                    }
                }
            }
        }

        let mut shadowed_existing_base_fids = vec![false; base_file_count];
        let mut unshadowed_base_files = Vec::new();
        let mut shadowed_existing_base_file_count = 0usize;
        for (fid, bf) in base_files.iter().enumerate() {
            if shadowed_base_files.contains(bf) {
                shadowed_existing_base_fids[fid] = true;
                shadowed_existing_base_file_count += 1;
            } else {
                unshadowed_base_files.push(bf.clone());
            }
        }

        let mut shadowed_raw_nodes: BTreeSet<u32> = BTreeSet::new();
        for (fid, is_sh) in shadowed_existing_base_fids.iter().enumerate() {
            if *is_sh {
                for bn in base.symbols_in_file(&base_files[fid]) {
                    shadowed_raw_nodes.insert(bn.id.0);
                }
            }
        }

        let mut dropped_out: usize = 0;
        let mut dropped_in_only: usize = 0;
        for &raw_nid in &shadowed_raw_nodes {
            let nid = NodeId(raw_nid);
            dropped_out += base.outgoing_edges(nid).len();
            for e in base.incoming_edges(nid) {
                if !shadowed_raw_nodes.contains(&e.src.0) {
                    dropped_in_only += 1;
                }
            }
        }
        let shadowed_base_edges_dropped = dropped_out + dropped_in_only;
        let effective_edge_count = base
            .edge_count()
            .saturating_sub(shadowed_base_edges_dropped)
            .saturating_add(delta.edge_count());

        let effective_node_count = base_node_count
            .saturating_sub(shadowed_raw_nodes.len())
            .saturating_add(delta_node_count);

        let mut effective_files_set = BTreeSet::new();
        for p in &unshadowed_base_files {
            effective_files_set.insert(p.clone());
        }
        let mut delta_files_set = BTreeSet::new();
        for p in delta_files {
            delta_files_set.insert(p.clone());
            effective_files_set.insert(p);
        }
        let effective_files: Vec<String> = effective_files_set.into_iter().collect();

        let is_dirty_overlay = !shadowed_base_files.is_empty() || delta_file_count > 0;

        let base_cap = base.capabilities();
        let delta_cap = delta.capabilities();
        let both_cap = |a: CapabilitySupport, b: CapabilitySupport| match (a, b) {
            (CapabilitySupport::Supported, CapabilitySupport::Supported) => {
                CapabilitySupport::Supported
            }
            _ => CapabilitySupport::Unsupported,
        };
        let capabilities = GraphViewCapabilities {
            node_by_id: both_cap(base_cap.node_by_id, delta_cap.node_by_id),
            file_enumeration: both_cap(base_cap.file_enumeration, delta_cap.file_enumeration),
            short_name_lookup: both_cap(base_cap.short_name_lookup, delta_cap.short_name_lookup),
            prefix_lookup: both_cap(base_cap.prefix_lookup, delta_cap.prefix_lookup),
            ast_fp_prefilter: both_cap(base_cap.ast_fp_prefilter, delta_cap.ast_fp_prefilter),
            unresolved_items: both_cap(base_cap.unresolved_items, delta_cap.unresolved_items),
            communities: if is_dirty_overlay {
                CapabilitySupport::Unsupported
            } else {
                base_cap.communities
            },
            source_revision: base_cap.source_revision,
        };

        let generation_id = compute_effective_generation_id_v2(
            base.generation_id(),
            base.source_revision(),
            &base_payload_binding_hex,
            &delta_payload_binding_hex,
            &shadowed_base_files,
            &dirty_change_set_digest_hex,
            enabled_langs_mask,
            resolution_profile_id,
        );

        Ok(Self {
            base,
            delta,
            generation_id,
            base_payload_binding_hex,
            delta_payload_binding_hex,
            dirty_change_set_digest_hex,
            shadowed_base_files,
            shadowed_existing_base_fids,
            shadowed_existing_base_file_count,
            unsupported_or_rejected_dirty_paths,
            delta_files_set,
            effective_files,
            unshadowed_base_files,
            effective_node_count,
            effective_edge_count,
            shadowed_base_edges_dropped,
            base_file_count,
            base_node_count,
            delta_file_count,
            delta_node_count,
            is_dirty_overlay,
            is_native_csr_backed,
            capabilities,
        })
    }

    pub fn is_native_csr_backed(&self) -> bool {
        self.is_native_csr_backed
    }

    pub fn delta_files_set(&self) -> &BTreeSet<String> {
        &self.delta_files_set
    }

    pub fn is_dirty_overlay(&self) -> bool {
        self.is_dirty_overlay
    }

    pub fn base_payload_binding_hex(&self) -> &str {
        &self.base_payload_binding_hex
    }

    pub fn shadowed_base_files(&self) -> &BTreeSet<String> {
        &self.shadowed_base_files
    }

    pub fn provenance(&self) -> DeltaViewProvenance {
        let topology_completeness = if !self.is_native_csr_backed {
            TopologyCompleteness::UnverifiedExternalView
        } else if !self.is_dirty_overlay {
            TopologyCompleteness::CompleteCleanSnapshot
        } else {
            TopologyCompleteness::PartialDirtyOverlay {
                dirty_file_count: self.shadowed_base_files.len(),
                omitted_cross_boundary_edges_possible: true,
                shadowed_base_edges_dropped: self.shadowed_base_edges_dropped,
            }
        };
        DeltaViewProvenance {
            effective_generation_id: self.generation_id.clone(),
            base_generation_id: self.base.generation_id().to_string(),
            base_payload_binding_hex: self.base_payload_binding_hex.clone(),
            delta_payload_binding_hex: self.delta_payload_binding_hex.clone(),
            dirty_change_set_digest_hex: self.dirty_change_set_digest_hex.clone(),
            admitted_delta_paths: self.delta_files_set.clone(),
            shadowed_base_paths: self.shadowed_base_files.clone(),
            unsupported_or_rejected_dirty_paths: self.unsupported_or_rejected_dirty_paths.clone(),
            topology_completeness,
        }
    }

    pub fn base_view(&self) -> &B {
        &self.base
    }

    pub fn delta_view(&self) -> &D {
        &self.delta
    }

    fn decode_base_node_if_unshadowed(&self, raw_nid: u32) -> Option<(NodeId, GraphNodeRef)> {
        if (raw_nid as usize) >= self.base_node_count {
            return None;
        }
        let n = self.base.node_by_id(NodeId(raw_nid))?;
        let fid = n.file_id.0 as usize;
        if self
            .shadowed_existing_base_fids
            .get(fid)
            .copied()
            .unwrap_or(true)
        {
            return None;
        }
        Some((NodeId(raw_nid), n))
    }

    fn remap_base_node(mut n: GraphNodeRef) -> GraphNodeRef {
        n.id = NodeId(encode_base_u32(n.id.0));
        n.file_id = FileId(encode_base_u32(n.file_id.0));
        n
    }

    fn remap_delta_node(mut n: GraphNodeRef) -> GraphNodeRef {
        n.id = NodeId(encode_delta_u32(n.id.0));
        n.file_id = FileId(encode_delta_u32(n.file_id.0));
        n
    }

    fn base_lookup_name_bounded(&self, name: &str, limit: usize) -> Vec<GraphNodeRef> {
        let mut out = Vec::new();
        for rp in &self.unshadowed_base_files {
            for bn in self.base.symbols_in_file(rp) {
                if bn.name == "<module>" || bn.kind == "module" {
                    continue;
                }
                if bn.name == name {
                    out.push(Self::remap_base_node(bn));
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }

    fn base_lookup_prefix_bounded(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef> {
        #[derive(Clone, Eq, PartialEq)]
        struct PrefixEntry {
            name: String,
            rel_path: String,
            ck: String,
            node: GraphNodeRef,
        }
        impl Ord for PrefixEntry {
            fn cmp(&self, other: &Self) -> Ordering {
                self.name
                    .cmp(&other.name)
                    .then_with(|| self.rel_path.cmp(&other.rel_path))
                    .then_with(|| self.ck.cmp(&other.ck))
            }
        }
        impl PartialOrd for PrefixEntry {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut heap: BinaryHeap<PrefixEntry> = BinaryHeap::new();
        for rp in &self.unshadowed_base_files {
            for bn in self.base.symbols_in_file(rp) {
                if bn.name == "<module>" || bn.kind == "module" {
                    continue;
                }
                if !bn.name.starts_with(prefix) {
                    continue;
                }
                let entry = PrefixEntry {
                    name: bn.name.clone(),
                    rel_path: rp.clone(),
                    ck: bn.canonical_key.clone(),
                    node: Self::remap_base_node(bn),
                };
                if heap.len() < limit {
                    heap.push(entry);
                } else if let Some(worst) = heap.peek() {
                    if &entry < worst {
                        heap.pop();
                        heap.push(entry);
                    }
                }
            }
        }
        heap.into_sorted_vec().into_iter().map(|e| e.node).collect()
    }
}

fn ck_file_part(ck: &str) -> &str {
    ck.split_once("::").map(|(f, _)| f).unwrap_or(ck)
}

fn merge_sorted_name_hits(
    base_it: impl Iterator<Item = GraphNodeRef>,
    delta_it: impl Iterator<Item = GraphNodeRef>,
    limit: usize,
) -> Vec<GraphNodeRef> {
    let mut merged: Vec<GraphNodeRef> = Vec::new();
    for item in base_it.chain(delta_it) {
        merged.push(item);
    }
    merged.sort_by(|a, b| {
        ck_file_part(&a.canonical_key)
            .cmp(ck_file_part(&b.canonical_key))
            .then_with(|| a.canonical_key.cmp(&b.canonical_key))
    });
    merged.truncate(limit);
    merged
}

fn merge_sorted_prefix_hits(
    base_it: impl Iterator<Item = GraphNodeRef>,
    delta_it: impl Iterator<Item = GraphNodeRef>,
    limit: usize,
) -> Vec<GraphNodeRef> {
    let mut merged: Vec<GraphNodeRef> = Vec::new();
    for item in base_it.chain(delta_it) {
        merged.push(item);
    }
    merged.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| ck_file_part(&a.canonical_key).cmp(ck_file_part(&b.canonical_key)))
            .then_with(|| a.canonical_key.cmp(&b.canonical_key))
    });
    merged.truncate(limit);
    merged
}

impl<B: GraphIndexView + 'static, D: GraphIndexView + 'static> BasePlusDeltaView<B, D> {
    fn base_archived_csr(&self) -> Option<&ArchivedCsrGraphSnapshot> {
        let any_base: &dyn Any = &self.base;
        if let Some(owned) = any_base.downcast_ref::<OwnedCsrView>() {
            return Some(owned.archived());
        }
        if let Some(mmap) = any_base.downcast_ref::<MmapCsrView>() {
            return Some(mmap.archived());
        }
        None
    }

    fn delta_archived_csr(&self) -> Option<&ArchivedCsrGraphSnapshot> {
        let any_delta: &dyn Any = &self.delta;
        if let Some(owned) = any_delta.downcast_ref::<OwnedCsrView>() {
            return Some(owned.archived());
        }
        if let Some(mmap) = any_delta.downcast_ref::<MmapCsrView>() {
            return Some(mmap.archived());
        }
        None
    }

    pub fn uses_native_csr_base_dispatch(&self) -> bool {
        self.base_archived_csr().is_some()
    }
}

impl<B: GraphIndexView + 'static, D: GraphIndexView + 'static> GraphIndexView for BasePlusDeltaView<B, D> {
    fn generation_id(&self) -> &str {
        &self.generation_id
    }

    fn source_revision(&self) -> Option<&str> {
        self.base.source_revision()
    }

    fn node_count(&self) -> usize {
        self.effective_node_count
    }

    fn edge_count(&self) -> usize {
        self.effective_edge_count
    }

    fn lookup_symbol(&self, canonical_key: &str) -> Option<GraphNodeRef> {
        let file_part = ck_file_part(canonical_key);
        if self.delta_files_set.contains(file_part) {
            return self
                .delta
                .lookup_symbol(canonical_key)
                .map(Self::remap_delta_node);
        }
        if self.shadowed_base_files.contains(file_part) {
            return None;
        }
        self.base
            .lookup_symbol(canonical_key)
            .map(Self::remap_base_node)
    }

    fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef> {
        if self.delta_files_set.contains(rel_path) {
            return self
                .delta
                .symbols_in_file(rel_path)
                .into_iter()
                .map(Self::remap_delta_node)
                .collect();
        }
        if self.shadowed_base_files.contains(rel_path) {
            return Vec::new();
        }
        self.base
            .symbols_in_file(rel_path)
            .into_iter()
            .map(Self::remap_base_node)
            .collect()
    }

    fn file_id(&self, rel_path: &str) -> Option<FileId> {
        if self.delta_files_set.contains(rel_path) {
            return self
                .delta
                .file_id(rel_path)
                .map(|fid| FileId(encode_delta_u32(fid.0)));
        }
        if self.shadowed_base_files.contains(rel_path) {
            return None;
        }
        self.base
            .file_id(rel_path)
            .map(|fid| FileId(encode_base_u32(fid.0)))
    }

    fn representative_symbol_in_file(&self, rel_path: &str) -> Option<GraphNodeRef> {
        if self.delta_files_set.contains(rel_path) {
            return self
                .delta
                .representative_symbol_in_file(rel_path)
                .map(Self::remap_delta_node);
        }
        if self.shadowed_base_files.contains(rel_path) {
            return None;
        }
        self.base
            .representative_symbol_in_file(rel_path)
            .map(Self::remap_base_node)
    }

    fn incoming_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        match decode_tagged_u32(node.0) {
            Some(DecodedId::Delta(raw)) => {
                if (raw as usize) >= self.delta_node_count {
                    return Vec::new();
                }
                self.delta
                    .incoming_edges(NodeId(raw))
                    .into_iter()
                    .map(|mut e| {
                        e.src = NodeId(encode_delta_u32(e.src.0));
                        e.dst = NodeId(encode_delta_u32(e.dst.0));
                        e
                    })
                    .collect()
            }
            Some(DecodedId::Base(raw)) => {
                let Some((raw_dst, _)) = self.decode_base_node_if_unshadowed(raw) else {
                    return Vec::new();
                };
                self.base
                    .incoming_edges(raw_dst)
                    .into_iter()
                    .filter_map(|mut e| {
                        let _ = self.decode_base_node_if_unshadowed(e.src.0)?;
                        e.src = NodeId(encode_base_u32(e.src.0));
                        e.dst = NodeId(encode_base_u32(e.dst.0));
                        Some(e)
                    })
                    .collect()
            }
            None => Vec::new(),
        }
    }

    fn outgoing_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        match decode_tagged_u32(node.0) {
            Some(DecodedId::Delta(raw)) => {
                if (raw as usize) >= self.delta_node_count {
                    return Vec::new();
                }
                self.delta
                    .outgoing_edges(NodeId(raw))
                    .into_iter()
                    .map(|mut e| {
                        e.src = NodeId(encode_delta_u32(e.src.0));
                        e.dst = NodeId(encode_delta_u32(e.dst.0));
                        e
                    })
                    .collect()
            }
            Some(DecodedId::Base(raw)) => {
                let Some((raw_src, _)) = self.decode_base_node_if_unshadowed(raw) else {
                    return Vec::new();
                };
                self.base
                    .outgoing_edges(raw_src)
                    .into_iter()
                    .filter_map(|mut e| {
                        let _ = self.decode_base_node_if_unshadowed(e.dst.0)?;
                        e.src = NodeId(encode_base_u32(e.src.0));
                        e.dst = NodeId(encode_base_u32(e.dst.0));
                        Some(e)
                    })
                    .collect()
            }
            None => Vec::new(),
        }
    }

    fn search_terms(&self, terms: &[String], limit: usize) -> Vec<SearchHit> {
        if terms.is_empty() || limit == 0 {
            return Vec::new();
        }
        let eff_limit = limit.min(self.effective_files.len());
        if eff_limit == 0 {
            return Vec::new();
        }
        let d_raw = self.delta.search_terms(terms, eff_limit);
        let mut d_sorted: Vec<(SearchHit, String)> = d_raw
            .into_iter()
            .filter_map(|h| {
                let n = self.delta.node_by_id(h.node_id)?;
                let rp = self.delta.file_path(n.file_id)?;
                Some((
                    SearchHit {
                        node_id: NodeId(encode_delta_u32(h.node_id.0)),
                        score: h.score,
                    },
                    rp,
                ))
            })
            .collect();
        d_sorted.sort_by(|a, b| {
            b.0.score
                .total_cmp(&a.0.score)
                .then_with(|| a.1.cmp(&b.1))
        });

        let mut out: Vec<SearchHit> = d_sorted
            .into_iter()
            .take(eff_limit)
            .map(|(h, _)| h)
            .collect();

        if out.len() < eff_limit {
            let rem = eff_limit - out.len();
            if let Some(arch) = self.base_archived_csr() {
                // Production CSR dispatch (Owned & Mmap): avoids base over-fetch and bounds output by `rem`.
                let b_raw = archived_search_terms_excluding(
                    arch,
                    terms,
                    rem,
                    &self.shadowed_existing_base_fids,
                );
                out.extend(b_raw.into_iter().map(|h| SearchHit {
                    node_id: NodeId(encode_base_u32(h.node_id.0)),
                    score: h.score,
                }));
            } else {
                let base_fetch = rem
                    .saturating_add(self.shadowed_existing_base_file_count)
                    .min(self.base_file_count);
                let b_raw = self.base.search_terms(terms, base_fetch);
                let mut b_sorted: Vec<(SearchHit, String)> = b_raw
                    .into_iter()
                    .filter_map(|h| {
                        let (_, n) = self.decode_base_node_if_unshadowed(h.node_id.0)?;
                        let rp = self.base.file_path(n.file_id)?;
                        Some((
                            SearchHit {
                                node_id: NodeId(encode_base_u32(h.node_id.0)),
                                score: h.score,
                            },
                            rp,
                        ))
                    })
                    .collect();
                b_sorted.sort_by(|a, b| {
                    b.0.score
                        .total_cmp(&a.0.score)
                        .then_with(|| a.1.cmp(&b.1))
                });
                out.extend(b_sorted.into_iter().take(rem).map(|(h, _)| h));
            }
        }
        out
    }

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
                external_coverage: None,
                unverified_external: false,
                upstream_truncated: false,
                upstream_saturated_or_truncated: false,
                scope_filter_applied_post_fetch: false,
            });
        }
        if self.delta_file_count > quota.max_corpus_files_scanned {
            return Err(PartitionedSearchError::CorpusBoundExceeded {
                partition: LexicalPartition::Delta,
                file_count: self.delta_file_count,
                limit: quota.max_corpus_files_scanned,
            });
        }
        if self.base_file_count > quota.max_corpus_files_scanned {
            return Err(PartitionedSearchError::CorpusBoundExceeded {
                partition: LexicalPartition::Base,
                file_count: self.base_file_count,
                limit: quota.max_corpus_files_scanned,
            });
        }

        let eff_fetch = quota.per_partition_raw_limit.min(quota.total_limit);
        if eff_fetch == 0 {
            let raw_zero = quota.per_partition_raw_limit == 0 && quota.total_limit > 0;
            return Ok(PartitionedSearchResult {
                hits: Vec::new(),
                delta_coverage: PartitionCoverage {
                    partition: LexicalPartition::Delta,
                    executed: false,
                    floor_requested: quota.min_delta_quota,
                    floor_satisfied: 0,
                    allocated_slots: 0,
                    raw_eligible_returned: 0,
                    exact_eligible_total: None,
                    fetch_limit: 0,
                    proven_truncated_at_fetch: false,
                    hit_cap_possibly_saturated: true,
                    raw_fetch_limit_zero: raw_zero,
                    floor_limited_by_raw_fetch: quota.min_delta_quota > 0,
                    scope_filter_applied_post_fetch: false,
                },
                base_coverage: PartitionCoverage {
                    partition: LexicalPartition::Base,
                    executed: false,
                    floor_requested: quota.min_base_quota,
                    floor_satisfied: 0,
                    allocated_slots: 0,
                    raw_eligible_returned: 0,
                    exact_eligible_total: None,
                    fetch_limit: 0,
                    proven_truncated_at_fetch: false,
                    hit_cap_possibly_saturated: true,
                    raw_fetch_limit_zero: raw_zero,
                    floor_limited_by_raw_fetch: quota.min_base_quota > 0,
                    scope_filter_applied_post_fetch: false,
                },
                external_coverage: None,
                unverified_external: false,
                upstream_truncated: quota.total_limit == 0,
                upstream_saturated_or_truncated: true,
                scope_filter_applied_post_fetch: false,
            });
        }

        let mut scope_post_fetch = false;
        let (d_cand, d_eligible_total) = if let Some(arch) = self.delta_archived_csr() {
            let (raw, elig) = archived_search_terms_excluding_scoped(
                arch,
                terms,
                eff_fetch,
                &[],
                scope,
                LexicalPartition::Delta,
            )?;
            let mapped = raw
                .into_iter()
                .map(|(h, fid, rp)| {
                    (
                        SearchHit {
                            node_id: NodeId(encode_delta_u32(h.node_id.0)),
                            score: h.score,
                        },
                        Some(FileId(encode_delta_u32(fid.0))),
                        rp,
                    )
                })
                .collect();
            (mapped, Some(elig))
        } else {
            scope_post_fetch = true;
            let raw = self.delta.search_terms(terms, eff_fetch);
            let mut filtered: Vec<(SearchHit, Option<FileId>, String)> = Vec::new();
            for h in raw {
                let n = self.delta.node_by_id(h.node_id);
                let rp = n
                    .as_ref()
                    .and_then(|nr| self.delta.file_path(nr.file_id))
                    .unwrap_or_else(|| format!("<unknown_delta_node_{}>", h.node_id.0));
                if !h.score.is_finite() || h.score < 0.0 {
                    return Err(PartitionedSearchError::InvalidLexicalScore {
                        partition: LexicalPartition::Delta,
                        rel_path: rp,
                        bits: h.score.to_bits(),
                    });
                }
                if let Some(pfx) = scope {
                    if !rp.starts_with(pfx) {
                        continue;
                    }
                }
                filtered.push((
                    SearchHit {
                        node_id: NodeId(encode_delta_u32(h.node_id.0)),
                        score: h.score,
                    },
                    n.map(|nr| FileId(encode_delta_u32(nr.file_id.0))),
                    rp,
                ));
            }
            filtered.sort_by(|a, b| {
                b.0.score
                    .total_cmp(&a.0.score)
                    .then_with(|| a.2.cmp(&b.2))
            });
            filtered.truncate(eff_fetch);
            (filtered, None)
        };

        let (b_cand, b_eligible_total) = if let Some(arch) = self.base_archived_csr() {
            let (raw, elig) = archived_search_terms_excluding_scoped(
                arch,
                terms,
                eff_fetch,
                &self.shadowed_existing_base_fids,
                scope,
                LexicalPartition::Base,
            )?;
            let mapped = raw
                .into_iter()
                .map(|(h, fid, rp)| {
                    (
                        SearchHit {
                            node_id: NodeId(encode_base_u32(h.node_id.0)),
                            score: h.score,
                        },
                        Some(FileId(encode_base_u32(fid.0))),
                        rp,
                    )
                })
                .collect();
            (mapped, Some(elig))
        } else {
            scope_post_fetch = true;
            let base_fetch = eff_fetch
                .saturating_add(self.shadowed_existing_base_file_count)
                .min(self.base_file_count);
            let raw = self.base.search_terms(terms, base_fetch);
            let mut filtered: Vec<(SearchHit, Option<FileId>, String)> = Vec::new();
            for h in raw {
                let Some((_, n)) = self.decode_base_node_if_unshadowed(h.node_id.0) else {
                    continue;
                };
                let rp = self
                    .base
                    .file_path(n.file_id)
                    .unwrap_or_else(|| format!("<unknown_base_node_{}>", h.node_id.0));
                if !h.score.is_finite() || h.score < 0.0 {
                    return Err(PartitionedSearchError::InvalidLexicalScore {
                        partition: LexicalPartition::Base,
                        rel_path: rp,
                        bits: h.score.to_bits(),
                    });
                }
                if let Some(pfx) = scope {
                    if !rp.starts_with(pfx) {
                        continue;
                    }
                }
                filtered.push((
                    SearchHit {
                        node_id: NodeId(encode_base_u32(h.node_id.0)),
                        score: h.score,
                    },
                    Some(FileId(encode_base_u32(n.file_id.0))),
                    rp,
                ));
            }
            filtered.sort_by(|a, b| {
                b.0.score
                    .total_cmp(&a.0.score)
                    .then_with(|| a.2.cmp(&b.2))
            });
            filtered.truncate(eff_fetch);
            (filtered, None)
        };

        allocate_two_way_partition_hits(TwoWayPartitionAllocInput {
            d_cand,
            b_cand,
            d_eligible_total,
            b_eligible_total,
            d_executed: true,
            b_executed: true,
            scope_post_fetch,
            quota,
            eff_fetch,
            terms_empty: false,
        })
    }

    fn stored_docstring_capability(&self) -> CapabilitySupport {
        if self.base_archived_csr().is_some() && self.delta_archived_csr().is_some() {
            CapabilitySupport::Supported
        } else {
            CapabilitySupport::Unsupported
        }
    }

    fn search_stored_docstrings(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        limits: &DocstringSearchLimits,
    ) -> Result<DocstringSearchResult, DocstringSearchError> {
        let query_terms = normalize_docstring_query_terms(terms, scope_prefix, limits)?;
        let (Some(delta_arch), Some(base_arch)) =
            (self.delta_archived_csr(), self.base_archived_csr())
        else {
            return Ok(DocstringSearchResult::unsupported());
        };
        if query_terms.is_empty() {
            return Ok(DocstringSearchResult {
                capability_support: CapabilitySupport::Supported,
                status: DocstringScanStatus::CompleteScan,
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
            });
        }
        if limits.max_file_candidates == 0 {
            return Ok(DocstringSearchResult {
                capability_support: CapabilitySupport::Supported,
                status: DocstringScanStatus::BudgetLimited,
                hits: Vec::new(),
                limit_hit: Some(DocstringLimitHit::MaxFileCandidates),
                nodes_inspected: 0,
                non_empty_docstrings_inspected: 0,
                docstring_bytes_inspected: 0,
                per_node_truncations: 0,
                raw_matches_observed: 0,
                matching_files_observed: 0,
                truncated_file_candidates: 0,
                estimated_returned_bytes: 0,
            });
        }
        let mut state = DocstringScanState::new(*limits, query_terms);
        state.scan_partition(
            delta_arch,
            &[],
            scope_prefix,
            DocstringPartition::Delta,
            encode_delta_u32,
        )?;
        state.scan_partition(
            base_arch,
            &self.shadowed_existing_base_fids,
            scope_prefix,
            DocstringPartition::Base,
            encode_base_u32,
        )?;
        state.finalize()
    }

    fn file_capability(&self, rel_path: &str) -> Option<FileCapability> {
        if self.delta_files_set.contains(rel_path) {
            return self.delta.file_capability(rel_path);
        }
        if self.shadowed_base_files.contains(rel_path) {
            return None;
        }
        self.base.file_capability(rel_path)
    }

    fn capabilities(&self) -> GraphViewCapabilities {
        self.capabilities
    }

    fn file_count(&self) -> usize {
        self.effective_files.len()
    }

    fn file_path(&self, file_id: FileId) -> Option<String> {
        match decode_tagged_u32(file_id.0) {
            Some(DecodedId::Delta(raw)) => {
                if (raw as usize) >= self.delta_file_count {
                    return None;
                }
                self.delta.file_path(FileId(raw))
            }
            Some(DecodedId::Base(raw)) => {
                if (raw as usize) >= self.base_file_count {
                    return None;
                }
                if self
                    .shadowed_existing_base_fids
                    .get(raw as usize)
                    .copied()
                    .unwrap_or(true)
                {
                    return None;
                }
                self.base.file_path(FileId(raw))
            }
            None => None,
        }
    }

    fn files(&self) -> Vec<String> {
        self.effective_files.clone()
    }

    fn files_with_prefix(&self, prefix: &str, limit: usize) -> Vec<String> {
        if limit == 0 || self.effective_files.is_empty() {
            return Vec::new();
        }
        let start = if prefix.is_empty() {
            0
        } else {
            self.effective_files
                .partition_point(|p| p.as_str() < prefix)
        };
        let mut out = Vec::new();
        for p in &self.effective_files[start..] {
            if !prefix.is_empty() && !p.starts_with(prefix) {
                break;
            }
            out.push(p.clone());
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    fn node_by_id(&self, node: NodeId) -> Option<GraphNodeRef> {
        match decode_tagged_u32(node.0) {
            Some(DecodedId::Delta(raw)) => {
                if (raw as usize) >= self.delta_node_count {
                    return None;
                }
                self.delta
                    .node_by_id(NodeId(raw))
                    .map(Self::remap_delta_node)
            }
            Some(DecodedId::Base(raw)) => {
                let (_, n) = self.decode_base_node_if_unshadowed(raw)?;
                Some(Self::remap_base_node(n))
            }
            None => None,
        }
    }

    fn lookup_symbols_by_name(&self, name: &str, limit: usize) -> Vec<GraphNodeRef> {
        if name.is_empty() || limit == 0 {
            return Vec::new();
        }
        let eff_limit = limit.min(self.effective_node_count);
        if eff_limit == 0 {
            return Vec::new();
        }
        let b_hits = if let Some(arch) = self.base_archived_csr() {
            archived_lookup_symbols_by_name_excluding(
                arch,
                name,
                eff_limit,
                &self.shadowed_existing_base_fids,
            )
            .into_iter()
            .map(Self::remap_base_node)
            .collect()
        } else {
            self.base_lookup_name_bounded(name, eff_limit)
        };
        let d_hits = self
            .delta
            .lookup_symbols_by_name(name, eff_limit)
            .into_iter()
            .map(Self::remap_delta_node);
        merge_sorted_name_hits(b_hits.into_iter(), d_hits, eff_limit)
    }

    fn lookup_symbols_by_prefix(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef> {
        if prefix.is_empty() || limit == 0 {
            return Vec::new();
        }
        let eff_limit = limit.min(self.effective_node_count);
        if eff_limit == 0 {
            return Vec::new();
        }
        let b_hits = if let Some(arch) = self.base_archived_csr() {
            archived_lookup_symbols_by_prefix_excluding(
                arch,
                prefix,
                eff_limit,
                &self.shadowed_existing_base_fids,
            )
            .into_iter()
            .map(Self::remap_base_node)
            .collect()
        } else {
            self.base_lookup_prefix_bounded(prefix, eff_limit)
        };
        let d_hits = self
            .delta
            .lookup_symbols_by_prefix(prefix, eff_limit)
            .into_iter()
            .map(Self::remap_delta_node);
        merge_sorted_prefix_hits(b_hits.into_iter(), d_hits, eff_limit)
    }

    fn community_names(&self) -> Vec<String> {
        if self.is_dirty_overlay {
            Vec::new()
        } else {
            self.base.community_names()
        }
    }

    fn node_community_id(&self, node: NodeId) -> Option<u32> {
        if self.is_dirty_overlay {
            return None;
        }
        match decode_tagged_u32(node.0) {
            Some(DecodedId::Base(raw)) => {
                let (nid, _) = self.decode_base_node_if_unshadowed(raw)?;
                self.base.node_community_id(nid)
            }
            _ => None,
        }
    }

    fn file_community_id(&self, rel_path: &str) -> Option<u32> {
        if self.is_dirty_overlay || self.shadowed_base_files.contains(rel_path) {
            return None;
        }
        self.base.file_community_id(rel_path)
    }

    fn node_ast_fp(&self, node: NodeId) -> NodeAstFp {
        match decode_tagged_u32(node.0) {
            Some(DecodedId::Delta(raw)) => {
                if (raw as usize) >= self.delta_node_count {
                    return NodeAstFp::NodeNotFound;
                }
                self.delta.node_ast_fp(NodeId(raw))
            }
            Some(DecodedId::Base(raw)) => {
                let Some((nid, _)) = self.decode_base_node_if_unshadowed(raw) else {
                    return NodeAstFp::NodeNotFound;
                };
                self.base.node_ast_fp(nid)
            }
            None => NodeAstFp::NodeNotFound,
        }
    }

    fn unresolved_items_in_file(&self, rel_path: &str) -> FileUnresolvedItems {
        if self.delta_files_set.contains(rel_path) {
            return self.delta.unresolved_items_in_file(rel_path);
        }
        if self.shadowed_base_files.contains(rel_path) {
            return FileUnresolvedItems::Unavailable {
                known_count: None,
                reason: UnresolvedItemsUnavailableReason::FileNotIndexed,
            };
        }
        self.base.unresolved_items_in_file(rel_path)
    }

    fn bounded_adjacency_capability(&self) -> CapabilitySupport {
        if self.base_archived_csr().is_some() && self.delta_archived_csr().is_some() {
            CapabilitySupport::Supported
        } else {
            CapabilitySupport::Unsupported
        }
    }

    fn edges_bounded(
        &self,
        node: NodeId,
        direction: EdgeDirection,
        budgets: &BoundedEdgeQueryBudgets,
        aggregate: &mut AggregateImpactBudgetState,
    ) -> BoundedEdgesResult {
        let (Some(base_arch), Some(delta_arch)) =
            (self.base_archived_csr(), self.delta_archived_csr())
        else {
            return BoundedEdgesResult {
                capability_support: CapabilitySupport::Unsupported,
                edges: Vec::new(),
                raw_records_inspected: 0,
                unique_edges_observed_before_limit: 0,
                truncated_by_raw_budget: false,
                truncated_by_edge_limit: false,
                ordering_scope: OrderingScope::BoundedObservedSubsetOnly,
                completeness_status: ImpactCompletenessStatus::UnsupportedByView,
                shadowed_records_filtered: 0,
            };
        };

        let empty_completeness = if self.is_dirty_overlay {
            ImpactCompletenessStatus::PartialDirtyTopology
        } else {
            ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView
        };

        match decode_tagged_u32(node.0) {
            Some(DecodedId::Delta(raw)) => {
                if (raw as usize) >= self.delta_node_count {
                    return BoundedEdgesResult {
                        capability_support: CapabilitySupport::Supported,
                        edges: Vec::new(),
                        raw_records_inspected: 0,
                        unique_edges_observed_before_limit: 0,
                        truncated_by_raw_budget: false,
                        truncated_by_edge_limit: false,
                        ordering_scope: OrderingScope::CompleteObservedOrder,
                        completeness_status: empty_completeness,
                        shadowed_records_filtered: 0,
                    };
                }
                archived_edges_bounded_excluding(
                    delta_arch,
                    NodeId(raw),
                    direction,
                    budgets,
                    aggregate,
                    &[],
                    self.is_dirty_overlay,
                    encode_delta_u32,
                )
            }
            Some(DecodedId::Base(raw)) => {
                let Some((raw_node, _)) = self.decode_base_node_if_unshadowed(raw) else {
                    return BoundedEdgesResult {
                        capability_support: CapabilitySupport::Supported,
                        edges: Vec::new(),
                        raw_records_inspected: 0,
                        unique_edges_observed_before_limit: 0,
                        truncated_by_raw_budget: false,
                        truncated_by_edge_limit: false,
                        ordering_scope: OrderingScope::CompleteObservedOrder,
                        completeness_status: empty_completeness,
                        shadowed_records_filtered: 0,
                    };
                };
                archived_edges_bounded_excluding(
                    base_arch,
                    raw_node,
                    direction,
                    budgets,
                    aggregate,
                    &self.shadowed_existing_base_fids,
                    self.is_dirty_overlay,
                    encode_base_u32,
                )
            }
            None => BoundedEdgesResult {
                capability_support: CapabilitySupport::Supported,
                edges: Vec::new(),
                raw_records_inspected: 0,
                unique_edges_observed_before_limit: 0,
                truncated_by_raw_budget: false,
                truncated_by_edge_limit: false,
                ordering_scope: OrderingScope::CompleteObservedOrder,
                completeness_status: empty_completeness,
                shadowed_records_filtered: 0,
            },
        }
    }

    fn symbols_in_file_bounded(&self, rel_path: &str, max_symbols: usize) -> BoundedSymbolsResult {
        let (Some(base_arch), Some(delta_arch)) =
            (self.base_archived_csr(), self.delta_archived_csr())
        else {
            return BoundedSymbolsResult {
                capability_support: CapabilitySupport::Unsupported,
                symbols: Vec::new(),
                total_symbols_in_file: None,
                truncated: false,
            };
        };
        if self.delta_files_set.contains(rel_path) {
            return archived_symbols_in_file_bounded(
                delta_arch,
                rel_path,
                max_symbols,
                encode_delta_u32,
            );
        }
        if self.shadowed_base_files.contains(rel_path) {
            return BoundedSymbolsResult {
                capability_support: CapabilitySupport::Supported,
                symbols: Vec::new(),
                total_symbols_in_file: Some(0),
                truncated: false,
            };
        }
        archived_symbols_in_file_bounded(base_arch, rel_path, max_symbols, encode_base_u32)
    }

    fn file_community_with_provenance(&self, rel_path: &str) -> Option<FileCommunityWithProvenance> {
        let is_deleted_or_rejected = (self.shadowed_base_files.contains(rel_path)
            || self.unsupported_or_rejected_dirty_paths.contains(rel_path))
            && !self.delta_files_set.contains(rel_path);
        if is_deleted_or_rejected {
            return None;
        }
        let names = self.base.community_names();
        if names.is_empty() {
            return None;
        }
        let cid = self.base.file_community_id(rel_path).filter(|&c| c > 0)?;
        let community_name = (cid as usize)
            .checked_sub(1)
            .and_then(|i| names.get(i).cloned());
        let provenance = if self.delta_files_set.contains(rel_path) {
            CommunityProvenance::InheritedBaseDirtyExistingFile
        } else {
            CommunityProvenance::CurrentBaseSnapshot
        };
        Some(FileCommunityWithProvenance {
            community_id: cid,
            community_name,
            provenance,
        })
    }

    fn community_peers_bounded(
        &self,
        rel_path: &str,
        scope: &CommunityPeerScope,
        max_peers: usize,
        max_file_records_inspected: usize,
    ) -> CommunityPeersResult {
        let Some(base_arch) = self.base_archived_csr() else {
            return CommunityPeersResult {
                seed_rel_path: rel_path.to_string(),
                community_id: None,
                community_name: None,
                status: CommunityPeerStatus::Unsupported,
                peers: Vec::new(),
                file_records_inspected: 0,
                truncated: false,
                truncation_reason: None,
            };
        };
        let allow_shadowed_seed = self.delta_files_set.contains(rel_path);
        archived_community_peers_bounded(
            base_arch,
            rel_path,
            &self.shadowed_existing_base_fids,
            allow_shadowed_seed,
            scope,
            max_peers,
            max_file_records_inspected,
            encode_base_u32,
            |_| CommunityProvenance::CurrentBaseSnapshot,
        )
    }

    fn file_rationale_with_provenance(&self, rel_path: &str) -> Vec<RationaleProvenanceEntry> {
        let is_deleted_or_rejected = (self.shadowed_base_files.contains(rel_path)
            || self.unsupported_or_rejected_dirty_paths.contains(rel_path))
            && !self.delta_files_set.contains(rel_path);
        if is_deleted_or_rejected {
            return Vec::new();
        }
        if !self.delta_files_set.contains(rel_path) {
            return self
                .base_archived_csr()
                .map(|b| archived_file_rationale_entries(b, rel_path))
                .unwrap_or_default();
        }
        let Some(delta_arch) = self.delta_archived_csr() else {
            return Vec::new();
        };

        let delta_entries = archived_file_rationale_entries(delta_arch, rel_path);
        let delta_syms: BTreeMap<String, GraphNodeRef> = self
            .delta
            .symbols_in_file(rel_path)
            .into_iter()
            .map(|n| (n.canonical_key.clone(), n))
            .collect();
        let base_syms: BTreeMap<String, GraphNodeRef> = self
            .base
            .symbols_in_file(rel_path)
            .into_iter()
            .map(|n| (n.canonical_key.clone(), n))
            .collect();
        let base_entries: BTreeMap<String, RationaleProvenanceEntry> = self
            .base_archived_csr()
            .map(|b| archived_file_rationale_entries(b, rel_path))
            .unwrap_or_default()
            .into_iter()
            .map(|e| (e.canonical_key.clone(), e))
            .collect();

        let mut out = Vec::new();
        let mut delta_keys = BTreeSet::new();
        for mut de in delta_entries {
            delta_keys.insert(de.canonical_key.clone());
            let verified_unchanged = if de.symbol_kind != "module" {
                let base_matches_text = base_entries
                    .get(&de.canonical_key)
                    .is_some_and(|be| !be.rationale_text.is_empty() && be.rationale_text == de.rationale_text);
                if base_matches_text {
                    let delta_fp = delta_syms
                        .get(&de.canonical_key)
                        .map(|n| self.delta.node_ast_fp(n.id));
                    let base_fp = base_syms
                        .get(&de.canonical_key)
                        .map(|n| self.base.node_ast_fp(n.id));
                    matches!(
                        (base_fp, delta_fp),
                        (
                            Some(NodeAstFp::Prefix64PreFilterOnly { prefix: p1 }),
                            Some(NodeAstFp::Prefix64PreFilterOnly { prefix: p2 })
                        ) if p1 == p2 && p1 != [0u8; 8]
                    )
                } else {
                    false
                }
            } else {
                false
            };

            if verified_unchanged {
                de.provenance = RationaleProvenanceKind::CurrentVerifiedUnchangedContent;
                de.is_current = true;
            } else {
                de.provenance = RationaleProvenanceKind::CurrentDirtyBufferDocstring;
                de.is_current = true;
            }
            out.push(de);
        }

        // Any base rationale on a still-existing symbol whose docstring was removed in the dirty
        // buffer is surfaced strictly as HistoricalBaseNonCurrent (is_current: false); deleted
        // symbols and suppressed files remain completely suppressed.
        for (ck, mut be) in base_entries {
            if !delta_keys.contains(&ck) && delta_syms.contains_key(&ck) {
                be.provenance = RationaleProvenanceKind::HistoricalBaseNonCurrent;
                be.is_current = false;
                out.push(be);
            }
        }
        out
    }
}

fn validate_partition_files<V: GraphIndexView>(v: &V) -> Result<Vec<String>, DeltaViewError> {
    let fc = v.file_count();
    let files = v.files();
    if files.len() != fc {
        return Err(DeltaViewError::UnsortedOrDuplicateFiles {
            reason: format!("files().len() {} != file_count() {}", files.len(), fc),
        });
    }
    for (idx, p) in files.iter().enumerate() {
        validate_normalized_rel_path(p)?;
        if idx > 0 && files[idx - 1] >= *p {
            return Err(DeltaViewError::UnsortedOrDuplicateFiles {
                reason: format!("'{}' >= '{}'", files[idx - 1], p),
            });
        }
        let actual = v.file_path(FileId(idx as u32));
        if actual.as_deref() != Some(p.as_str()) {
            return Err(DeltaViewError::DenseFileIdInvariantViolated {
                index: idx,
                expected: p.clone(),
                actual,
            });
        }
    }
    if v.file_path(FileId(fc as u32)).is_some() {
        return Err(DeltaViewError::InvalidExternalFileId {
            file_id: fc as u32,
            file_count: fc,
        });
    }
    Ok(files)
}

fn validate_partition_nodes<V: GraphIndexView>(
    v: &V,
    files: &[String],
) -> Result<BTreeSet<String>, DeltaViewError> {
    let nc = v.node_count();
    let fc = files.len();
    let mut seen_keys = BTreeSet::new();
    for nid in 0..nc {
        let Some(node) = v.node_by_id(NodeId(nid as u32)) else {
            return Err(DeltaViewError::InvalidExternalNodeId {
                node_id: nid as u32,
                node_count: nc,
            });
        };
        if (node.id.0 >> 30) != 0 || node.id.0 as usize != nid {
            return Err(DeltaViewError::InvalidExternalNodeId {
                node_id: node.id.0,
                node_count: nc,
            });
        }
        if (node.file_id.0 >> 30) != 0 || (node.file_id.0 as usize) >= fc {
            return Err(DeltaViewError::InvalidExternalFileId {
                file_id: node.file_id.0,
                file_count: fc,
            });
        }
        let expected_prefix = format!("{}::", files[node.file_id.0 as usize]);
        if !node.canonical_key.starts_with(&expected_prefix) {
            return Err(DeltaViewError::InvalidCanonicalKey {
                canonical_key: node.canonical_key,
                expected_prefix,
            });
        }
        if !seen_keys.insert(node.canonical_key.clone()) {
            return Err(DeltaViewError::DuplicateCanonicalKey {
                canonical_key: node.canonical_key,
            });
        }
    }
    Ok(seen_keys)
}

/// Observable-field content binding for external `GraphIndexView` instances (`S02`).
/// Covers: `generation_id()`, `source_revision()`, sorted `files()`, per-file `symbols_in_file()`
/// `(canonical_key, start_line, end_line)`, and per-node `outgoing_edges()` `(relation, confidence, dst)`.
/// Does not attest unobservable backing data outside the `GraphIndexView` trait.
pub fn compute_external_view_content_binding(v: &dyn GraphIndexView) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"jev-l2-ext-base-binding-v1\0");
    let gen_id = v.generation_id();
    h.update(&(gen_id.len() as u32).to_le_bytes());
    h.update(gen_id.as_bytes());
    let rev = v.source_revision().unwrap_or("");
    h.update(&(rev.len() as u32).to_le_bytes());
    h.update(rev.as_bytes());
    let files = v.files();
    h.update(&(files.len() as u64).to_le_bytes());
    for f in &files {
        h.update(&(f.len() as u32).to_le_bytes());
        h.update(f.as_bytes());
        let syms = v.symbols_in_file(f);
        h.update(&(syms.len() as u64).to_le_bytes());
        for s in syms {
            h.update(&(s.canonical_key.len() as u32).to_le_bytes());
            h.update(s.canonical_key.as_bytes());
            h.update(&(s.start_line as u64).to_le_bytes());
            h.update(&(s.end_line as u64).to_le_bytes());
            let edges = v.outgoing_edges(s.id);
            h.update(&(edges.len() as u64).to_le_bytes());
            for e in edges {
                h.update(&[rel_u8(e.relation), conf_u8(e.confidence)]);
                h.update(&e.dst.0.to_le_bytes());
            }
        }
    }
    hex::encode(h.finalize().as_bytes())
}

pub fn compute_external_base_content_binding(v: &dyn GraphIndexView) -> String {
    compute_external_view_content_binding(v)
}

fn rel_u8(r: RelationKind) -> u8 {
    match r {
        RelationKind::Calls => 0,
        RelationKind::ImportsFrom => 1,
        RelationKind::Inherits => 2,
        RelationKind::References => 3,
        RelationKind::IndirectCall => 4,
        RelationKind::RationaleFor => 5,
    }
}

fn conf_u8(c: Confidence) -> u8 {
    match c {
        Confidence::Extracted => 0,
        Confidence::Inferred => 1,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn compute_effective_generation_id_v2(
    base_generation_id: &str,
    source_revision: Option<&str>,
    base_payload_binding_hex: &str,
    delta_payload_binding_hex: &str,
    shadowed_base_files: &BTreeSet<String>,
    dirty_change_set_digest_hex: &str,
    enabled_langs_mask: u32,
    resolution_profile_id: u32,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"jev-l2-delta-gen-v2\0");
    for s in [
        base_generation_id,
        source_revision.unwrap_or(""),
        base_payload_binding_hex,
        delta_payload_binding_hex,
    ] {
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    h.update(&(shadowed_base_files.len() as u64).to_le_bytes());
    for p in shadowed_base_files {
        h.update(&(p.len() as u32).to_le_bytes());
        h.update(p.as_bytes());
    }
    h.update(&(dirty_change_set_digest_hex.len() as u32).to_le_bytes());
    h.update(dirty_change_set_digest_hex.as_bytes());
    h.update(&enabled_langs_mask.to_le_bytes());
    h.update(&resolution_profile_id.to_le_bytes());
    let hex16 = hex::encode(&h.finalize().as_bytes()[..16]);
    format!("{base_generation_id}+delta:{hex16}")
}

/// Development-measurement trace for the temporary dirty-overlay adapter.
/// Values are logical governor admissions/envelopes unless their names say
/// otherwise; they are not byte-exact physical allocator measurements.
#[doc(hidden)]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DirtyOverlayResourceTrace {
    pub captured_inventory_bytes: u64,
    pub source_clone_admission_bytes: u64,
    pub legacy_ir_envelope_bytes: u64,
    pub persistent_after_compact_conversion_bytes: u64,
    pub transient_after_legacy_release_bytes: u64,
    pub persistent_before_csr_compile_bytes: u64,
    pub transient_before_csr_compile_bytes: u64,
    pub csr_output_upper_bytes: u64,
    pub csr_construction_scratch_upper_bytes: u64,
    pub csr_retained_output_bytes: u64,
    pub serialization_scratch_upper_bytes: u64,
    pub serialization_frame_bytes: u64,
    pub validation_held_transient_bytes: u64,
    pub retained_view_bytes: u64,
    #[cfg(all(test, feature = "lang-go"))]
    test_waiters: WaiterControl,

}

#[cfg(all(test, feature = "lang-go"))]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct WaiterControl {
    digest: [u8; 32],
    go_keys: usize,
    go_bytes: usize,
    go_memberships: usize,
}

#[cfg(all(test, feature = "lang-go"))]
fn waiter_control<'a>(
    groups: impl Iterator<Item = (&'a str, impl ExactSizeIterator<Item = &'a str>)>,
) -> WaiterControl {
    let mut facts = WaiterControl::default();
    let mut hash = blake3::Hasher::new();
    for (key, members) in groups {
        hash.update(&(key.len() as u64).to_le_bytes());
        hash.update(key.as_bytes());
        hash.update(&(members.len() as u64).to_le_bytes());
        if let Some(raw) = key.strip_prefix("go:") {
            facts.go_keys += 1;
            facts.go_bytes += raw.len();
            facts.go_memberships += members.len();
        }
        for file in members {
            hash.update(&(file.len() as u64).to_le_bytes());
            hash.update(file.as_bytes());
        }
    }
    facts.digest = *hash.finalize().as_bytes();
    facts
}


fn overlay_unbounded_production_resource_config() -> crate::resource::ResourceBudgetConfig {
    let mut config = crate::resource::ResourceBudgetConfig::default();
    // compile_dirty_overlay previously performed no governor admission at all.
    // The production entrypoint preserves its prior unlimited logical ceilings.
    // The independent OverlayBudgets still govern accepted dirty changes.
    // Development measurement uses the explicit finite test-support entrypoint.
    config.max_working_buffer_bytes = u64::MAX;
    config.max_managed_allocation_bytes = u64::MAX;
    config.max_disk_bytes = u64::MAX;
    config
}

#[allow(dead_code)]
fn overlay_capacity_overflow() -> crate::resource::ResourceBudgetError {
    overlay_capacity_overflow_for("legacy-ir-envelope")
}

#[allow(dead_code)]
fn overlay_capacity_overflow_for(resource: &'static str) -> crate::resource::ResourceBudgetError {
    crate::resource::ResourceBudgetError::CapacityArithmeticOverflow {
        phase: "dirty-overlay",
        resource,
    }
}

/// Checked-arithmetic helpers for overlay admission accounting. Every overflow
/// is a typed `CapacityArithmeticOverflow`, never a wrap, saturation, or panic.
#[allow(dead_code)]
fn checked_add_u64(
    a: u64,
    b: u64,
    resource: &'static str,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    a.checked_add(b)
        .ok_or_else(|| overlay_capacity_overflow_for(resource))
}

#[allow(dead_code)]
fn checked_mul_u64(
    a: u64,
    b: u64,
    resource: &'static str,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    a.checked_mul(b)
        .ok_or_else(|| overlay_capacity_overflow_for(resource))
}

/// Upper bound for the B-tree container blocks of one `BTreeMap`/`BTreeSet`
/// with `entries` entries of `entry_size` bytes per slot
/// (S2D-REMEDIATION-02 D-R1-1).
///
/// Derivation (measured on this toolchain with a counting allocator, and
/// matching std's B-tree node layout `header + B * slot`):
/// a leaf block holds `B = 11` slots behind a 16-byte header
/// (`(String, Vec<u8>)`: 16 + 11*48 = 544 bytes; `String` set:
/// 16 + 11*24 = 280 bytes — both measured exactly), and an internal block
/// additionally holds `B + 1` child pointers (`leaf + 96` bytes; measured
/// 640 and 376 respectively). Non-root blocks hold at least 5 entries
/// (minimum fill after splits), so the number of leaf blocks is at most
/// `ceil(entries / 5)` and each internal level has at most one fifth as
/// many blocks as the level below. The block allocation therefore exists
/// in full from the first entry — an amortized per-entry allowance alone
/// under-covers one-entry maps (the D-R1-1 counterexample: 544-byte block
/// vs 96 bytes of per-entry allowance). Block sizes already include the
/// per-entry key/value object slots, so callers add only heap contents
/// (key/content bytes) on top of this bound. Empty containers allocate
/// no block.
#[allow(dead_code)]
#[cfg(test)]
fn btree_container_upper(
    entries: u64,
    entry_size: u64,
    resource: &'static str,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    if entries == 0 {
        return Ok(0);
    }
    // Header = parent pointer + length word = 2 * usize; internal blocks
    // add (BRANCHING + 1) child pointers. Pointer-sized components come
    // from `size_of` so the formula tracks 32/64-bit targets; BRANCHING
    // and MIN_FILL are the pinned-toolchain (rust-toolchain.toml channel
    // 1.100.0) std B-tree layout constants measured above — on the pinned
    // toolchain they are exact, and larger-branching std variants would
    // only split later (fewer blocks), while smaller-branching variants
    // produce smaller blocks.
    let header = checked_mul_u64(2, std::mem::size_of::<usize>() as u64, resource)?;
    let ptr = std::mem::size_of::<usize>() as u64;
    const BRANCHING: u64 = 11;
    const MIN_FILL: u64 = 5;
    let leaf_block = checked_add_u64(
        header,
        checked_mul_u64(BRANCHING, entry_size, resource)?,
        resource,
    )?;
    let internal_block = checked_add_u64(
        leaf_block,
        checked_mul_u64(BRANCHING + 1, ptr, resource)?,
        resource,
    )?;
    let ceil_div = |a: u64, b: u64| -> u64 { a.div_ceil(b) };
    // A root leaf holds up to BRANCHING entries in the single first block
    // (measured: 1..=11 entries all allocate exactly one 544-byte leaf);
    // beyond that, minimum fill bounds the leaf count.
    let leaves = if entries <= BRANCHING {
        1
    } else {
        ceil_div(entries, MIN_FILL)
    };
    let mut total = checked_mul_u64(leaves, leaf_block, resource)?;
    let mut level_nodes = leaves;
    while level_nodes > 1 {
        level_nodes = ceil_div(level_nodes, MIN_FILL);
        total = checked_add_u64(
            total,
            checked_mul_u64(level_nodes, internal_block, resource)?,
            resource,
        )?;
    }
    Ok(total)
}

/// Actual byte lengths of every caller-controlled input that enters the
/// temporary dirty-overlay adapter, computed once with checked arithmetic.
/// Path lengths are UTF-8 byte lengths (`str::len`), so multi-byte Unicode
/// paths are accounted by their true byte count. No arbitrary path-length
/// limit is imposed anywhere in this accounting.
#[allow(dead_code)]
#[cfg(test)]
struct OverlayInputAccounting {
    /// Sum of upserted source content bytes (`S`).
    source_content_bytes: u64,
    /// Sum of upsert path-key bytes (`P_up`): the keys cloned by
    /// `upserted_sources()` and routed into the builder.
    upsert_path_bytes: u64,
    /// Sum of path bytes in the changeset shadowed-path set. The set holds
    /// one clone of every op key (upserts, tombstones, and both sides of a
    /// rename), and it stays alive for the whole compilation.
    shadowed_path_bytes: u64,
    /// Number of upserted source files (`F`).
    upsert_count: u64,
    /// Number of normalized ops (upserts plus tombstones).
    op_count: u64,
    /// Sum of manifest key bytes (`Mk`).
    manifest_key_bytes: u64,
    /// Sum of manifest value bytes (`Mv`).
    manifest_value_bytes: u64,
    /// Number of manifests.
    manifest_count: u64,
    /// Longest upsert path length (`P_max`).
    max_path_bytes: u64,
    /// `A = sum over upserts of (content_len + 1) * path_len`. Per file, the
    /// number of nodes (module plus at most one per source byte), import
    /// occurrences, unresolved references, and waiter memberships anchored
    /// in that file are each at most `content_len + 1`, so `A` bounds the
    /// total path-byte repetitions of all such per-file structures before
    /// their per-structure copy factors are applied.
    path_occurrence_anchor: u64,
    /// Count of `*` bytes in upserted source contents. Every wildcard/glob
    /// import statement in the supported languages contains a `*` byte, so
    /// this over-approximates wildcard occurrences (multiplication/pointer
    /// stars only inflate it) for the D-R2 fan-out term.
    star_count_source: u64,
    /// Count of `*` bytes in manifest keys and values (e.g. tsconfig path
    /// patterns), for manifest-driven wildcard resolution.
    star_count_manifest: u64,
    /// Longest upsert content length (`S_max`), for specifier-token bounds.
    max_content_bytes: u64,
}

#[allow(dead_code)]
#[cfg(test)]
fn overlay_input_accounting(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> Result<OverlayInputAccounting, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "legacy-ir-envelope";
    let mut accounting = OverlayInputAccounting {
        source_content_bytes: 0,
        upsert_path_bytes: 0,
        shadowed_path_bytes: 0,
        upsert_count: 0,
        op_count: 0,
        manifest_key_bytes: 0,
        manifest_value_bytes: 0,
        manifest_count: 0,
        max_path_bytes: 0,
        path_occurrence_anchor: 0,
        star_count_source: 0,
        star_count_manifest: 0,
        max_content_bytes: 0,
    };
    for (rel_path, op) in &changes.ops {
        accounting.op_count = checked_add_u64(accounting.op_count, 1, RESOURCE)?;
        if let NormalizedOp::Upsert(bytes) = op {
            let path_len = u64::try_from(rel_path.len())
                .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
            let content_len = u64::try_from(bytes.len())
                .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
            accounting.source_content_bytes =
                checked_add_u64(accounting.source_content_bytes, content_len, RESOURCE)?;
            accounting.upsert_path_bytes =
                checked_add_u64(accounting.upsert_path_bytes, path_len, RESOURCE)?;
            accounting.upsert_count = checked_add_u64(accounting.upsert_count, 1, RESOURCE)?;
            accounting.max_path_bytes = accounting.max_path_bytes.max(path_len);
            accounting.max_content_bytes = accounting.max_content_bytes.max(content_len);
            let stars_f = bytes.iter().filter(|b| **b == b'*').count() as u64;
            accounting.star_count_source =
                checked_add_u64(accounting.star_count_source, stars_f, RESOURCE)?;
            let anchor = checked_add_u64(content_len, 1, RESOURCE)?;
            let term = checked_mul_u64(anchor, path_len, RESOURCE)?;
            accounting.path_occurrence_anchor =
                checked_add_u64(accounting.path_occurrence_anchor, term, RESOURCE)?;
        }
    }
    for rel_path in &changes.shadowed_paths {
        let path_len = u64::try_from(rel_path.len())
            .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
        accounting.shadowed_path_bytes =
            checked_add_u64(accounting.shadowed_path_bytes, path_len, RESOURCE)?;
    }
    for (key, value) in manifests {
        let key_len = u64::try_from(key.len())
            .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
        let value_len = u64::try_from(value.len())
            .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
        accounting.manifest_key_bytes =
            checked_add_u64(accounting.manifest_key_bytes, key_len, RESOURCE)?;
        accounting.manifest_value_bytes =
            checked_add_u64(accounting.manifest_value_bytes, value_len, RESOURCE)?;
        accounting.manifest_count = checked_add_u64(accounting.manifest_count, 1, RESOURCE)?;
        let stars_m = key
            .bytes()
            .chain(value.iter().copied())
            .filter(|b| *b == b'*')
            .count() as u64;
        accounting.star_count_manifest =
            checked_add_u64(accounting.star_count_manifest, stars_m, RESOURCE)?;
    }
    Ok(accounting)
}

/// Admission for the `upserted_sources()` clone, computed and admitted
/// BEFORE any clone is materialized (S2D-REMEDIATION-01 R1, corrected by
/// S2D-REMEDIATION-02 D-R1-1).
///
/// Terms: actual cloned content bytes, actual cloned upsert key bytes,
/// shadowed-path key bytes for every op (tombstone and rename-old paths are
/// present here even though they are not cloned into the sources map),
/// plus the full B-tree container-block bound for both containers
/// (`btree_container_upper`): the cloned `BTreeMap<String, Vec<u8>>` with
/// `F` entries of 48-byte slots and the shadowed `BTreeSet<String>` with
/// one entry per op of 24-byte slots. Block allocations exist from the
/// first entry (544 / 280 bytes measured), so per-entry amortized
/// allowances alone under-cover small maps — the block bound covers both
/// the one-entry case (exactly one leaf block) and multi-entry growth
/// (further leaf/internal blocks at minimum fill). String/`Vec` clones
/// allocate exactly their byte lengths (counted above); no first-use or
/// growth allocation beyond the counted blocks remains for this clone.
/// The previous fixed 128-bytes-per-upsert proxy is gone; actual key bytes
/// are always accounted.
#[allow(dead_code)]
#[cfg(test)]
fn dirty_source_clone_admission_bytes(
    accounting: &OverlayInputAccounting,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "dirty-source-clone";
    let map_entry = checked_add_u64(
        std::mem::size_of::<String>() as u64,
        std::mem::size_of::<Vec<u8>>() as u64,
        RESOURCE,
    )?;
    let set_entry = std::mem::size_of::<String>() as u64;
    let mut total = accounting.source_content_bytes;
    total = checked_add_u64(total, accounting.upsert_path_bytes, RESOURCE)?;
    total = checked_add_u64(total, accounting.shadowed_path_bytes, RESOURCE)?;
    total = checked_add_u64(
        total,
        btree_container_upper(accounting.upsert_count, map_entry, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        btree_container_upper(accounting.op_count, set_entry, RESOURCE)?,
        RESOURCE,
    )?;
    Ok(total)
}

/// Conservative pre-construction admission envelope for the temporary legacy
/// dirty-subset intermediate (S2D-REMEDIATION-01 R2, source-derived bound).
///
/// This envelope is computed and reserved BEFORE builder construction and
/// never uses the post-build `max_delta_nodes`/`max_delta_edges` budgets:
/// those budgets remain purely logical post-build validators (applied after
/// `into_graph()`, node-before-edge), exactly as before. Cardinalities are
/// anchored to caller input bytes:
///
/// - Nodes: at most one module node per upserted file (`F`) plus at most one
///   non-module node per source-content byte (`S`). Every non-module node in
///   the supported builders is anchored to a distinct named element whose
///   identifier token occupies at least one source byte; empty files attain
///   exactly the module term. Hence `node_upper = S + F`.
/// - Edges (S2D-REMEDIATION-02 D-R2-1, practical split in
///   S2D-REMEDIATION-03): at most the smaller of the global
///   `(S + Mk + Mv + F) * node_upper` and the split bound
///   `16 * (S + Mk + Mv + F) + stars * node_upper`, where `stars` is the
///   counted number of `*` bytes in sources and manifests. Every recorded
///   edge is emitted while a builder processes an anchored syntactic
///   occurrence (distinct occurrences anchor to distinct input bytes;
///   per-file synthesized elements are the `+F` term), and every
///   destination is a graph node, so candidates per occurrence are at
///   most `node_upper` — the global product. The split bound separates
///   the two audited emission regimes: binding-resolved named references
///   (unique target or unresolved when ambiguous in every audited
///   builder; at most sixteen recorded edges per anchored byte including
///   dispatch/inference fan-out observed across languages) from
///   wildcard/glob fan-out, where one statement emits one edge per
///   collected export. Every wildcard/glob syntax in the supported
///   languages contains a `*` byte (Go dot-imports resolve
///   unique-or-unresolved through the named term; multiplication/pointer
///   stars only inflate the count), and transitive re-export collection
///   can draw candidates from many files, so wildcard candidates use the
///   global `node_upper`. The Python wildcard path (`orig == "*"` loop
///   over `collect_public_exports`) is the traced instance: 600
///   occurrences × 601 exports = 360,600 edges on 18,490 source bytes.
///   The split keeps ordinary zero-wildcard inputs admissible under the
///   default 128 MiB working budget instead of reserving the global
///   product for every input.
/// - Unresolved references: at most one per anchored reference byte
///   (`S + F + Mk + Mv`), by the same anchoring argument (probes observed at
///   most ~0.04 per source byte).
/// - Files: at most one file summary per upsert (`F`).
///
/// Per-record allowances are itemized from the record types in `ir.rs`:
/// body size plus map/set key or Arc-pointer object, plus a fixed allowance
/// decomposed as Arc header (16) + fixed-length string contents
/// (fingerprints and static kind/capability strings). Container blocks for
/// every IR/merge/dependency/waiter map and set are charged separately and
/// exactly via `btree_container_upper` (S2D-REMEDIATION-03 R1: no remaining
/// amortized per-entry container allowances in this envelope). String
/// contents that scale with input (names, qualified names, containers,
/// docstrings, evidence specifiers) are covered by the 24x input-copy term,
/// retained from the prior envelope: builders copy input-derived strings a
/// bounded number of times into extraction temporaries, symbol indexes, and
/// final records, and 24 copies of every input byte (`S + P_up + Mk + Mv`)
/// conservatively covers that non-path duplication. Path-derived string
/// repetitions are NOT left to that multiplier: they are counted explicitly,
/// because a long path is repeated per node/edge in canonical keys, file-path
/// fields, module names, evidence paths, dependency maps, and waiter sets:
///
/// - Node/unresolved/waiter path repetitions: `9 * A`, where
///   `A = sum_f (S_f + 1) * P_f` (see `OverlayInputAccounting`). Per node in
///   file `f`, path bytes appear in the partition map key, the node's
///   canonical key, its file-path field, its module-name field, the merged
///   map key, and a partition-builder index copy (6 copies); per unresolved
///   reference in `f`, in its file field and enclosing-symbol canonical key
///   (2 copies); per waiter membership anchored in `f`, in the waiter file
///   path (1 copy). Anchors per file are bounded by `S_f + 1`.
/// - File path repetitions: `7 * P_up` (partition map key, summary rel_path
///   and module_name, Go ownership key, merged map key, merged summary
///   rel_path and module_name).
/// - Edge path repetitions and evidence (S2D-REMEDIATION-03): per edge,
///   path bytes are the source canonical-key path part and site file
///   (`2*P_f` for edges anchored in `f`) plus the destination canonical-key
///   path part (≤ `P_max`). Evidence lists are counted separately and
///   source-based, replacing the falsified `2*P_max`-per-edge assumption
///   (a transitive re-export edge carried 51 evidence paths): named edges
///   carry at most a specifier token from their anchor file plus a target
///   path (`P_max + S_f` per edge, `16*(S_f+1)` such edges per file);
///   wildcard edges carry a resolution chain of distinct files whose path
///   bytes sum to at most `P_up` per edge (`stars * node_upper` such
///   edges). Unresolved-reference candidate lists use the same named
///   per-file bound. Manifest-anchored edges use `3*P_max` record paths.
/// - Dependency strings: distinct forward pairs are at most `F*(F-1)`; per
///   pair, target-path bytes appear in the partition forward value, merged
///   forward value, and merged reverse key (`3*P_max` per pair), plus one
///   importer-path copy in the reverse value (`P_up*(F-1)` total), plus
///   forward/reverse map-key copies (`3*P_up`), plus container entries.
///   Waiter keys are source specifier bytes with a namespace prefix of at
///   most 5 bytes per key.
///
/// Simultaneous builder copies are also counted: the workspace builder clones
/// the source map during partition routing (at most eleven slot maps) and
/// clones manifests (normalized map plus TS/Rust/Go projections, at most
/// four maps), with first-block-aware container bounds as in R1, and during
/// merging the per-partition intermediates coexist with the merged
/// intermediate (file summaries are cloned into the merged graph; node, edge,
/// and unresolved bodies are Arc-shared, so only their additional map/set
/// entries are counted again). The retained 1 MiB fixed component covers
/// fixed-size builder/workspace structures that do not scale with input.
///
/// This is a logical checked admission envelope for managed Rust structures,
/// not byte-exact physical memory enforcement: tree-sitter's C allocator and
/// the global Rust allocator remain outside the ledger (see `resource.rs`).
#[allow(dead_code)]
#[cfg(test)]
fn legacy_dirty_ir_envelope(
    accounting: &OverlayInputAccounting,
    changes: &DirtyChangeSet,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "legacy-ir-envelope";
    let s = accounting.source_content_bytes;
    let f = accounting.upsert_count;
    let p_up = accounting.upsert_path_bytes;
    let p_max = accounting.max_path_bytes;
    let mk = accounting.manifest_key_bytes;
    let mv = accounting.manifest_value_bytes;
    let mn = accounting.manifest_count;

    let mut total = 1024u64 * 1024;

    // Variable input-derived string copies: 24 copies of every builder input
    // byte (source content, upsert path keys, manifest keys and values).
    let input = checked_add_u64(
        checked_add_u64(checked_add_u64(s, p_up, RESOURCE)?, mk, RESOURCE)?,
        mv,
        RESOURCE,
    )?;
    total = checked_add_u64(total, checked_mul_u64(input, 24, RESOURCE)?, RESOURCE)?;

    // Cardinality uppers (never reduced by post-build budgets).
    let node_upper = checked_add_u64(s, f, RESOURCE)?;
    let edge_anchor = checked_add_u64(
        checked_add_u64(checked_add_u64(s, mk, RESOURCE)?, mv, RESOURCE)?,
        f,
        RESOURCE,
    )?;
    // Split edge bound (see doc comment): named term plus star-counted
    // wildcard fan-out, capped by the global occurrences-by-candidates
    // bound. Both bounds are valid uppers, so their minimum is too.
    let stars_total = checked_add_u64(
        accounting.star_count_source,
        accounting.star_count_manifest,
        RESOURCE,
    )?;
    let e_named = checked_mul_u64(edge_anchor, 16, RESOURCE)?;
    let e_wild = checked_mul_u64(stars_total, node_upper, RESOURCE)?;
    let e_split = checked_add_u64(e_named, e_wild, RESOURCE)?;
    let e_global = checked_mul_u64(edge_anchor, node_upper, RESOURCE)?;
    let edge_upper = e_split.min(e_global);
    let unresolved_upper = edge_anchor;

    // Per-record allowances, itemized in the doc comment above.
    let string_obj = std::mem::size_of::<String>() as u64;
    let arc_ptr = std::mem::size_of::<usize>() as u64;
    let per_node = checked_add_u64(
        checked_add_u64(
            std::mem::size_of::<crate::ir::IrNode>() as u64,
            string_obj,
            RESOURCE,
        )?,
        checked_add_u64(arc_ptr, 112, RESOURCE)?,
        RESOURCE,
    )?;
    let per_edge = checked_add_u64(
        checked_add_u64(
            std::mem::size_of::<crate::ir::IrEdge>() as u64,
            arc_ptr,
            RESOURCE,
        )?,
        112,
        RESOURCE,
    )?;
    let per_file = checked_add_u64(
        checked_add_u64(
            std::mem::size_of::<crate::ir::FileIrSummary>() as u64,
            string_obj,
            RESOURCE,
        )?,
        208,
        RESOURCE,
    )?;
    let per_unresolved = checked_add_u64(
        checked_add_u64(
            std::mem::size_of::<crate::ir::UnresolvedReference>() as u64,
            arc_ptr,
            RESOURCE,
        )?,
        48,
        RESOURCE,
    )?;

    // Record bodies and final container entries. File summaries are counted
    // twice: once in the partition intermediate and once cloned into the
    // merged intermediate.
    total = checked_add_u64(
        total,
        checked_mul_u64(node_upper, per_node, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        checked_mul_u64(edge_upper, per_edge, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        checked_mul_u64(checked_mul_u64(f, 2, RESOURCE)?, per_file, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        checked_mul_u64(unresolved_upper, per_unresolved, RESOURCE)?,
        RESOURCE,
    )?;

    // Explicit container blocks for every IR map/set (partition and merged
    // copies where both coexist), the Go ownership map, via the measured
    // block formula. Slot sizes are type-derived.
    let node_slot = checked_add_u64(string_obj, arc_ptr, RESOURCE)?;
    total = checked_add_u64(
        total,
        btree_container_upper(node_upper, node_slot, RESOURCE)?,
        RESOURCE,
    )?;
    let edges_set_blocks = btree_container_upper(edge_upper, arc_ptr, RESOURCE)?;
    total = checked_add_u64(
        total,
        checked_mul_u64(edges_set_blocks, 2, RESOURCE)?,
        RESOURCE,
    )?;
    let file_slot = checked_add_u64(
        string_obj,
        std::mem::size_of::<crate::ir::FileIrSummary>() as u64,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        checked_mul_u64(
            2,
            btree_container_upper(f, file_slot, RESOURCE)?,
            RESOURCE,
        )?,
        RESOURCE,
    )?;
    let unresolved_set_blocks =
        btree_container_upper(unresolved_upper, arc_ptr, RESOURCE)?;
    total = checked_add_u64(
        total,
        checked_mul_u64(unresolved_set_blocks, 2, RESOURCE)?,
        RESOURCE,
    )?;
    let go_slot = checked_add_u64(
        string_obj,
        std::mem::size_of::<crate::ir::GoFileOwnershipMeta>() as u64,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        btree_container_upper(f, go_slot, RESOURCE)?,
        RESOURCE,
    )?;

    // Explicit path repetitions anchored per file: 9 copies over the anchor
    // sum `A` (6 node + 2 unresolved + 1 waiter, per the doc comment), plus
    // 7 copies of every upsert path for file summaries and ownership keys.
    total = checked_add_u64(
        total,
        checked_mul_u64(accounting.path_occurrence_anchor, 9, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(total, checked_mul_u64(p_up, 7, RESOURCE)?, RESOURCE)?;

    // Edge record paths (src canonical + site + dst canonical path parts)
    // and evidence storage, split by emission regime (see doc comment).
    // Per file: named edges 16*(S_f+1), wildcard edges stars_f*node_upper.
    let mut edge_path = 0u64;
    let mut evidence_named = 0u64;
    for (rel_path, op) in &changes.ops {
        if let NormalizedOp::Upsert(bytes) = op {
            let p_f = u64::try_from(rel_path.len())
                .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
            let s_f = u64::try_from(bytes.len())
                .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
            let stars_f = bytes.iter().filter(|b| **b == b'*').count() as u64;
            let anchor_f = checked_add_u64(s_f, 1, RESOURCE)?;
            let e_named_f = checked_mul_u64(anchor_f, 16, RESOURCE)?;
            let e_wild_f = checked_mul_u64(stars_f, node_upper, RESOURCE)?;
            let edges_f = checked_add_u64(e_named_f, e_wild_f, RESOURCE)?;
            let per_edge_path = checked_add_u64(
                checked_mul_u64(p_f, 2, RESOURCE)?,
                p_max,
                RESOURCE,
            )?;
            edge_path = checked_add_u64(
                edge_path,
                checked_mul_u64(edges_f, per_edge_path, RESOURCE)?,
                RESOURCE,
            )?;
            // Named evidence + unresolved candidate lists: at most a
            // specifier token from this file plus a target path per item.
            let per_named_evidence =
                checked_add_u64(p_max, s_f, RESOURCE)?;
            evidence_named = checked_add_u64(
                evidence_named,
                checked_mul_u64(e_named_f, per_named_evidence, RESOURCE)?,
                RESOURCE,
            )?;
        }
    }
    let manifest_anchor = checked_add_u64(mk, mv, RESOURCE)?;
    let e_named_m = checked_mul_u64(manifest_anchor, 16, RESOURCE)?;
    let e_wild_m = checked_mul_u64(
        accounting.star_count_manifest,
        node_upper,
        RESOURCE,
    )?;
    let manifest_edges = checked_add_u64(e_named_m, e_wild_m, RESOURCE)?;
    edge_path = checked_add_u64(
        edge_path,
        checked_mul_u64(
            manifest_edges,
            checked_mul_u64(p_max, 3, RESOURCE)?,
            RESOURCE,
        )?,
        RESOURCE,
    )?;
    let manifest_evidence_unit = checked_add_u64(p_max, manifest_anchor, RESOURCE)?;
    evidence_named = checked_add_u64(
        evidence_named,
        checked_mul_u64(e_named_m, manifest_evidence_unit, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(total, edge_path, RESOURCE)?;
    // Named evidence storage (edge evidence lists).
    total = checked_add_u64(total, evidence_named, RESOURCE)?;
    // Unresolved-reference candidate lists: same per-file named bound.
    total = checked_add_u64(total, evidence_named, RESOURCE)?;
    // Wildcard evidence: per wildcard edge, a chain of distinct files
    // whose path bytes sum to at most P_up.
    let evidence_wild = checked_mul_u64(e_wild, p_up, RESOURCE)?;
    total = checked_add_u64(total, evidence_wild, RESOURCE)?;

    // Dependency and waiter strings and containers.
    let pairs_upper = if f == 0 {
        0
    } else {
        checked_mul_u64(f, f - 1, RESOURCE)?
    };
    let dep_strings = checked_add_u64(
        checked_add_u64(
            checked_mul_u64(
                pairs_upper,
                checked_mul_u64(p_max, 3, RESOURCE)?,
                RESOURCE,
            )?,
            checked_mul_u64(
                p_up,
                if f == 0 { 0 } else { f - 1 },
                RESOURCE,
            )?,
            RESOURCE,
        )?,
        checked_mul_u64(p_up, 3, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(total, dep_strings, RESOURCE)?;
    // Dependency containers as explicit B-tree blocks: forward and reverse
    // maps (String key + BTreeSet object slots), plus per-file dep/dependent
    // sets (String slots, at most F-1 entries each).
    let dep_map_slot = checked_add_u64(
        string_obj,
        std::mem::size_of::<BTreeSet<String>>() as u64,
        RESOURCE,
    )?;
    let dep_maps_blocks = checked_mul_u64(
        2,
        btree_container_upper(f, dep_map_slot, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(total, dep_maps_blocks, RESOURCE)?;
    let deps_per_file = if f == 0 { 0 } else { f - 1 };
    let dep_sets_blocks = checked_mul_u64(
        checked_mul_u64(f, 2, RESOURCE)?,
        btree_container_upper(deps_per_file, string_obj, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(total, dep_sets_blocks, RESOURCE)?;
    // Waiter keys: distinct specifier bytes from sources, plus at most a
    // 5-byte namespace prefix per key (keys <= S + F + Mk + Mv memberships).
    let waiter_memberships_upper = checked_add_u64(
        checked_add_u64(
            checked_add_u64(s, f, RESOURCE)?,
            mk,
            RESOURCE,
        )?,
        mv,
        RESOURCE,
    )?;
    let waiter_strings = checked_add_u64(
        s,
        checked_mul_u64(waiter_memberships_upper, 5, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(total, waiter_strings, RESOURCE)?;
    // Waiter containers as explicit blocks: waiter map (keys up to the
    // membership upper bound, String+BTreeSet slots) and per-key waiter
    // sets (at most F files each, String slots).
    total = checked_add_u64(
        total,
        btree_container_upper(waiter_memberships_upper, dep_map_slot, RESOURCE)?,
        RESOURCE,
    )?;
    total = checked_add_u64(
        total,
        checked_mul_u64(
            waiter_memberships_upper,
            btree_container_upper(f, string_obj, RESOURCE)?,
            RESOURCE,
        )?,
        RESOURCE,
    )?;

    // Simultaneous builder clones: per-partition source routing clones (at
    // most one map per each of the 11 workspace partition slots, each
    // holding at most F entries) and manifest clones (the normalized map
    // plus per-partition projections for TS/Rust/Go, at most four maps of
    // at most Mn entries, with at most two copies of the contents).
    // Container blocks use the same first-block-aware bound as R1
    // (`btree_container_upper`); heap contents are counted separately.
    let map_entry = checked_add_u64(
        string_obj,
        std::mem::size_of::<Vec<u8>>() as u64,
        RESOURCE,
    )?;
    let routing_blocks = checked_mul_u64(
        11,
        btree_container_upper(f, map_entry, RESOURCE)?,
        RESOURCE,
    )?;
    let source_clones = checked_add_u64(
        checked_add_u64(s, p_up, RESOURCE)?,
        routing_blocks,
        RESOURCE,
    )?;
    total = checked_add_u64(total, source_clones, RESOURCE)?;
    let manifest_blocks = checked_mul_u64(
        4,
        btree_container_upper(mn, map_entry, RESOURCE)?,
        RESOURCE,
    )?;
    let manifest_clones = checked_add_u64(
        checked_mul_u64(checked_add_u64(mk, mv, RESOURCE)?, 2, RESOURCE)?,
        manifest_blocks,
        RESOURCE,
    )?;
    total = checked_add_u64(total, manifest_clones, RESOURCE)?;

    // Merge duplication for Arc-shared edges/unresolved sets is charged
    // above as the second explicit B-tree block term for each set.

    Ok(total)
}

/// Exact archived-content byte count plus worst-case alignment padding for
/// one vector of the CSR snapshot (S2D-REMEDIATION-01 R3).
///
/// Sizes are taken from the actual rkyv 0.8.18 archived representations
/// (`<T as Archive>::Archived`), not native Rust sizes: e.g. `NodeRecord` is
/// 44 bytes natively but 52 bytes archived, so native live bytes undercount
/// the payload by 8 bytes per node. Each vector block is aligned at most
/// once by the serializer (`align_for` in rkyv's slice serialization), so its
/// padding is at most `align_of::<T::Archived>() - 1`; element archived sizes
/// are multiples of their alignment, so blocks themselves are contiguous.
#[allow(dead_code)]
fn csr_snapshot_archived_content_and_pad_bytes(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "serialization-double-buffer-envelope";
    fn vec_archived_bytes<T>(
        v: &Vec<T>,
    ) -> Result<u64, crate::resource::ResourceBudgetError>
    where
        T: rkyv::Archive,
    {
        let len = u64::try_from(v.len())
            .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
        let elem = std::mem::size_of::<<T as rkyv::Archive>::Archived>() as u64;
        let content = len
            .checked_mul(elem)
            .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
        let pad = (std::mem::align_of::<<T as rkyv::Archive>::Archived>() as u64)
            .saturating_sub(1);
        content
            .checked_add(pad)
            .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))
    }
    let mut total = 0u64;
    macro_rules! add_vec {
        ($expensive:expr) => {
            total = total
                .checked_add($expensive?)
                .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
        };
    }
    add_vec!(vec_archived_bytes(&snap.string_arena));
    add_vec!(vec_archived_bytes(&snap.files));
    add_vec!(vec_archived_bytes(&snap.file_capabilities));
    add_vec!(vec_archived_bytes(&snap.nodes));
    add_vec!(vec_archived_bytes(&snap.out_offsets));
    add_vec!(vec_archived_bytes(&snap.out_edges));
    add_vec!(vec_archived_bytes(&snap.in_offsets));
    add_vec!(vec_archived_bytes(&snap.in_edges));
    add_vec!(vec_archived_bytes(&snap.terms));
    add_vec!(vec_archived_bytes(&snap.term_idf_q16));
    add_vec!(vec_archived_bytes(&snap.posting_offsets));
    add_vec!(vec_archived_bytes(&snap.posting_file_ids));
    add_vec!(vec_archived_bytes(&snap.posting_scores_q16));
    add_vec!(vec_archived_bytes(&snap.community_names));
    Ok(total)
}

/// Upper bound for the payload byte length alone: archived contents of all
/// fourteen vectors, plus the archived root size (360 bytes on the target
/// configuration, measured via `size_of`), plus at most one alignment pad
/// per vector block and one root alignment pad. This replaces the previous
/// `native_live + 4096` formula, which was invalid because native
/// `NodeRecord` size (44) is smaller than its archived size (52), so the
/// payload exceeds `live + 4096` once the node count is large enough
/// (observed: 701 nodes, payload 81,464 vs claimed 79,584).
#[allow(dead_code)]
fn archived_payload_upper(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "serialization-double-buffer-envelope";
    let contents_and_pads = csr_snapshot_archived_content_and_pad_bytes(snap)?;
    let root = std::mem::size_of::<<crate::csr::CsrGraphSnapshot as rkyv::Archive>::Archived>()
        as u64;
    let root_pad = (std::mem::align_of::<<crate::csr::CsrGraphSnapshot as rkyv::Archive>::Archived>()
        as u64)
        .saturating_sub(1);
    contents_and_pads
        .checked_add(root)
        .and_then(|v| v.checked_add(root_pad))
        .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))
}

/// The overlay serializer uses a fallible, invocation-owned arena. Only
/// non-copy-optimized slices request resolver storage, then pop it before
/// the next slice. The largest resolver layout plus alignment padding fits
/// within the admitted fixed arena capacity. Keep the historical rounded
/// allowance while the rest of the serialization envelope is in use.
#[allow(dead_code)]
fn arena_envelope(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<(u64, usize), crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "serialization-double-buffer-envelope";
    fn resolver_request<T: rkyv::Archive>(
        v: &Vec<T>,
    ) -> Result<u64, crate::resource::ResourceBudgetError> {
        let len = u64::try_from(v.len())
            .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
        len.checked_mul(
            std::mem::size_of::<<T as rkyv::Archive>::Resolver>() as u64,
        )
        .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))
    }
    let mut max_request = 0u64;
    macro_rules! consider {
        ($field:ident) => {
            max_request = max_request.max(resolver_request(&snap.$field)?);
        };
    }
    consider!(string_arena);
    consider!(files);
    consider!(file_capabilities);
    consider!(nodes);
    consider!(out_offsets);
    consider!(out_edges);
    consider!(in_offsets);
    consider!(in_edges);
    consider!(terms);
    consider!(term_idf_q16);
    consider!(posting_offsets);
    consider!(posting_file_ids);
    consider!(posting_scores_q16);
    consider!(community_names);
    let block_header =
        checked_mul_u64(2, std::mem::size_of::<usize>() as u64, RESOURCE)?;
    let capacity = checked_add_u64(max_request, 48, RESOURCE)?;
    let block = checked_add_u64(capacity, block_header, RESOURCE)?
        .checked_next_power_of_two()
        .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
    let capacity_usize = usize::try_from(capacity)
        .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
    Ok((block, capacity_usize))
}

/// Successful validation borrows canonical paths and keys and checks adjacency
/// symmetry against the validated slices. The remaining temporary heap vector
/// flags files with a module node for posting validation.
#[allow(dead_code)]
fn validation_workspace_upper(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "serialization-double-buffer-envelope";
    let file_count = u64::try_from(snap.files.len())
        .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
    checked_mul_u64(file_count, std::mem::size_of::<bool>() as u64, RESOURCE)
}

/// All precomputed serialization envelope components for one snapshot.
#[allow(dead_code)]
struct SerializationEnvelope {
    scratch_upper: u64,
    payload_capacity_upper: usize,
    payload_capacity_upper_u64: u64,
    arena_capacity: usize,
    frame_upper: u64,
    aligned_frame_upper: u64,
    validation_upper: u64,
}

/// Conservative pre-admission upper bound for every allocation made by the
/// serialization and ownership-transfer sequence in `compile_dirty_overlay`
/// (S2D-REMEDIATION-01 R3, corrected by S2D-REMEDIATION-02 D-R3-1), derived
/// from the actual rkyv 0.8.18 configuration
/// (`little_endian`, `pointer_width_64`, high-level API):
///
/// - Payload buffer capacity: `next_power_of_two(payload_upper)`. The fixed
///   writer cannot grow. The historical envelope still includes `capacity/2`.
///   The overlay serializer requires zero checksum placeholders.
/// - Frame buffer: an admitted exact-layout vector bounded by
///   `payload_upper + 128`, alive with the payload buffer during the copy.
/// - Retained-view copy: the overlay view copies the frame into an exact
///   number of 16-byte aligned blocks, alive with the input frame during validation.
/// - Explicit owned arena: `arena_envelope` above (one sized block, no
///   growth by construction, dropped inside the serializer call).
/// - Validation workspace: the Stage-6 module flag vector and retained
///   view metadata, allocated while the input frame and aligned copy are live.
///
/// Sum: `capacity + capacity/2 + frame_upper + aligned_frame_upper + arena_block +
/// validation_upper`.
/// This is admitted before any serializer allocation. The
/// post-serialization comparison in the caller remains a secondary
/// invariant only. This is a logical admission envelope, not a claim of
/// byte-exact control over the global Rust allocator.
#[allow(dead_code)]
fn serialization_envelope(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<SerializationEnvelope, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "serialization-double-buffer-envelope";
    let payload_upper = archived_payload_upper(snap)?;
    let payload_capacity_upper_u64 = payload_upper
        .checked_next_power_of_two()
        .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
    let payload_capacity_upper = usize::try_from(payload_capacity_upper_u64)
        .map_err(|_| overlay_capacity_overflow_for(RESOURCE))?;
    // Preserve the established overlay envelope while replacing its allocators.
    let realloc_overlap_upper = payload_capacity_upper_u64 / 2;
    let frame_upper = payload_upper
        .checked_add(crate::csr::PREAMBLE_SIZE as u64)
        .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
    let aligned_frame_upper = crate::csr::overlay_aligned_frame_capacity(frame_upper)
        .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
    let (arena_block, arena_capacity) = arena_envelope(snap)?;
    let retained_metadata_bytes = crate::csr::OWNED_GENERATION_ID_CAPACITY as u64
        + u64::from(snap.header.git_oid_len) * 2;
    let validation_upper = checked_add_u64(
        validation_workspace_upper(snap)?,
        retained_metadata_bytes,
        RESOURCE,
    )?;
    let mut scratch_upper = 0u64;
    for term in [
        payload_capacity_upper_u64,
        realloc_overlap_upper,
        frame_upper,
        aligned_frame_upper,
        arena_block,
        validation_upper,
    ] {
        scratch_upper = scratch_upper
            .checked_add(term)
            .ok_or_else(|| overlay_capacity_overflow_for(RESOURCE))?;
    }
    Ok(SerializationEnvelope {
        scratch_upper,
        payload_capacity_upper,
        payload_capacity_upper_u64,
        arena_capacity,
        frame_upper,
        aligned_frame_upper,
        validation_upper,
    })
}

#[allow(dead_code)]
fn serialization_scratch_upper(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    Ok(serialization_envelope(snap)?.scratch_upper)
}

/// Compile an ephemeral in-memory `OwnedCsrView` strictly from caller-captured dirty sources & manifests.
/// Never touches `manifest.json`, `snapshots/`, or `ir_cache.sqlite` (OD-L2-STALE-BEHAVIOR / ER-L2-04).
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs",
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
pub fn compile_dirty_overlay(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
) -> Result<OwnedCsrView, DeltaViewError> {
    let mut gov = crate::resource::ResourceGovernor::new(
        overlay_unbounded_production_resource_config(),
    );
    compile_dirty_overlay_with_frame_observer(changes, manifests, budgets, &mut gov, None, |_| {})
        .map_err(DirtyOverlayFailure::into_public_error)
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs",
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
fn compile_dirty_overlay_with_frame_observer<F>(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
    gov: &mut crate::resource::ResourceGovernor,
    mut trace: Option<&mut DirtyOverlayResourceTrace>,
    mut observe_frame: F,
) -> Result<OwnedCsrView, DirtyOverlayFailure>
where
    F: FnMut(&[u8]),
{
    budgets.validate()?;
    let mut gov = gov.for_dirty_overlay();
    let mut total_manifest_bytes = 0usize;
    for bytes in manifests.values() {
        if bytes.len() > budgets.max_single_manifest_bytes {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_single_manifest_bytes",
                actual: bytes.len(),
                limit: budgets.max_single_manifest_bytes,
            }.into());
        }
        total_manifest_bytes = total_manifest_bytes.saturating_add(bytes.len());
        if total_manifest_bytes > budgets.max_total_manifest_bytes {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_total_manifest_bytes",
                actual: total_manifest_bytes,
                limit: budgets.max_total_manifest_bytes,
            }.into());
        }
    }

    let (store, captured_inventory_bytes) = crate::workspace_ir::build_compact_for_overlay(
        changes, manifests, &mut gov,
    ).map_err(|error| match error {
        crate::publish::PublishError::ResourceBudget(error) => DirtyOverlayFailure::Resource(error),
        crate::publish::PublishError::IrInvariant(error) =>
            DeltaViewError::CsrBuild(error.to_string()).into(),
        error => DeltaViewError::CsrBuild(error.to_string()).into(),
    })?;
    if let Some(t) = trace.as_mut() {
        t.captured_inventory_bytes = captured_inventory_bytes;
    }
    if store.nodes.len() > budgets.max_delta_nodes {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            actual: store.nodes.len(),
            limit: budgets.max_delta_nodes,
        }.into());
    }
    if store.edges.len() > budgets.max_delta_edges {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_edges",
            actual: store.edges.len(),
            limit: budgets.max_delta_edges,
        }.into());
    }
    if let Some(t) = trace.as_mut() {
        let ledger = gov.ledger_snapshot();
        t.persistent_after_compact_conversion_bytes = ledger.persistent_graph_bytes;
        t.transient_after_legacy_release_bytes = ledger.transient_working_bytes;
        #[cfg(all(test, feature = "lang-go"))]
        {
            let deps = &store.dependencies;
            t.test_waiters = waiter_control(deps.waiter_keys.as_slice().iter().enumerate().map(|(index, key)| {
                let begin = deps.waiter_offsets.as_slice()[index] as usize;
                let end = deps.waiter_offsets.as_slice()[index + 1] as usize;
                (
                    store.interner_str(*key).expect("compact waiter key"),
                    deps.waiting_files.as_slice()[begin..end].iter()
                        .map(|file| store.file_path(file.0).expect("compact waiter member")),
                )
            }));
        }
    }

    let handoff = crate::leiden::CompactLeidenHandoff::overlay_zero_community_handoff(
        &store,
        &mut gov,
    )
    .map_err(|e| match e {
        crate::leiden::CompactLeidenError::Resource(error) => error.into(),
        other => DirtyOverlayFailure::Legacy(DeltaViewError::CsrBuild(format!("overlay zero-community handoff failed: {other}"))),
    })?;
    let zero_assignment = crate::leiden::OverlayZeroCommunityAssignment::new(&store, &mut gov)
        .map_err(|e| match e {
            crate::leiden::CompactLeidenError::Resource(error) => error.into(),
            other => DirtyOverlayFailure::Legacy(DeltaViewError::CsrBuild(format!("overlay zero-community assignment failed: {other}"))),
        })?;
    if let Some(t) = trace.as_mut() {
        let ledger = gov.ledger_snapshot();
        t.persistent_before_csr_compile_bytes = ledger.persistent_graph_bytes;
        t.transient_before_csr_compile_bytes = ledger.transient_working_bytes;
    }
    let compilation = crate::csr::compact_csr::compile_compact_store_to_csr_overlay_zero_community(
        &store,
        crate::csr::CsrHeaderMetadata {
            generation_id: 0,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 0,
        },
        &zero_assignment,
        &handoff,
        &mut gov,
    )?;
    let (
        snap,
        retained_snapshot_bytes,
        csr_output_upper_bytes,
        csr_construction_scratch_upper_bytes,
        output_reservation,
    ) = compilation.into_snapshot_and_reservation();
    if let Some(t) = trace.as_mut() {
        t.csr_output_upper_bytes = csr_output_upper_bytes;
        t.csr_construction_scratch_upper_bytes = csr_construction_scratch_upper_bytes;
        t.csr_retained_output_bytes = retained_snapshot_bytes;
    }
    if snap.string_arena.len() > budgets.max_delta_string_arena_bytes as usize {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_string_arena_bytes",
            actual: snap.string_arena.len(),
            limit: budgets.max_delta_string_arena_bytes as usize,
        }.into());
    }
    if (snap.posting_file_ids.len() as u64) > budgets.max_delta_postings {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_postings",
            actual: snap.posting_file_ids.len(),
            limit: budgets.max_delta_postings as usize,
        }.into());
    }
    drop(zero_assignment);
    drop(handoff);
    drop(store);
    let envelope = serialization_envelope(&snap)?;
    let scratch_upper = envelope.scratch_upper;
    if let Some(t) = trace.as_mut() {
        t.serialization_scratch_upper_bytes = scratch_upper;
    }
    let mut serialization_reservation = gov.try_admit_guard(
        crate::resource::CapacityClass::TransientWorking,
        "dirty-overlay",
        "serialization-double-buffer-envelope",
        scratch_upper,
    )?;
    // Owned-arena serialization: the arena block is freed inside this call
    // (before the frame copy), matching the reservation held across it.
    let parts = crate::csr::serialize_framed_snapshot_parts_with_owned_arena(
        &snap,
        envelope.payload_capacity_upper,
        envelope.arena_capacity,
    ).map_err(|error| match error {
        crate::csr::OverlaySerializationError::Build(error) => DirtyOverlayFailure::from(error),
        crate::csr::OverlaySerializationError::Resource(error) => DirtyOverlayFailure::from(error),
        crate::csr::OverlaySerializationError::NonCanonicalChecksums => DirtyOverlayFailure::from(
            DeltaViewError::CsrBuild("overlay snapshot checksum placeholders must be zero".to_owned()),
        ),
        crate::csr::OverlaySerializationError::ExceededBuffer => DirtyOverlayFailure::from(
            DeltaViewError::CsrBuild("serialization exceeded its admitted fixed buffers".to_owned()),
        ),
    })?;
    let frame_len = crate::csr::PREAMBLE_SIZE.checked_add(parts.payload_bytes.len())
        .ok_or_else(overlay_capacity_overflow)?;
    if frame_len as u64 > envelope.frame_upper {
        return Err(crate::resource::ResourceBudgetError::CapacityExhausted {
            kind: "serialization-frame-upper", actual: frame_len as u64, max: envelope.frame_upper,
        }.into());
    }
    let mut bytes = crate::resource::allocate_admitted_vec(
        frame_len, "dirty-overlay", "serialization-frame-copy",
    )?;
    bytes.extend_from_slice(&parts.preamble);
    bytes.extend_from_slice(parts.payload_bytes.as_slice());
    drop(parts);
    let file_count = snap.files.len();
    drop(snap);
    drop(output_reservation);
    let serialized_len = u64::try_from(bytes.len())
        .map_err(|_| overlay_capacity_overflow())?;
    // Secondary invariant only (never a substitute for the pre-admission
    // above): the actual simultaneous payload+frame copies, and the frame
    // plus retained-view copy allowance kept below, must fit the admitted
    // scratch envelope.
    let simultaneous_payload_and_frame = serialized_len
        .checked_mul(2)
        .and_then(|v| v.checked_sub(crate::csr::PREAMBLE_SIZE as u64))
        .ok_or_else(overlay_capacity_overflow)?;
    if simultaneous_payload_and_frame > scratch_upper {
        return Err(DeltaViewError::CsrBuild(
            "serialization scratch envelope proof incomplete".to_string(),
        ).into());
    }
    // Keep the input frame and module flags charged through validation.
    // The view admits the aligned blocks and generation metadata in its own
    // reservation before allocating them.
    let module_flags = checked_mul_u64(
        u64::try_from(file_count).map_err(|_| overlay_capacity_overflow())?,
        std::mem::size_of::<bool>() as u64,
        "validation-module-flags",
    )?;
    let keep_transient = serialized_len
        .checked_add(module_flags)
        .ok_or_else(overlay_capacity_overflow)?;
    if keep_transient > scratch_upper {
        return Err(DeltaViewError::CsrBuild(
            "serialization scratch envelope proof incomplete".to_string(),
        ).into());
    }
    serialization_reservation.release_part(scratch_upper - keep_transient);
    // Dirty overlays use a fixed generation ID and have no source revision.
    let retained_view_bytes = crate::csr::overlay_aligned_frame_capacity(serialized_len)
        .and_then(|frame| frame.checked_add(crate::csr::OWNED_GENERATION_ID_CAPACITY as u64))
        .ok_or_else(overlay_capacity_overflow)?;
    if let Some(t) = trace.as_mut() {
        t.serialization_frame_bytes = serialized_len;
        t.validation_held_transient_bytes = keep_transient;
        t.retained_view_bytes = retained_view_bytes;
    }
    let diagnostics_governor = gov.clone();
    let diagnostics = crate::csr::ValidationDiagnostics::new(&diagnostics_governor);
    let view = match OwnedCsrView::from_dirty_overlay_bytes(&bytes, file_count, &mut gov, &diagnostics) {
        Ok(view) => view,
        Err(crate::csr::OverlayOwnedViewError::Validation(error)) => {
            let message = diagnostics.text(format_args!("{error}"))?;
            return Err(DeltaViewError::SnapshotValidation(message).into());
        }
        Err(crate::csr::OverlayOwnedViewError::Resource(error)) => return Err(error.into()),
    };
    observe_frame(&bytes);
    drop(bytes);
    drop(serialization_reservation);
    Ok(view)
}

/// Finite-resource measurement entrypoint for the S2D campaign. It is available
/// only with `compact-test-support`; production callers use the unrestricted
/// legacy-compatible public wrapper above.
#[cfg(all(
    feature = "compact-test-support",
    any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs",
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
    )
))]
pub fn compile_dirty_overlay_with_frame_observer_for_test<F>(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
    gov: &mut crate::resource::ResourceGovernor,
    observe_frame: F,
) -> Result<OwnedCsrView, DeltaViewError>
where
    F: FnMut(&[u8]),
{
    compile_dirty_overlay_with_frame_observer(changes, manifests, budgets, gov, None, observe_frame)
        .map_err(DirtyOverlayFailure::into_public_error)
}

/// Trace-emitting variant used by the development measurement harness. The
/// trace is test/measurement evidence only and does not alter compilation.
#[cfg(all(
    feature = "compact-test-support",
    any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs",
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
    )
))]
pub fn compile_dirty_overlay_with_frame_observer_and_trace_for_test<F>(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
    gov: &mut crate::resource::ResourceGovernor,
    trace: &mut DirtyOverlayResourceTrace,
    observe_frame: F,
) -> Result<OwnedCsrView, DeltaViewError>
where
    F: FnMut(&[u8]),
{
    compile_dirty_overlay_with_frame_observer(
        changes,
        manifests,
        budgets,
        gov,
        Some(trace),
        observe_frame,
    ).map_err(DirtyOverlayFailure::into_public_error)
}

#[cfg(test)]
mod remediation_tests {
    use super::*;
    use crate::csr::{
        CompactEdge, CompactFileCapability, FileRecord, IndexHeader, NodeRecord,
    };

    fn fabricated_accounting() -> OverlayInputAccounting {
        OverlayInputAccounting {
            source_content_bytes: 0,
            upsert_path_bytes: 0,
            shadowed_path_bytes: 0,
            upsert_count: 0,
            op_count: 0,
            manifest_key_bytes: 0,
            manifest_value_bytes: 0,
            manifest_count: 0,
            max_path_bytes: 0,
            path_occurrence_anchor: 0,
            star_count_source: 0,
            star_count_manifest: 0,
            max_content_bytes: 0,
        }
    }

    #[test]
    fn remediation_clone_and_legacy_accounting_overflow_is_typed_not_wrap() {
        // Clone admission overflow: checked multiplication/addition must
        // surface CapacityArithmeticOverflow rather than wrapping.
        let mut accounting = fabricated_accounting();
        accounting.source_content_bytes = u64::MAX;
        accounting.upsert_path_bytes = 1;
        let err = dirty_source_clone_admission_bytes(&accounting).unwrap_err();
        assert!(matches!(
            err,
            crate::resource::ResourceBudgetError::CapacityArithmeticOverflow { .. }
        ));

        let mut accounting = fabricated_accounting();
        accounting.upsert_count = u64::MAX / 2;
        accounting.op_count = 1;
        let err = dirty_source_clone_admission_bytes(&accounting).unwrap_err();
        assert!(matches!(
            err,
            crate::resource::ResourceBudgetError::CapacityArithmeticOverflow { .. }
        ));

        // Legacy envelope overflow from an extreme (fabricated) anchor sum.
        let budgets = OverlayBudgets::default();
        let changes = DirtyChangeSet::from_changes(Vec::new(), &budgets).unwrap();
        let mut accounting = fabricated_accounting();
        accounting.source_content_bytes = u64::MAX / 2;
        accounting.upsert_count = 1;
        accounting.path_occurrence_anchor = u64::MAX / 2;
        let err = legacy_dirty_ir_envelope(&accounting, &changes).unwrap_err();
        assert!(matches!(
            err,
            crate::resource::ResourceBudgetError::CapacityArithmeticOverflow { .. }
        ));
    }

    fn zero_header() -> IndexHeader {
        IndexHeader {
            magic: crate::csr::JEVIDX_MAGIC,
            format_version: crate::csr::JEVIDX_FORMAT_VERSION,
            abi_flags: crate::csr::CURRENT_ABI_FLAGS,
            header_checksum: [0u8; 8],
            payload_blake3: [0u8; 32],
            generation_id: 0,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 0,
            ast_coverage_bps: 0,
        }
    }

    fn snapshot_with_lens(lens: [usize; 14]) -> crate::csr::CsrGraphSnapshot {
        crate::csr::CsrGraphSnapshot {
            header: zero_header(),
            string_arena: vec![b'x'; lens[0]],
            files: vec![
                FileRecord {
                    path_off: 0,
                    path_len: 0,
                    kind: 1,
                    community_id: 0,
                    node_range: (0, 0),
                };
                lens[1]
            ],
            file_capabilities: vec![
                CompactFileCapability {
                    language: 1,
                    analysis_tier: 1,
                    parse_status: 0,
                    symbol_resolution: 1,
                    call_graph: 1,
                    unresolved_references: 0,
                };
                lens[2]
            ],
            nodes: vec![
                NodeRecord {
                    file_id: 0,
                    canonical_key_off: 0,
                    canonical_key_len: 0,
                    label_off: 0,
                    label_len: 0,
                    rationale_off: 0,
                    rationale_len: 0,
                    start_line: 0,
                    end_line: 0,
                    community_id: 0,
                    ast_fp: [0u8; 8],
                    is_file_node: false,
                };
                lens[3]
            ],
            out_offsets: vec![0u32; lens[4]],
            out_edges: vec![
                CompactEdge {
                    target_node: 0,
                    relation: RelationKind::Calls,
                    confidence: Confidence::Extracted,
                    source_line: 0,
                };
                lens[5]
            ],
            in_offsets: vec![0u32; lens[6]],
            in_edges: vec![
                CompactEdge {
                    target_node: 0,
                    relation: RelationKind::Calls,
                    confidence: Confidence::Extracted,
                    source_line: 0,
                };
                lens[7]
            ],
            terms: vec![(0u32, 0u16); lens[8]],
            term_idf_q16: vec![0u32; lens[9]],
            posting_offsets: vec![0u32; lens[10]],
            posting_file_ids: vec![0u32; lens[11]],
            posting_scores_q16: vec![0u16; lens[12]],
            community_names: vec![(0u32, 0u16); lens[13]],
        }
    }

    #[test]
    fn remediation_serialization_bound_covers_payload_capacity_frame_and_view() {
        // Vector-count and alignment-boundary controls: all-empty, all-one,
        // arena-length alignment sweep with a 701-node vector, primes, a
        // mixed medium case, a large case, and a power-of-two boundary case.
        let mut cases: Vec<[usize; 14]> = vec![
            [0; 14],
            [1; 14],
            [1, 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41],
            [4093, 31, 29, 37, 101, 103, 107, 109, 113, 127, 131, 137, 139, 3],
            [8191, 128, 128, 1024, 1025, 2048, 1025, 2048, 512, 512, 513, 4096, 4096, 8],
            [8164, 0, 0, 701, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ];
        for arena_len in 0..18usize {
            cases.push([arena_len, 3, 3, 5, 17, 19, 23, 29, 31, 37, 41, 43, 47, 3]);
        }
        for lens in cases {
            let snap = snapshot_with_lens(lens);
            let payload_upper = archived_payload_upper(&snap).unwrap();
            let scratch = serialization_scratch_upper(&snap).unwrap();
            let parts = crate::csr::serialize_framed_snapshot_parts(&snap).unwrap();
            let payload_len = parts.payload_bytes.len() as u64;
            let payload_capacity = parts.payload_bytes.capacity() as u64;
            let frame_len = payload_len + crate::csr::PREAMBLE_SIZE as u64;
            assert!(
                payload_upper >= payload_len,
                "payload upper {payload_upper} < payload {payload_len} for {lens:?}"
            );
            assert_eq!(
                payload_capacity,
                payload_len.next_power_of_two(),
                "serializer capacity growth model changed for {lens:?}"
            );
            // Scratch must cover payload capacity, the simultaneous frame
            // copy, and the retained aligned view copy (frame length).
            assert!(
                scratch >= payload_capacity + frame_len,
                "scratch {scratch} < capacity+frame {} for {lens:?}",
                payload_capacity + frame_len
            );
            assert!(
                scratch >= payload_len + frame_len,
                "scratch {scratch} < payload+frame {} for {lens:?}",
                payload_len + frame_len
            );
            assert!(
                scratch >= 2 * frame_len,
                "scratch {scratch} < frame+view {} for {lens:?}",
                2 * frame_len
            );
        }
    }

    #[test]
    fn remediation02_btree_container_upper_exact_blocks_and_growth() {
        // Leaf block = 16-byte header + 11 slots; internal = leaf + 96.
        let r = "dirty-source-clone";
        assert_eq!(btree_container_upper(0, 48, r).unwrap(), 0);
        assert_eq!(btree_container_upper(1, 48, r).unwrap(), 544);
        assert_eq!(btree_container_upper(1, 24, r).unwrap(), 280);
        assert_eq!(btree_container_upper(11, 48, r).unwrap(), 544);
        // 12 entries: ceil(12/5)=3 leaves + 1 internal level of 1.
        assert_eq!(btree_container_upper(12, 48, r).unwrap(), 3 * 544 + 640);
        assert_eq!(btree_container_upper(12, 24, r).unwrap(), 3 * 280 + 376);
        // Tiny one-entry clone admission (D-R1-1 shape): content 1 +
        // upsert key 4 + shadowed key 4 + map block 544 + set block 280.
        let mut accounting = fabricated_accounting();
        accounting.source_content_bytes = 1;
        accounting.upsert_path_bytes = 4;
        accounting.shadowed_path_bytes = 4;
        accounting.upsert_count = 1;
        accounting.op_count = 1;
        assert_eq!(dirty_source_clone_admission_bytes(&accounting).unwrap(), 833);
        // Overflow remains typed, not wrapping.
        let err = btree_container_upper(u64::MAX, 48, r).unwrap_err();
        assert!(matches!(
            err,
            crate::resource::ResourceBudgetError::CapacityArithmeticOverflow { .. }
        ));
    }

    #[test]
    fn remediation03_arena_envelope_owned_block_boundaries() {
        // Explicit owned arena: one block sized next_pow2(request + 64);
        // no growth block (sized to always fit the largest request).
        // Empty snapshot: request 0 -> capacity 48 -> block 64.
        let snap = snapshot_with_lens([0; 14]);
        assert_eq!(arena_envelope(&snap).unwrap(), (64, 48));
        // Request 2*100=200 -> capacity 248 -> block next_pow2(264)=512.
        let snap = snapshot_with_lens([0, 0, 0, 0, 0, 100, 0, 100, 0, 0, 0, 0, 0, 0]);
        assert_eq!(arena_envelope(&snap).unwrap(), (512, 248));
        // Request 2*1024=2048 -> capacity 2096 -> block next_pow2(2112)=4096.
        let snap = snapshot_with_lens([0, 0, 0, 0, 0, 1024, 0, 1024, 0, 0, 0, 0, 0, 0]);
        assert_eq!(arena_envelope(&snap).unwrap(), (4096, 2096));
        // Wildcard-scale: request 721200 -> capacity 721248 -> block 1048576.
        let snap = snapshot_with_lens([0, 0, 0, 0, 0, 360600, 0, 360600, 0, 0, 0, 0, 0, 0]);
        assert_eq!(arena_envelope(&snap).unwrap(), (1048576, 721248));
        // Scratch for the empty snapshot includes arena block + capacity +
        // frame terms + validation fixed term.
        let snap = snapshot_with_lens([0; 14]);
        let scratch = serialization_scratch_upper(&snap).unwrap();
        assert!(
            scratch >= 64 + 512 + 504,
            "empty scratch {scratch} must cover arena+capacity+frame"
        );
        // Adjacency symmetry reads validated CSR slices, so adding edges
        // does not add heap workspace. The only validation vector is per-file.
        let snap = snapshot_with_lens([0, 0, 0, 0, 13, 12, 13, 12, 0, 0, 0, 0, 0, 0]);
        assert_eq!(validation_workspace_upper(&snap).unwrap(), 0);
    }

    #[test]
    fn remediation02_edge_upper_is_occurrences_times_candidate_nodes() {
        // Fabricated D-R2-1-scale accounting: S=18490, F=2, 600 wildcard
        // stars. The legacy envelope must at least cover
        // (16*anchors + stars*node_upper) * per_edge.
        let budgets = OverlayBudgets::default();
        let changes = DirtyChangeSet::from_changes(Vec::new(), &budgets).unwrap();
        let mut accounting = fabricated_accounting();
        accounting.source_content_bytes = 18490;
        accounting.upsert_count = 2;
        accounting.op_count = 2;
        accounting.star_count_source = 600;
        let envelope = legacy_dirty_ir_envelope(&accounting, &changes).unwrap();
        let per_edge = std::mem::size_of::<crate::ir::IrEdge>() as u64
            + std::mem::size_of::<usize>() as u64
            + 112;
        let edge_floor = (16 * 18492u64 + 600 * 18492u64) * per_edge;
        assert!(
            envelope >= edge_floor,
            "envelope {envelope} must cover occurrences*candidates*per_edge {edge_floor}"
        );
    }

}

#[cfg(all(test, feature = "lang-go"))]
mod governed_go_overlay_tests {
    use super::*;
    use crate::resource::{ResourceBudgetError, ResourceGovernor};

    fn verify(mixed: bool) {
        let (mut sources, manifests) = crate::go_ir::go_waiter_fanout_fixture();
        if mixed {
            let source = sources["consumer00/main.go"].clone();
            let mut repeated = source;
            repeated.truncate(repeated.len() - 2);
            repeated.extend_from_slice(b"miss0()\n}\n");
            sources.insert("consumer00/second.go".into(), repeated);
            #[cfg(feature = "lang-python")]
            sources.insert("aaa.py".into(), b"import missing_module\n".to_vec());
        }
        let budgets = OverlayBudgets { max_overlay_files: 123, ..OverlayBudgets::default() };
        let legacy = crate::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
            &sources, &manifests,
        ).unwrap().into_graph();
        let expected = waiter_control(
            legacy.dependencies.unresolved_module_waiters.iter()
                .map(|(key, members)| (key.as_str(), members.iter().map(String::as_str))),
        );
        assert_eq!(expected.go_keys, 24_200);
        assert_eq!(expected.go_bytes, 449_890);
        assert_eq!(expected.go_memberships, if mixed { 48_400 } else { 24_200 });
        let legacy_snapshot = crate::csr::compile_graph_ir_to_csr(&legacy, crate::csr::CsrHeaderMetadata {
            generation_id: 0, git_oid_len: 0, git_head_oid: [0; 32],
            dirty_sig: [0; 16], built_at_unix: 0,
        }).unwrap();
        let frame = crate::csr::serialize_framed_snapshot(&legacy_snapshot).unwrap().0;
        drop(legacy_snapshot);
        drop(legacy);
        let dirty = DirtyChangeSet::from_changes(
            sources.into_iter().map(|(rel_path, new_bytes)| DirtyFileChange::Added { rel_path, new_bytes }).collect(),
            &budgets,
        ).unwrap();

        let mut gov = ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let mut trace = DirtyOverlayResourceTrace::default();
        let view = compile_dirty_overlay_with_frame_observer(
            &dirty, &manifests, &budgets, &mut gov, Some(&mut trace),
            |bytes| assert_eq!(bytes, frame),
        ).unwrap();
        assert_eq!(trace.test_waiters, expected);
        assert_eq!(trace.transient_after_legacy_release_bytes, 0);
        drop(view);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
        println!("mixed={mixed} keys={} raw_key_bytes={} memberships={} digest={}",
            expected.go_keys, expected.go_bytes, expected.go_memberships, hex::encode(expected.digest));

        if mixed {
            return;
        }
        for (phase, resource, skip) in [
            ("go-resolution", "waiter-key-bytes", 12),
            ("go-resolution", "waiter-key-rows", 1),
            ("compact-builder", "waiters", 1),
            ("dependency-store", "waiter-keys-replacement", 1),
        ] {
            let mut called = false;
            let result = crate::resource::with_test_denial(phase, resource, skip, || {
                compile_dirty_overlay_with_frame_observer(
                    &dirty, &manifests, &budgets, &mut gov, None, |_| called = true,
                )
            });
            assert!(!called);
            assert!(matches!(result, Err(DirtyOverlayFailure::Resource(
                ResourceBudgetError::ManagedBudgetExceeded {
                    phase: actual_phase, resource: actual_resource, requested_bytes, accounted_bytes, limit_bytes,
                },
            )) if actual_phase == phase && actual_resource == resource
                && requested_bytes + accounted_bytes == limit_bytes + 1));
            assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
            println!("denied phase={phase} resource={resource} after_prior_admissions={skip} managed_residue=0");
        }
    }

    #[test]
    fn governed_go_overlay_preserves_waiters_through_compact_conversion() {
        verify(false);
    }

    #[test]
    fn governed_go_overlay_preserves_duplicate_members_and_mixed_namespaces() {
        verify(true);
    }
}

#[cfg(all(test, feature = "lang-rust", feature = "lang-typescript", feature = "lang-java"))]
#[test]
fn governed_resolver_rows_release_on_exact_allocation_failure() {
    let budgets = OverlayBudgets::default();
    for (path, source) in [
        ("lib.rs", "mod missing; mod dual;\n#[path = \"nested/../explicit.rs\"] mod explicit;\nuse crate::explicit::Item; use crate::explicit::provided as provider_fn; use crate::explicit as alias; use crate::explicit::*;\nmod nested { pub struct Member; }\nuse self::nested::Member;\nstruct Receiver; impl Receiver { fn method(&self) {} }\nfn found() {} pub fn caller() { found(); provider_fn(); alias::provided(); let recv: Receiver = Receiver; recv.method(); }"),
        ("entry.ts", "import { missing } from './missing';\nimport './dual'; import '@fixture/known'; import { picked } from './barrel';\nimport { known } from '@fixture/known'; import * as catalog from '@fixture/known';\nclass Parent {} class Child extends Parent {}\nclass Choice {} interface Choice {} class Ambiguous extends Choice {}\nfunction found() {} export function caller() { found(); known(); catalog.known(); }"),
        ("src/main/java/Main.java", "import helper.Service;\nimport missing.lib.Absent;\nclass Base { void shared(String x) {} } class Main extends Base { void found() {} void shared(String x) {} void caller() { int value = 1; { String text = \"v\"; pair(text); shared(text); } found(); pair(value); } void pair(String x) {} void pair(int x) {} }"),
        #[cfg(feature = "lang-swift")]
        ("main.swift", "private class Parent {}\nprivate class Child: Parent {}\nprivate class Choice {}\nprivate struct Choice {}\nprivate class Ambiguous: Choice {}\nprivate func found() {}\nprivate func caller(_ input: Int?) { if let input = input, input > 0 { found() }; missing() }"),
        #[cfg(feature = "lang-kotlin")]
        ("src/main/kotlin/Main.kt", "import kotlin.String\nopen class Parent\nclass Child: Parent { constructor(): super() {} }\nprivate fun found(x: Int) { fun hidden() {} }\nprivate fun duplicate() {}\nprivate fun duplicate() {}\nfun caller() { val x: Int = 1; found(x); found(1_000); missing() }"),
        #[cfg(feature = "lang-bash")]
        ("entry.sh", r#"#!/bin/bash
source "$(dirname "${BASH_SOURCE[0]}")/known.sh"
tie() { :; }
tie
source "$(dirname "${BASH_SOURCE[0]}")/missing.sh"
"#),
        #[cfg(feature = "lang-c")]
        ("entry.c", "#include \"known.h\"\n#include \"missing.h\"\n#define shadow() 1\nstatic int answer(const char *text) { return 42; }\nint caller(void) { return answer(\"v\") + shadow(); }\n"),
        #[cfg(feature = "lang-cpp")]
        ("entry.cpp", "#include \"benign.hpp\"\n#include \"known.hpp\"\n#include \"missing.hpp\"\nclass Service { public: int Member(); };\nint Service::Member() { return 42; }\nint answer() { return 42; }\nint caller() { return answer(); }\n#if FEATURE\nint optional() { return 0; }\n#endif\n"),
        #[cfg(feature = "lang-csharp")]
        ("src/Entry.cs", "using System; class Entry { static int Found() { return 1; } static int Caller() { return Found(); } static int Other() { return Missing(); } static int Clash(object x) { return 1; } static int Clash(dynamic x) { return 2; } }"),
        #[cfg(feature = "lang-go")]
        ("entry.go", "package demo\nimport \"example.test/demo/helper\"\nfunc caller(){ helper.Found(); missing() }\n"),
    ] {
        let mut changes = vec![DirtyFileChange::Added {
            rel_path: path.into(), new_bytes: source.as_bytes().to_vec(),
        }];
        let provider = if path.ends_with(".c") {
            Some(("known.h", "#ifndef KNOWN_H\n#define KNOWN_H\n#endif\n"))
        } else if path.ends_with(".cpp") {
            Some(("known.hpp", "#pragma once\n"))
        } else if path.ends_with(".sh") {
            Some(("known.sh", "#!/bin/bash\nfound() { :; }\ntie() { :; }\n"))
        } else if path.ends_with(".go") {
            Some(("helper/known.go", "package helper\nfunc Found() {}\n"))
        } else if path.ends_with(".java") {
            Some(("src/main/java/helper/Service.java", "package helper; public class Service {}"))
        } else if path.ends_with(".swift") {
            Some(("imports.swift", "import Foundation\n"))
        } else {
            None
        };
        if let Some((provider, source)) = provider {
            changes.push(DirtyFileChange::Added {
                rel_path: provider.into(), new_bytes: source.as_bytes().to_vec(),
            });
        }
        if path == "entry.cpp" {
            changes.push(DirtyFileChange::Added {
                rel_path: "other/known.hpp".into(), new_bytes: b"#pragma once\n".to_vec(),
            });
            changes.push(DirtyFileChange::Added {
                rel_path: "benign.hpp".into(), new_bytes: b"#pragma once\n".to_vec(),
            });
        }
        if path == "lib.rs" {
            for rel in ["dual.rs", "dual/mod.rs", "explicit.rs", "bin.rs"] {
                changes.push(DirtyFileChange::Added {
                    rel_path: rel.into(), new_bytes: if rel == "explicit.rs" {
                        b"pub enum Item {} pub fn Item() {} pub fn provided() {} use crate::missing; use super::undefined;".to_vec()
                    } else if rel == "bin.rs" {
                        br#"#[path = "explicit.rs"] mod explicit; fn main() {}"#.to_vec()
                    } else {
                        b"pub fn provided() {}".to_vec()
                    },
                });
            }
        }
        if path == "entry.ts" {
            for (rel, text) in [
                ("dual.ts", "export function typed() {}"),
                ("dual.js", "export function plain() {}"),
                ("fixture/known.ts", "export function known() {}"),
                ("strict.mts", "import './dual';"),
                ("barrel.ts", "export * from './one'; export * from './two';"),
                ("one.ts", "export function picked() {}"),
                ("two.ts", "export function picked() {}"),
            ] {
                changes.push(DirtyFileChange::Added {
                    rel_path: rel.into(), new_bytes: text.as_bytes().to_vec(),
                });
            }
        }
        if path.ends_with(".cs") {
            changes.push(DirtyFileChange::Added {
                rel_path: "provider/Provided.cs".into(), new_bytes: b"class Provided {}".to_vec(),
            });
        }
        let changes = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
        let manifests = if path.ends_with(".cs") {
            BTreeMap::from([
                ("src/Fixture.csproj".to_owned(), br#"<Project Sdk="Microsoft.NET.Sdk">
                    <PropertyGroup><AssemblyName>Fix<!-- split -->ture</AssemblyName></PropertyGroup>
                    <ItemGroup>
                        < Compile Remove="Suppressed.cs" />
                        <Compile Remove="./Suppressed.cs" />
                        < ProjectReference Include="../provider/Provider.csproj" />
                        <ProjectReference Include="../provider/./Provider.csproj" />
                    </ItemGroup>
                </Project>"#.to_vec()),
                ("provider/Provider.csproj".to_owned(), br#"<Project Sdk="Microsoft.NET.Sdk">
                    <PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup>
                    <ItemGroup><Compile Include="Provided.cs" /></ItemGroup>
                </Project>"#.to_vec()),
            ])
        } else if path.ends_with(".go") {
            BTreeMap::from([("go.mod".to_owned(), b"module example.test/demo\ngo 1.22\n".to_vec())])
        } else if path.ends_with(".rs") {
            BTreeMap::from([("Cargo.toml".to_owned(), br#"[package]
name = "fixture"
[lib]
path = "lib.rs"
[[bin]]
path = "bin.rs"
[workspace]
members = [
    ".",
]
[dependencies]
provider = { path = "provider" }
[dev-dependencies]
provider = { path = "provider" }
[build-dependencies]
provider = { path = "provider" }
[workspace.dependencies]
shared = { path = "provider", package = "provider" }
[target.'cfg(unix)'.dependencies]
platform = "1.0"
"#.to_vec()), ("provider/Cargo.toml".to_owned(), b"[package]\nname = \"provider\"\n".to_vec()),
                ("malformed/Cargo.toml".to_owned(), b"unsupported syntax\n".to_vec())])
        } else if path.ends_with(".ts") {
            BTreeMap::from([("tsconfig.json".to_owned(), br#"{
                // Paths and array rows are parsed before retaining the configuration.
                "compilerOptions": { "baseUrl": "./fixture", "paths": { "@fixture/*": ["./*"], }, },
            }"#.to_vec())])
        } else {
            BTreeMap::new()
        };
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let mut resources = vec!["declaration-node-order", "resolver-edges", "resolver-unresolved"];
        if [".rs", ".ts", ".sh", ".cs", ".kt", ".c", ".cpp", ".java"].iter().any(|suffix| path.ends_with(suffix)) {
            resources.extend(["resolver-dependency-waiters", "resolver-dependency-text"]);
        }
        if [".sh", ".c", ".cpp", ".go", ".java"].iter().any(|suffix| path.ends_with(suffix)) {
            resources.push("resolver-dependency-files");
        }
        if path.ends_with(".swift") {
            resources.extend([
                "swift-fingerprint-nodes", "swift-fingerprint-edges",
                "swift-extraction-symbols", "swift-extraction-hash",
                "swift-extraction-pending", "swift-extraction-imports",
                "swift-extraction-raw-inherits", "swift-extraction-raw-calls",
                "swift-extraction-inheritances", "swift-extraction-calls",
                "swift-extraction-blocks", "swift-extraction-bindings",
                "swift-resolver-index-order", "swift-resolver-index-keys", "swift-resolver-index-values",
                "swift-resolver-applicable", "swift-resolver-uncertain",
                "swift-resolver-candidate-rows", "swift-resolver-candidate-text",
                "swift-resolver-superclass-rows",
            ]);
        }
        if path.ends_with(".rs") {
            resources.extend([
                "rust-extraction-pending", "rust-extraction-hash",
                "rust-extraction-signatures", "rust-extraction-symbols",
                "cargo-bin-path-rows", "cargo-test-path-rows", "cargo-multiline-array",
                "cargo-array-rows", "cargo-array-text",
                "rust-cargo-dependency-order", "rust-cargo-dependency-rows",
                "rust-cargo-dependency-alias-text", "rust-cargo-dependency-target-text",
                "rust-cargo-test-dependency-order", "rust-cargo-test-dependency-rows",
                "rust-cargo-package-rows", "rust-cargo-package-text",
                "rust-cargo-package-root-rows", "rust-cargo-package-root-text",
                "rust-cargo-root-probe", "rust-cargo-cfg-rows",
                "rust-cargo-parsed-catalog", "rust-cargo-parser-diagnostic",
                "rust-cargo-parsed-workspace-dependencies", "rust-cargo-parsed-normal-dependencies",
                "rust-cargo-parsed-dev-dependencies", "rust-cargo-parsed-build-dependencies",
                "rust-cargo-parsed-conditional-dependencies",
                "rust-module-frontier", "rust-module-visited-pairs",
                "rust-module-ambiguous-root-pairs", "rust-module-ambiguous-parent-pairs",
                "rust-module-ambiguity-groups", "rust-module-ambiguity-candidates", "rust-module-ambiguity-text",
                "rust-resolver-topology-candidate-rows", "rust-resolver-topology-candidate-text",
                "rust-module-child-order", "rust-module-child-rows", "rust-module-child-text",
                "rust-file-topology-order", "rust-file-topology-rows", "rust-file-topology-text",
                "rust-imported-symbols", "rust-imported-modules", "rust-imported-binding-text",
                "rust-imported-glob-rows", "rust-method-search-files",
                "rust-call-path-segments", "rust-call-inline-segments", "rust-call-matching-symbols",
                "rust-module-path-text", "rust-module-path-segments", "rust-module-ambiguous-paths",
                "rust-resolver-candidate-rows", "rust-resolver-candidate-text",
                "rust-use-inline-segments", "rust-use-inline-text",
            ]);
        }
        if path.ends_with(".ts") {
            resources.extend([
                "ts_js-extraction-pending", "ts_js-extraction-unrepresentable",
                "ts_js-extraction-signatures", "ts_js-extraction-symbols",
                "ts-js-json-comments", "ts-js-json-object-rows", "ts-js-json-array-rows", "ts-js-json-text",
                "ts-js-config-pattern-rows", "ts-js-config-target-rows",
                "ts-js-config-lookup-path", "ts-js-config-base-url-segments", "ts-js-config-retained-path",
                "ts-js-imported-symbols", "ts-js-imported-namespaces", "ts-js-import-edge-target",
                "ts-js-local-candidate-rows", "ts-js-local-candidate-text", "ts-js-heritage-target",
                "ts-js-specifier-lookup-text", "ts-js-specifier-path-segments", "ts-js-specifier-alias-hits",
                "ts-js-specifier-candidate-text", "ts-js-specifier-candidate-rows", "ts-js-specifier-diagnostic",
                "ts-js-export-candidate-text", "ts-js-export-candidate-rows", "ts-js-export-candidate-output",
                "ts-js-config-rows", "ts-js-config-path",
            ]);
        }
        if path.ends_with(".java") {
            resources.extend([
                "java-extraction-imports", "java-extraction-hash", "java-extraction-symbols",
                "java-extraction-signatures", "java-extraction-type-parameters",
                "java-extraction-raw-bodies", "java-extraction-bodies",
                "java-extraction-callable-order", "java-extraction-erased-signatures",
                "java-extraction-erased-collisions", "java-extraction-body-event-rows",
                "java-extraction-argument-rows", "java-extraction-body-text",
                "java-resolver-local-bindings", "java-resolver-local-scope-boundaries",
                "java-declaration-index-keys", "java-declaration-index-values",
                "java-retained-parameter-rows",
            ]);
        }
        if path.ends_with(".go") {
            resources.extend([
                "go-extraction-imports", "go-extraction-symbols", "go-extraction-signatures",
                "go-extraction-bodies", "go-extraction-body-symbols", "go-extraction-hash",
            ]);
        }
        if path.ends_with(".kt") {
            resources.extend([
                "kotlin-extraction-imports", "kotlin-extraction-symbols", "kotlin-extraction-hash",
                "kotlin-extraction-supertypes", "kotlin-extraction-constructors", "kotlin-extraction-calls",
                "kotlin-extraction-argument-rows", "kotlin-extraction-argument-text", "kotlin-extraction-integer-text",
                "kotlin-index-symbols", "kotlin-index-members",
                "kotlin-index-top-level-package", "kotlin-index-top-level-qualified",
                "kotlin-index-type-package", "kotlin-index-type-qualified",
                "kotlin-index-heritage",
                "kotlin-lexical-variable-rows", "kotlin-lexical-function-rows", "kotlin-lexical-binding-text",
                "kotlin-extraction-ordinal-order", "kotlin-extraction-ordinal-groups", "kotlin-extraction-ordinal-text",
            ]);
        }
        if path.ends_with(".sh") {
            resources.extend([
                "bash-extraction-symbols", "bash-extraction-unrepresentable",
                "bash-extraction-sources", "bash-extraction-calls",
                "bash-extraction-taint-spans", "bash-extraction-hash",
                "bash-resolver-source-providers", "bash-resolver-candidate-index",
                "bash-resolver-candidate-keys", "bash-resolver-candidate-text",
                "bash-cycle-paths", "bash-cycle-adjacency", "bash-cycle-membership",
                "bash-cycle-neighbors", "bash-cycle-visited", "bash-cycle-frontier",
            ]);
        }
        if path.ends_with(".cs") {
            resources.extend([
                "csharp-extraction-symbols", "csharp-extraction-usings", "csharp-extraction-signatures",
                "csharp-extraction-scope-contexts", "csharp-extraction-hash",
                "csproj-xml-attribute-rows", "csproj-xml-stack",
                "csproj-xml-path-components", "csproj-xml-path-text", "csproj-xml-property-text",
                "csproj-xml-include-rows", "csproj-xml-remove-rows", "csproj-xml-reference-rows",
                "csproj-xml-include-index", "csproj-xml-remove-index", "csproj-xml-reference-index",
                "csproj-topology-owner-rows", "csproj-topology-block-rows", "csproj-topology-assignment-text",
                "csproj-topology-manifest-rows", "csproj-topology-directory-rows", "csproj-topology-project-rows",
                "csproj-topology-manifest-text", "csproj-topology-source-rows", "csproj-topology-source-text",
                "csproj-topology-project-text",
                "csharp-member-callable-order", "csharp-member-collision-pairs",
                "csharp-member-collision-groups", "csharp-member-collision-peers",
                "csharp-member-collision-text",
                "csharp-logical-type-order", "csharp-logical-type-rows", "csharp-logical-type-parts",
                "csharp-logical-part-file",
            ]);
        }
        if path.ends_with(".c") {
            resources.extend([
                "c-extraction-top-nodes", "c-extraction-guard-spans",
                "c-extraction-signatures", "c-extraction-symbols", "c-extraction-hash",
                "c-call-name-rows", "c-call-name-text",
                "c-tu-seen-rows", "c-tu-seen-text",
                "c-tu-captured-name-rows", "c-tu-captured-declaration-rows", "c-tu-captured-text",
                "c-tu-captured-parameters", "c-tu-captured-type-qualifiers",
                "c-extraction-bodies", "c-extraction-calls",
            ]);
        }
        if path.ends_with(".cpp") {
            resources.extend([
                "cpp-extraction-includes", "cpp-extraction-signatures",
                "cpp-extraction-symbols", "cpp-extraction-hash",
                "cpp-ordinal-keys", "cpp-ordinal-text",
                "cpp-extraction-calls", "cpp-extraction-call-owners",
                "cpp-provider-free-rows", "cpp-provider-member-rows",
                "cpp-provider-query-order", "cpp-provider-query-cohorts",
                "cpp-tu-reachability-seen", "cpp-tu-reachability-frontier",
                "cpp-include-candidate-rows", "cpp-include-candidate-text",
            ]);
        }
        if [".rs", ".ts", ".go", ".cs", ".kt", ".c", ".cpp", ".java"].iter().any(|suffix| path.ends_with(suffix)) {
            resources.push("export-summary-path");
        }
        if [".rs", ".ts", ".go", ".sh", ".cs", ".kt", ".c", ".cpp", ".java"].iter().any(|suffix| path.ends_with(suffix)) {
            resources.push("export-summaries");
        }
        for resource in resources {
            let failure = crate::resource::with_test_exact_allocation_failure("compact-builder", resource, || {
                compile_dirty_overlay_with_frame_observer(
                    &changes, &manifests, &budgets, &mut governor, None,
                    |_| panic!("observed a frame for {path} after allocator denial at {resource}"),
                )
            });
            assert!(matches!(failure, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource: denied, .. },
            )) if denied == resource), "expected exact failure at {resource} for {path}");
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0, "{path} at {resource}");
        }
        if path.ends_with(".cs") {
            let manifests = BTreeMap::from([(
                "src/Fixture.csproj".to_owned(),
                br#"<Project Sdk="Microsoft.NET.Sdk" Sdk="Duplicate" />"#.to_vec(),
            )]);
            let resource = "csproj-xml-diagnostic-text";
            let failure = crate::resource::with_test_exact_allocation_failure("compact-builder", resource, || {
                compile_dirty_overlay_with_frame_observer(
                    &changes, &manifests, &budgets, &mut governor, None,
                    |_| panic!("observed a frame after denial of the XML diagnostic"),
                )
            });
            assert!(matches!(failure, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource: denied, .. },
            )) if denied == resource));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }
    }
}

#[cfg(all(test, feature = "lang-python"))]
mod governed_python_named_tests {
    use super::*;
    use std::fmt::Write;

    fn module(index: usize, path_bytes: usize) -> String {
        format!("module_{index:02}{}", "x".repeat(path_bytes - 12))
    }

    fn fixture(branching: bool) -> BTreeMap<String, Vec<u8>> {
        let mut sources = BTreeMap::new();
        if branching {
            let head = module(0, 174);
            let leaf = module(26, 171);
            let mut joins = format!("from {leaf} import chosen\n");
            for index in 1..=25 {
                let branch = module(index, 171);
                writeln!(joins, "if condition_{index}:\n    from {branch} import chosen").unwrap();
                sources.insert(format!("{branch}.py"), format!("from {leaf} import chosen\n").into_bytes());
            }
            sources.insert(format!("{leaf}.py"), b"def chosen():\n    pass\n".to_vec());
            sources.insert(format!("{head}.py"), joins.into_bytes());
            sources.insert("consumer.py".into(), format!("from {head} import chosen\n").into_bytes());
        } else {
            for index in 0..16 {
                let name = module(index, 115);
                let source = if index == 15 {
                    b"def chosen():\n    pass\n".to_vec()
                } else {
                    format!("from {} import chosen\n", module(index + 1, 115)).into_bytes()
                };
                sources.insert(format!("{name}.py"), source);
            }
            sources.insert("consumer.py".into(), format!("from {} import chosen\n", module(0, 115)).into_bytes());
        }
        sources
    }

    #[test]
    fn named_evidence_recursive_owners_in_overlay() {
        for (branching, count, bytes) in [(false, 16, 1840), (true, 27, 4620)] {
            let sources = fixture(branching);
            let manifests = BTreeMap::new();
            let legacy = crate::WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
                .unwrap().into_graph();
            let edge = legacy.edges.iter().find(|edge| {
                edge.provenance.site_file == "consumer.py"
                    && edge.provenance.kind == crate::ir::EdgeProvenanceKind::ReExportChainImport
            }).expect("transitive named import edge");
            assert_eq!(edge.provenance.evidence.len(), count);
            assert_eq!(edge.provenance.evidence.iter().map(String::len).sum::<usize>(), bytes);
            let snapshot = crate::csr::compile_graph_ir_to_csr(&legacy, crate::csr::CsrHeaderMetadata {
                generation_id: 0, git_oid_len: 0, git_head_oid: [0; 32],
                dirty_sig: [0; 16], built_at_unix: 0,
            }).unwrap();
            let frame = crate::csr::serialize_framed_snapshot(&snapshot).unwrap().0;
            let budgets = OverlayBudgets::default();
            let dirty = DirtyChangeSet::from_changes(
                sources.into_iter().map(|(rel_path, new_bytes)| DirtyFileChange::Added { rel_path, new_bytes }).collect(),
                &budgets,
            ).unwrap();
            let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
            let view = compile_dirty_overlay_with_frame_observer(
                &dirty, &manifests, &budgets, &mut governor, None, |actual| assert_eq!(actual, frame),
            ).unwrap();
            drop(view);
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

            for resource in ["serializer-arena", "serializer-payload", "serialization-frame-copy"] {
                let result = crate::resource::with_test_exact_allocation_failure("dirty-overlay", resource, || {
                    compile_dirty_overlay_with_frame_observer(
                        &dirty, &manifests, &budgets, &mut governor, None,
                        |_| panic!("the observer ran after a serializer allocation failure"),
                    )
                });
                assert!(matches!(result, Err(DirtyOverlayFailure::Resource(
                    crate::resource::ResourceBudgetError::AllocatorReserveFailed {
                        phase: "dirty-overlay", resource: failed_resource, ..
                    },
                )) if failed_resource == resource));
                assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
            }

            let mut observed = false;
            let result = crate::resource::with_test_denial("python-named-export", "evidence-paths", 12, || {
                compile_dirty_overlay_with_frame_observer(
                    &dirty, &manifests, &budgets, &mut governor, None, |_| observed = true,
                )
            });
            assert!(!observed);
            assert!(matches!(result, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::ManagedBudgetExceeded {
                    phase: "python-named-export", resource: "evidence-paths", ..
                },
            ))));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
            println!("branching={branching} evidence_paths={count} key_bytes={bytes} recursive_denial_residue=0");
        }
    }

    #[test]
    fn inferred_call_retains_visited_owners_in_overlay() {
        let sources = BTreeMap::from([(
            "dispatch.py".into(),
            b"class Service:\n    def ping(self):\n        pass\n\ndef build():\n    return Service()\n\ndef run():\n    obj = build()\n    return obj.ping()\n".to_vec(),
        )]);
        let manifests = BTreeMap::new();
        let legacy = crate::WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
            .unwrap().into_graph();
        assert!(legacy.edges.iter().any(|edge| {
            edge.provenance.site_file == "dispatch.py" && edge.provenance.site_line == 10
        }));
        let snapshot = crate::csr::compile_graph_ir_to_csr(&legacy, crate::csr::CsrHeaderMetadata {
            generation_id: 0, git_oid_len: 0, git_head_oid: [0; 32],
            dirty_sig: [0; 16], built_at_unix: 0,
        }).unwrap();
        let frame = crate::csr::serialize_framed_snapshot(&snapshot).unwrap().0;
        let budgets = OverlayBudgets::default();
        let dirty = DirtyChangeSet::from_changes(
            sources.into_iter().map(|(rel_path, new_bytes)| DirtyFileChange::Added { rel_path, new_bytes }).collect(),
            &budgets,
        ).unwrap();
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let view = compile_dirty_overlay_with_frame_observer(
            &dirty, &manifests, &budgets, &mut governor, None, |actual| assert_eq!(actual, frame),
        ).unwrap();
        drop(view);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        for resource in ["python-inference-visited-rows", "python-inference-visited-text"] {
            let result = crate::resource::with_test_exact_allocation_failure("python-named-export", resource, || {
                compile_dirty_overlay_with_frame_observer(
                    &dirty, &manifests, &budgets, &mut governor, None,
                    |_| panic!("the observer ran after an inference allocation failure"),
                )
            });
            assert!(matches!(result, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed {
                    phase: "python-named-export", resource: failed_resource, ..
                },
            )) if failed_resource == resource));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }
    }

    #[test]
    fn named_candidates_survive_compact_overlay_lowering() {
        let sources = BTreeMap::from([
            ("a.py".into(), b"def selected():\n    pass\n".to_vec()),
            ("b.py".into(), b"def selected():\n    pass\n".to_vec()),
            ("chooser.py".into(), b"if flag:\n    from a import selected\nelse:\n    from b import selected\n".to_vec()),
            ("consumer.py".into(), b"from chooser import selected\nimport chooser\nselected()\nchooser.selected()\n".to_vec()),
        ]);
        let manifests = BTreeMap::new();
        let legacy = crate::WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
            .unwrap().into_graph();
        let ambiguous = legacy.unresolved_references.iter().filter(|reference| {
            reference.file == "consumer.py"
                && matches!(&reference.reason, crate::ir::UnresolvedRefReason::AmbiguousTarget { candidates }
                    if candidates.len() == 2 && candidates[0].starts_with("a.py::") && candidates[1].starts_with("b.py::"))
        }).count();
        assert!(ambiguous >= 2, "expected named import and qualified-call candidates");

        let buds = OverlayBudgets::default();
        let changes = DirtyChangeSet::from_changes(
            sources.into_iter().map(|(rel_path, new_bytes)| DirtyFileChange::Added { rel_path, new_bytes }).collect(),
            &buds,
        ).unwrap();
        let reference = crate::csr::compile_graph_ir_to_csr(&legacy, crate::csr::CsrHeaderMetadata {
            generation_id: 0, git_oid_len: 0, git_head_oid: [0; 32],
            dirty_sig: [0; 16], built_at_unix: 0,
        }).unwrap();
        let bytes = crate::csr::serialize_framed_snapshot(&reference).unwrap().0;
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let view = compile_dirty_overlay_with_frame_observer(
            &changes, &manifests, &buds, &mut governor, None,
            |frame| assert_eq!(frame, bytes),
        ).unwrap();
        assert!(governor.ledger_snapshot().persistent_graph_bytes > 0);
        drop(view);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

        for site in ["candidate-copy", "provenance-copy", "resolved-row-text-copy", "resolved-edge-rows", "unresolved-rows", "module-index-rows"] {
            let result = crate::resource::with_test_exact_allocation_failure("python-overlay-output", site, || {
                compile_dirty_overlay_with_frame_observer(
                    &changes, &manifests, &buds, &mut governor, None,
                    |_| panic!("the frame observer ran after an allocation failure at {site}"),
                )
            });
            assert!(matches!(result, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource, .. },
            )) if resource == site), "expected exact allocation failure at {site}");
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }
    }

    #[test]
    fn overlay_input_payload_failures_leave_no_reservation() {
        let budgets = OverlayBudgets::default();
        #[allow(unused_mut)]
        let mut changes = vec![DirtyFileChange::Added {
            rel_path: "src/module.py".into(), new_bytes: b"def target():\n    pass\n".to_vec(),
        }];
        #[cfg(feature = "lang-rust")]
        changes.push(DirtyFileChange::Added {
            rel_path: "src/lib.rs".into(), new_bytes: b"pub fn target() {}\n".to_vec(),
        });
        let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
        let manifests = BTreeMap::from([(".\\Cargo.toml".into(), b"[package]\nname = 'overlay'\n".to_vec())]);
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        for site in [
            "captured-source-path", "captured-source-entries",
            "captured-source-order", "captured-source-references",
            "captured-manifest-path", "captured-manifest-order",
            "captured-manifest-entries", "captured-manifest-references",
            "python-export-summaries",
            #[cfg(feature = "lang-rust")]
            "partition-manifests",
        ] {
            let result = crate::resource::with_test_exact_allocation_failure("compact-builder", site, || {
                compile_dirty_overlay_with_frame_observer(
                    &dirty, &manifests, &budgets, &mut governor, None,
                    |_| panic!("the frame observer ran after an input allocation failure"),
                )
            });
            assert!(matches!(result, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource, .. },
            )) if resource == site));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }
    }

    #[test]
    fn python_public_export_and_binding_denials_release_all_owners() {
        let budgets = OverlayBudgets::default();
        let changes = DirtyChangeSet::from_changes([
            ("caller.py", "from pkg import *\nfrom pkg import chosen as named\nchosen()\nnamed()\n"),
            ("pkg/__init__.py", "from .provider import *\n"),
            ("pkg/provider.py", "def chosen():\n    return 1\n"),
        ].into_iter().map(|(path, source)| DirtyFileChange::Added {
            rel_path: path.into(), new_bytes: source.as_bytes().to_vec(),
        }).collect(), &budgets).unwrap();
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let view = compile_dirty_overlay_with_frame_observer(
            &changes, &BTreeMap::new(), &budgets, &mut governor, None, |_| {},
        ).unwrap();
        drop(view);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        for (phase, site) in [
            ("python-named-export", "public-export-names"),
            ("python-named-export", "public-export-dependencies"),
            ("python-named-export", "wildcard-names"),
            ("python-named-export", "wildcard-bindings"),
            ("python-named-export", "import-bindings"),
            ("python-named-export", "dependency-files"),
            ("python-overlay-output", "dependency-key-text"),
        ] {
            let failure = crate::resource::with_test_exact_allocation_failure(phase, site, || {
                compile_dirty_overlay_with_frame_observer(
                    &changes, &BTreeMap::new(), &budgets, &mut governor, None,
                    |_| panic!("frame observed after denial at {site}"),
                )
            });
            assert!(matches!(failure, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource, .. },
            )) if resource == site), "expected exact allocation failure at {site}");
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        }
    }

    #[test]
    fn governed_python_c3_releases_linearization_owners() {
        let budgets = OverlayBudgets::default();
        let changes = DirtyChangeSet::from_changes([
            ("bases.py", "class Parent:\n    def method(self):\n        return 1\n"),
            ("child.py", "from bases import Parent\nAlias = Parent\n__all__ = ['Child', 'Alias', 'Child']\nclass GenericBase(list[Parent]):\n    pass\nclass Child(Parent):\n    def __init__(self):\n        self.cache = Parent()\n    def call(self) -> Parent:\n        self.method()\n        return super().method()\n"),
        ].into_iter().map(|(path, source)| DirtyFileChange::Added {
            rel_path: path.into(), new_bytes: source.as_bytes().to_vec(),
        }).collect(), &budgets).unwrap();
        let manifests = BTreeMap::new();
        let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
            &changes.upserted_sources(), &manifests,
        ).unwrap();
        assert!(legacy.graph().edges.iter().any(|edge| {
            edge.provenance.kind == crate::ir::EdgeProvenanceKind::SuperMethodDispatch
        }));
        let snapshot = crate::csr::compile_graph_ir_to_csr(legacy.graph(), crate::csr::CsrHeaderMetadata {
            generation_id: 0, git_oid_len: 0, git_head_oid: [0; 32],
            dirty_sig: [0; 16], built_at_unix: 0,
        }).unwrap();
        let frame = crate::csr::serialize_framed_snapshot(&snapshot).unwrap().0;
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let view = compile_dirty_overlay_with_frame_observer(
            &changes, &manifests, &budgets, &mut governor, None, |bytes| assert_eq!(bytes, frame),
        ).unwrap();
        drop(view);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        for (phase, resource) in [
            ("python-named-export", "mro-stack"),
            ("python-named-export", "mro-direct-bases"),
            ("python-named-export", "mro-dependency-paths"),
            ("python-named-export", "mro-path-text"),
            ("python-named-export", "mro-base-keys"),
            ("python-named-export", "mro-sequences"),
            ("python-named-export", "mro-class-text"),
            ("python-named-export", "mro-result"),
            ("compact-builder", "declaration-node-order"),
            ("compact-builder", "declaration-node-text"),
            ("compact-builder", "python-extraction-symbols"),
            ("compact-builder", "python-extraction-signatures"),
            ("compact-builder", "python-extraction-imports"),
            ("compact-builder", "python-extraction-scopes"),
            ("compact-builder", "python-extraction-containers"),
            ("compact-builder", "python-extraction-scope-stack"),
            ("compact-builder", "python-site-symbol-order"),
            ("compact-builder", "python-site-calls"),
            ("compact-builder", "python-site-imports"),
            ("compact-builder", "python-site-import-names"),
            ("compact-builder", "python-site-import-text"),
            ("compact-builder", "python-site-references"),
            ("compact-builder", "python-site-bases"),
            ("compact-builder", "python-site-scope-stack"),
            ("compact-builder", "python-site-symbol-stack"),
            ("compact-builder", "python-site-class-stack"),
            ("compact-builder", "python-site-expression-text"),
            ("compact-builder", "python-site-attribute-segments"),
            ("compact-builder", "python-site-return-rows"),
            ("compact-builder", "python-site-self-binding-rows"),
            ("compact-builder", "python-site-alias-rows"),
            ("compact-builder", "python-site-static-exports"),
            ("compact-builder", "python-site-semantic-groups"),
            ("compact-builder", "python-site-semantic-group-rows"),
            ("compact-builder", "python-site-base-arguments"),
            ("compact-builder", "python-extraction-branch-stack"),
            ("compact-builder", "python-extraction-binding-links"),
        ] {
            let failure = crate::resource::with_test_exact_allocation_failure(phase, resource, || {
                compile_dirty_overlay_with_frame_observer(
                    &changes, &manifests, &budgets, &mut governor, None,
                    |_| panic!("frame observed after allocation failure at {resource}"),
                )
            });
            assert!(matches!(failure, Err(DirtyOverlayFailure::Resource(
                crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource: denied, .. },
            )) if denied == resource));
            assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0, "{resource}");
        }
    }

    #[test]
    fn relative_named_export_key_denial_releases_all_owners() {
        let budgets = OverlayBudgets::default();
        let changes = DirtyChangeSet::from_changes([
            ("caller.py", "from pkg import chosen\nchosen()\n"),
            ("pkg/__init__.py", "from .exports import chosen\n"),
            ("pkg/exports.py", "from .provider import chosen\n"),
            ("pkg/provider.py", "def chosen():\n    return 1\n"),
        ].into_iter().map(|(path, source)| DirtyFileChange::Added {
            rel_path: path.into(), new_bytes: source.as_bytes().to_vec(),
        }).collect(), &budgets).unwrap();
        let mut governor = crate::resource::ResourceGovernor::new(overlay_unbounded_production_resource_config());
        let failure = crate::resource::with_test_exact_allocation_failure(
            "python-named-export", "import-module-key", || {
                compile_dirty_overlay_with_frame_observer(
                    &changes, &BTreeMap::new(), &budgets, &mut governor, None,
                    |_| panic!("frame observed after denied import key allocation"),
                )
            },
        );
        assert!(matches!(failure, Err(DirtyOverlayFailure::Resource(
            crate::resource::ResourceBudgetError::AllocatorReserveFailed { resource: "import-module-key", .. },
        ))));
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }
}
