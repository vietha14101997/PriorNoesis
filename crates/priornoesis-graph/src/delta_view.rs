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
            .filter_map(|(k, op)| match op {
                NormalizedOp::Tombstone => Some(k.clone()),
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

impl From<crate::resource::ResourceBudgetError> for DeltaViewError {
    fn from(e: crate::resource::ResourceBudgetError) -> Self {
        Self::ResourceBudget(e.to_string())
    }
}

impl From<CsrBuildError> for DeltaViewError {
    fn from(e: CsrBuildError) -> Self {
        Self::CsrBuild(e.to_string())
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
    pub retained_view_bytes: u64,
}

fn overlay_unbounded_production_resource_config() -> crate::resource::ResourceBudgetConfig {
    let mut config = crate::resource::ResourceBudgetConfig::default();
    // compile_dirty_overlay previously performed no governor admission at all.
    // The production entrypoint therefore uses unlimited logical ceilings so the
    // temporary S2D adapter does not silently introduce stricter input acceptance.
    // Development measurement uses the explicit finite test-support entrypoint.
    config.max_working_buffer_bytes = u64::MAX;
    config.max_managed_allocation_bytes = u64::MAX;
    config.max_disk_bytes = u64::MAX;
    config
}

fn overlay_capacity_overflow() -> crate::resource::ResourceBudgetError {
    crate::resource::ResourceBudgetError::CapacityArithmeticOverflow {
        phase: "dirty-overlay",
        resource: "legacy-ir-envelope",
    }
}

/// Conservative pre-construction admission envelope for the temporary legacy
/// dirty-subset intermediate. Record counts are bounded by input bytes plus the
/// post-build OverlayBudgets cardinalities; string/content duplication is
/// bounded by an explicit input multiplier. This is a logical checked admission
/// envelope for an otherwise ordinary legacy allocation, not byte-exact physical
/// memory enforcement by the Rust or tree-sitter allocators.
fn legacy_dirty_ir_envelope(
    changes: &DirtyChangeSet,
    total_manifest_bytes: usize,
    budgets: &OverlayBudgets,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    let source_bytes = u64::try_from(changes.aggregate_source_bytes())
        .map_err(|_| overlay_capacity_overflow())?;
    let manifest_bytes = u64::try_from(total_manifest_bytes)
        .map_err(|_| overlay_capacity_overflow())?;
    let upserts = u64::try_from(changes.upsert_count().max(1))
        .map_err(|_| overlay_capacity_overflow())?;
    let input = source_bytes
        .checked_add(manifest_bytes)
        .and_then(|v| v.checked_add(upserts.checked_mul(128)?))
        .ok_or_else(overlay_capacity_overflow)?;
    // Every synthesized module is bounded by upserted file count; non-module
    // syntax nodes require at least one source byte in the temporary parser-mediated
    // adapter. Edge provenance multiplicity is conservatively capped at sixteen
    // recorded edges per input byte, then by the existing post-build edge budget.
    let node_input_upper = input
        .checked_add(upserts)
        .ok_or_else(overlay_capacity_overflow)?;
    let node_upper = node_input_upper.min(budgets.max_delta_nodes as u64);
    let edge_input_upper = input
        .checked_add(upserts)
        .and_then(|v| v.checked_mul(16))
        .ok_or_else(overlay_capacity_overflow)?;
    let edge_upper = edge_input_upper.min(budgets.max_delta_edges as u64);
    let per_node = (std::mem::size_of::<crate::ir::IrNode>() + 160) as u64;
    let per_edge = (std::mem::size_of::<crate::ir::IrEdge>() + 160) as u64;
    let per_file = (std::mem::size_of::<crate::ir::FileIrSummary>() + 256) as u64;
    let fixed = 1024u64.checked_mul(1024).ok_or_else(overlay_capacity_overflow)?;
    let variable_copy_upper = input
        .checked_mul(24)
        .ok_or_else(overlay_capacity_overflow)?;
    fixed
        .checked_add(variable_copy_upper)
        .and_then(|v| v.checked_add(node_upper.checked_mul(per_node)?))
        .and_then(|v| v.checked_add(edge_upper.checked_mul(per_edge)?))
        .and_then(|v| v.checked_add(upserts.checked_mul(per_file)?))
        .ok_or_else(overlay_capacity_overflow)
}

fn csr_snapshot_live_content_bytes(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    fn vec_len_bytes<T>(v: &Vec<T>) -> Result<u64, crate::resource::ResourceBudgetError> {
        u64::try_from(v.len())
            .ok()
            .and_then(|n| n.checked_mul(std::mem::size_of::<T>() as u64))
            .ok_or_else(overlay_capacity_overflow)
    }
    let mut total = 0u64;
    macro_rules! add_vec {
        ($field:ident) => {
            total = total
                .checked_add(vec_len_bytes(&snap.$field)?)
                .ok_or_else(overlay_capacity_overflow)?;
        };
    }
    add_vec!(string_arena);
    add_vec!(files);
    add_vec!(file_capabilities);
    add_vec!(nodes);
    add_vec!(out_offsets);
    add_vec!(out_edges);
    add_vec!(in_offsets);
    add_vec!(in_edges);
    add_vec!(terms);
    add_vec!(term_idf_q16);
    add_vec!(posting_offsets);
    add_vec!(posting_file_ids);
    add_vec!(posting_scores_q16);
    add_vec!(community_names);
    Ok(total)
}

/// Conservative upper bound for the two in-memory copies used by the legacy
/// `serialize_framed_snapshot` implementation (the rkyv payload byte string and
/// the final framed Vec). The payload contains each live vector byte range plus
/// small fixed root/vector/alignment metadata. 4096 bytes is a conservative
/// bound for that fixed metadata over the fourteen vector fields and header;
/// live vector bytes are counted exactly rather than using capacity. This is a
/// logical admission envelope for ordinary serializer allocations, not a claim
/// of byte-exact control over the global Rust allocator.
fn serialization_scratch_upper(
    snap: &crate::csr::CsrGraphSnapshot,
) -> Result<u64, crate::resource::ResourceBudgetError> {
    let live = csr_snapshot_live_content_bytes(snap)?;
    let payload_upper = live
        .checked_add(4096)
        .ok_or_else(overlay_capacity_overflow)?;
    payload_upper
        .checked_mul(2)
        .and_then(|v| v.checked_add(crate::csr::PREAMBLE_SIZE as u64))
        .ok_or_else(overlay_capacity_overflow)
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
    mut gov: &mut crate::resource::ResourceGovernor,
    mut trace: Option<&mut DirtyOverlayResourceTrace>,
    mut observe_frame: F,
) -> Result<OwnedCsrView, DeltaViewError>
where
    F: FnMut(&[u8]),
{
    budgets.validate()?;
    let mut total_manifest_bytes = 0usize;
    for bytes in manifests.values() {
        if bytes.len() > budgets.max_single_manifest_bytes {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_single_manifest_bytes",
                actual: bytes.len(),
                limit: budgets.max_single_manifest_bytes,
            });
        }
        total_manifest_bytes = total_manifest_bytes.saturating_add(bytes.len());
        if total_manifest_bytes > budgets.max_total_manifest_bytes {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_total_manifest_bytes",
                actual: total_manifest_bytes,
                limit: budgets.max_total_manifest_bytes,
            });
        }
    }

    let clone_bytes = u64::try_from(changes.aggregate_source_bytes())
        .map_err(|_| overlay_capacity_overflow())?
        .checked_add(
            u64::try_from(changes.upsert_count())
                .map_err(|_| overlay_capacity_overflow())?
                .checked_mul(128)
                .ok_or_else(overlay_capacity_overflow)?,
        )
        .ok_or_else(overlay_capacity_overflow)?;
    if let Some(t) = trace.as_mut() {
        t.source_clone_admission_bytes = clone_bytes;
    }
    let source_clone_reservation = gov.try_admit_guard(
        crate::resource::CapacityClass::TransientWorking,
        "dirty-overlay",
        "dirty-source-clone",
        clone_bytes,
    )?;
    let sources = changes.upserted_sources();

    let legacy_ir_bytes = legacy_dirty_ir_envelope(changes, total_manifest_bytes, budgets)?;
    if let Some(t) = trace.as_mut() {
        t.legacy_ir_envelope_bytes = legacy_ir_bytes;
    }
    let legacy_ir_reservation = gov.try_admit_guard(
        crate::resource::CapacityClass::TransientWorking,
        "dirty-overlay",
        "legacy-dirty-ir-envelope",
        legacy_ir_bytes,
    )?;
    let builder = crate::WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, manifests)
        .map_err(|e| DeltaViewError::CsrBuild(e.to_string()))?;
    drop(sources);
    drop(source_clone_reservation);
    let ir = builder.into_graph();
    if ir.nodes.len() > budgets.max_delta_nodes {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            actual: ir.nodes.len(),
            limit: budgets.max_delta_nodes,
        });
    }
    if ir.edges.len() > budgets.max_delta_edges {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_edges",
            actual: ir.edges.len(),
            limit: budgets.max_delta_edges,
        });
    }

    // Temporary S2D vertical adapter: the legacy dirty subset exists only inside
    // this call, is pre-admitted above, is never retained or published, and is
    // destroyed deterministically immediately after compact conversion. S3 must
    // retire this adapter when language builders emit compact records directly.
    let store = crate::compact_ir::CompactGraphStore::from_legacy_dirty_overlay_subset_for_overlay(
        &ir,
        &mut gov,
    )
    .map_err(|e| DeltaViewError::CsrBuild(format!("compact dirty-overlay conversion failed: {e}")))?;
    if let Some(t) = trace.as_mut() {
        t.persistent_after_compact_conversion_bytes = gov.ledger_snapshot().persistent_graph_bytes;
    }
    drop(ir);
    drop(legacy_ir_reservation);
    if let Some(t) = trace.as_mut() {
        t.transient_after_legacy_release_bytes = gov.ledger_snapshot().transient_working_bytes;
    }

    let handoff = crate::leiden::CompactLeidenHandoff::overlay_zero_community_handoff(
        &store,
        &mut gov,
    )
    .map_err(|e| DeltaViewError::CsrBuild(format!("overlay zero-community handoff failed: {e}")))?;
    let zero_assignment = crate::leiden::OverlayZeroCommunityAssignment::new(&store, &mut gov)
        .map_err(|e| DeltaViewError::CsrBuild(format!("overlay zero-community assignment failed: {e}")))?;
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
        mut output_reservation,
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
        });
    }
    if (snap.posting_file_ids.len() as u64) > budgets.max_delta_postings {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_postings",
            actual: snap.posting_file_ids.len(),
            limit: budgets.max_delta_postings as usize,
        });
    }
    let scratch_upper = serialization_scratch_upper(&snap)?;
    if let Some(t) = trace.as_mut() {
        t.serialization_scratch_upper_bytes = scratch_upper;
    }
    let mut serialization_reservation = gov.try_admit_guard(
        crate::resource::CapacityClass::TransientWorking,
        "dirty-overlay",
        "serialization-double-buffer-envelope",
        scratch_upper,
    )?;
    let (bytes, _) = crate::serialize_framed_snapshot(&snap)?;
    drop(snap);
    let serialized_len = u64::try_from(bytes.len())
        .map_err(|_| overlay_capacity_overflow())?;
    let simultaneous_payload_and_frame = serialized_len
        .checked_mul(2)
        .and_then(|v| v.checked_sub(crate::csr::PREAMBLE_SIZE as u64))
        .ok_or_else(overlay_capacity_overflow)?;
    if simultaneous_payload_and_frame > scratch_upper {
        return Err(DeltaViewError::CsrBuild(
            "serialization scratch envelope proof incomplete".to_string(),
        ));
    }
    serialization_reservation.release_part(scratch_upper - simultaneous_payload_and_frame);
    let payload_copy_bytes = serialized_len
        .checked_sub(crate::csr::PREAMBLE_SIZE as u64)
        .ok_or_else(overlay_capacity_overflow)?;
    serialization_reservation.release_part(payload_copy_bytes);
    let retained_view_bytes = serialized_len;
    if let Some(t) = trace.as_mut() {
        t.serialization_frame_bytes = serialized_len;
        t.retained_view_bytes = retained_view_bytes;
    }
    if retained_view_bytes <= retained_snapshot_bytes {
        output_reservation.release_part(retained_snapshot_bytes - retained_view_bytes);
    } else {
        let additional = retained_view_bytes - retained_snapshot_bytes;
        let extra = gov.try_admit_guard(
            crate::resource::CapacityClass::PersistentGraph,
            "dirty-overlay",
            "retained-owned-view-delta",
            additional,
        )?;
        output_reservation.absorb(extra);
    }
    let mut view = OwnedCsrView::from_bytes(&bytes)?;
    view.attach_retained_reservation(output_reservation);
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
    )
}
