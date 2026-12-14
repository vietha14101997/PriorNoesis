use crate::csr::{
    archived_capabilities, archived_community_names, archived_community_peers_bounded,
    archived_edges_bounded_excluding, archived_file_capability, archived_file_community_id,
    archived_file_count, archived_file_id, archived_file_path, archived_file_rationale_entries,
    archived_files, archived_files_with_prefix,
    archived_incoming_compact_edges, archived_incoming_edges, archived_lookup_symbol,
    archived_lookup_symbols_by_name, archived_lookup_symbols_by_prefix, archived_node_ast_fp,
    archived_node_by_id, archived_node_community_id, archived_outgoing_compact_edges,
    archived_outgoing_edges, archived_representative_symbol_in_file,
    archived_search_stored_docstrings_single_base, archived_search_terms,
    archived_search_terms_partitioned_single_base, archived_source_revision,
    archived_symbols_in_file, archived_symbols_in_file_bounded, archived_unresolved_items_in_file,
    decode_preamble, validate_framed_snapshot, ArchivedCsrGraphSnapshot, CompactEdge, IndexHeader,
    ManifestExpectation, OwnedCsrView, SnapshotValidationError, MAX_SNAPSHOT_BYTES, PREAMBLE_SIZE,
};
use crate::{
    AggregateImpactBudgetState, BoundedEdgeQueryBudgets, BoundedEdgesResult, BoundedSymbolsResult,
    CapabilitySupport, CommunityPeerScope, CommunityPeersResult, CommunityProvenance,
    DocstringSearchError, DocstringSearchLimits, DocstringSearchResult, EdgeDirection,
    FileCapability, FileId, FileUnresolvedItems, GraphEdgeRef, GraphIndexView, GraphNodeRef,
    GraphViewCapabilities, NodeAstFp, PartitionedSearchError, PartitionedSearchQuota,
    PartitionedSearchResult, RationaleProvenanceEntry, SearchHit,
};
#[cfg(any(
    test,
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
use priornoesis_storage::graph_store::AnchoredWorktreeLayout;
use priornoesis_storage::{
    open_nofollow_regular_readonly, GraphManifest, GraphWorktreeLayout, StorageError,
    WorktreeDirHandle,
};
use priornoesis_symbol::NodeId;
use memmap2::{Mmap, MmapOptions};
use rkyv::util::AlignedVec;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

pub const MAX_READER_GC_RETRIES: usize = 3;

#[derive(Debug, Error)]
pub enum GraphOpenError {
    #[error("no graph snapshot published yet (manifest.json missing)")]
    NotPublished,
    #[error("reader GC-race retry budget ({MAX_READER_GC_RETRIES} retries) exhausted: {last_path}")]
    GcRaceExhausted { last_path: String },
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot validation failed: {0}")]
    Validation(#[from] SnapshotValidationError),
    #[error("invalid hex metadata in manifest.json: {0}")]
    InvalidManifestHex(String),
}

fn manifest_to_expectation(m: &GraphManifest) -> Result<ManifestExpectation, GraphOpenError> {
    let payload_bytes = hex::decode(&m.payload_blake3)
        .map_err(|e| GraphOpenError::InvalidManifestHex(format!("payload_blake3: {e}")))?;
    if payload_bytes.len() != 32 {
        return Err(GraphOpenError::InvalidManifestHex(
            "payload_blake3 must be 32 bytes".to_string(),
        ));
    }
    let mut payload_blake3 = [0u8; 32];
    payload_blake3.copy_from_slice(&payload_bytes);

    let mut git_head_oid = [0u8; 32];
    if !matches!(m.git_oid_len, 0 | 20 | 32) {
        return Err(GraphOpenError::InvalidManifestHex(format!(
            "invalid git_oid_len {}",
            m.git_oid_len
        )));
    }
    let expected_hex_len = (m.git_oid_len as usize) * 2;
    if m.git_head_oid_hex.len() != expected_hex_len {
        return Err(GraphOpenError::InvalidManifestHex(format!(
            "git_head_oid_hex len {} != expected {expected_hex_len}",
            m.git_head_oid_hex.len()
        )));
    }
    if expected_hex_len > 0 {
        let oid_bytes = hex::decode(&m.git_head_oid_hex)
            .map_err(|e| GraphOpenError::InvalidManifestHex(format!("git_head_oid_hex: {e}")))?;
        git_head_oid[..m.git_oid_len as usize].copy_from_slice(&oid_bytes);
    }

    let dirty_bytes = hex::decode(&m.dirty_sig_hex)
        .map_err(|e| GraphOpenError::InvalidManifestHex(format!("dirty_sig_hex: {e}")))?;
    if dirty_bytes.len() != 16 {
        return Err(GraphOpenError::InvalidManifestHex(
            "dirty_sig_hex must be 16 bytes".to_string(),
        ));
    }
    let mut dirty_sig = [0u8; 16];
    dirty_sig.copy_from_slice(&dirty_bytes);

    Ok(ManifestExpectation {
        generation_id: m.generation_id,
        format_version: m.format_version,
        abi_flags: m.abi_flags,
        payload_blake3,
        git_oid_len: m.git_oid_len,
        git_head_oid,
        dirty_sig,
        built_at_unix: m.built_at_unix,
        file_count: m.file_count,
        node_count: m.node_count,
        edge_count: m.edge_count,
        ast_coverage_bps: m.ast_coverage_bps,
    })
}

/// Read-only memory-mapped CSR snapshot view implementing `GraphIndexView` (ADR-003).
pub struct MmapCsrView {
    mmap: Mmap,
    header: IndexHeader,
    generation_id: String,
    source_revision: Option<String>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MmapCsrView>();
};

impl MmapCsrView {
    /// Lock-free reader open with bounded `MAX_READER_GC_RETRIES = 3` GC-race retry.
    ///
    /// # Safety
    /// Callers must guarantee that the backing snapshot file is never mutated or truncated
    /// while the returned `MmapCsrView` is alive. External mutation or truncation of an active
    /// memory mapping causes Rust Undefined Behavior (`SIGBUS` or torn reads). For a safe,
    /// non-`mmap` alternative, use [`OwnedCsrView::open_latest`].
    pub unsafe fn open_latest(layout: &GraphWorktreeLayout) -> Result<Self, GraphOpenError> {
        unsafe { Self::open_latest_with_hook(layout, || {}) }
    }

    #[doc(hidden)]
    /// # Safety
    /// Same immutability requirement as [`MmapCsrView::open_latest`].
    pub unsafe fn open_latest_with_hook<F>(
        layout: &GraphWorktreeLayout,
        mut on_after_manifest: F,
    ) -> Result<Self, GraphOpenError>
    where
        F: FnMut(),
    {
        let wt_handle = WorktreeDirHandle::open(&layout.worktree_dir)?;
        let mut last_path = String::new();
        for attempt in 0..=MAX_READER_GC_RETRIES {
            let Some(manifest) = wt_handle.read_manifest()? else {
                return Err(GraphOpenError::NotPublished);
            };
            let _ = layout.resolve_snapshot_path(&manifest.snapshot_file)?;
            last_path = manifest.snapshot_file.clone();
            on_after_manifest();

            let expectation = manifest_to_expectation(&manifest)?;
            match wt_handle.open_snapshot_nofollow(&manifest.snapshot_file) {
                Ok(file) => {
                    // SAFETY: `file` was opened via `wt_handle.open_snapshot_nofollow` on an
                    // immutable-after-publish generation snapshot inside the private cache layout.
                    let mmap = unsafe { MmapOptions::new().map(&file)? };
                    let (header, _) = validate_framed_snapshot(&mmap, Some(&expectation))?;
                    let generation_id = format!("gen-{:06}", header.generation_id);
                    let source_revision = archived_source_revision(&header);
                    return Ok(Self {
                        mmap,
                        header,
                        generation_id,
                        source_revision,
                    });
                }
                Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    if attempt == MAX_READER_GC_RETRIES {
                        return Err(GraphOpenError::GcRaceExhausted { last_path });
                    }
                    continue;
                }
                Err(e) => return Err(GraphOpenError::Storage(e)),
            }
        }
        Err(GraphOpenError::GcRaceExhausted { last_path })
    }

    /// Open and validate a specific manifest's snapshot file using descriptor-anchored no-follow open.
    ///
    /// # Safety
    /// Same immutability requirement as [`MmapCsrView::open_latest`].
    pub unsafe fn open_for_manifest(
        layout: &GraphWorktreeLayout,
        manifest: &GraphManifest,
    ) -> Result<Self, GraphOpenError> {
        let expectation = manifest_to_expectation(manifest)?;
        let file = layout.open_snapshot_nofollow(&manifest.snapshot_file)?;
        // SAFETY: `file` was opened via `open_snapshot_nofollow` on an immutable-after-publish
        // generation snapshot inside the private managed worktree layout.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        let (header, _) = validate_framed_snapshot(&mmap, Some(&expectation))?;
        let generation_id = format!("gen-{:06}", header.generation_id);
        let source_revision = archived_source_revision(&header);
        Ok(Self {
            mmap,
            header,
            generation_id,
            source_revision,
        })
    }

    /// Map an arbitrary immutable snapshot file and run all 6 validation stages.
    ///
    /// # Safety
    /// Callers must ensure the backing file is never mutated or truncated for the entire
    /// lifetime of the returned `MmapCsrView`. External mutation/truncation of a mapped
    /// file causes Rust Undefined Behavior (including but not limited to `SIGBUS`).
    pub unsafe fn open_immutable_snapshot_unchecked_lifetime(
        path: &Path,
        expected_manifest: Option<&ManifestExpectation>,
    ) -> Result<Self, GraphOpenError> {
        let file = open_nofollow_regular_readonly(path)?;
        // SAFETY: Caller guarantees backing file immutability for the mapping's lifetime.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        let (header, _) = validate_framed_snapshot(&mmap, expected_manifest)?;
        let generation_id = format!("gen-{:06}", header.generation_id);
        let source_revision = archived_source_revision(&header);
        Ok(Self {
            mmap,
            header,
            generation_id,
            source_revision,
        })
    }

    /// Fast O(1) preamble header check on the latest published snapshot (for benchmark comparison).
    ///
    /// # Safety
    /// Same immutability requirement as [`MmapCsrView::open_latest`].
    pub unsafe fn open_latest_header_only(
        layout: &GraphWorktreeLayout,
    ) -> Result<(Mmap, IndexHeader), GraphOpenError> {
        let wt_handle = WorktreeDirHandle::open(&layout.worktree_dir)?;
        let Some(manifest) = wt_handle.read_manifest()? else {
            return Err(GraphOpenError::NotPublished);
        };
        let file = wt_handle.open_snapshot_nofollow(&manifest.snapshot_file)?;
        // SAFETY: Published snapshots are immutable-after-publish inside the managed cache layout.
        let mmap = unsafe { MmapOptions::new().map(&file)? };
        let hdr = decode_preamble(&mmap)?;
        Ok((mmap, hdr))
    }

    pub fn header(&self) -> &IndexHeader {
        &self.header
    }

    pub(crate) fn archived(&self) -> &ArchivedCsrGraphSnapshot {
        // SAFETY: `&self.mmap[PREAMBLE_SIZE..]` was validated via `rkyv::access` + BLAKE3 +
        // 6-stage structural/semantic validation at construction time, and `PREAMBLE_SIZE` (128)
        // is a multiple of `align_of::<ArchivedCsrGraphSnapshot>()`.
        unsafe { rkyv::access_unchecked::<ArchivedCsrGraphSnapshot>(&self.mmap[PREAMBLE_SIZE..]) }
    }

    pub fn outgoing_compact_edges(&self, node: NodeId) -> Vec<CompactEdge> {
        archived_outgoing_compact_edges(self.archived(), node)
    }

    pub fn incoming_compact_edges(&self, node: NodeId) -> Vec<CompactEdge> {
        archived_incoming_compact_edges(self.archived(), node)
    }

    pub fn community_names(&self) -> Vec<String> {
        archived_community_names(self.archived())
    }

    pub fn node_community_id(&self, node: NodeId) -> Option<u32> {
        archived_node_community_id(self.archived(), node)
    }

    pub fn file_community_id(&self, rel_path: &str) -> Option<u32> {
        archived_file_community_id(self.archived(), rel_path)
    }
}

impl OwnedCsrView {
    /// Safe, non-`mmap`, bounded snapshot open with GC-race retry.
    pub fn open_latest(layout: &GraphWorktreeLayout) -> Result<Self, GraphOpenError> {
        Self::open_latest_with_hook(layout, || {})
    }

    #[doc(hidden)]
    pub fn open_latest_with_hook<F>(
        layout: &GraphWorktreeLayout,
        mut on_after_manifest: F,
    ) -> Result<Self, GraphOpenError>
    where
        F: FnMut(),
    {
        let wt_handle = WorktreeDirHandle::open(&layout.worktree_dir)?;
        let mut last_path = String::new();
        for attempt in 0..=MAX_READER_GC_RETRIES {
            let Some(manifest) = wt_handle.read_manifest()? else {
                return Err(GraphOpenError::NotPublished);
            };
            let _ = layout.resolve_snapshot_path(&manifest.snapshot_file)?;
            last_path = manifest.snapshot_file.clone();
            on_after_manifest();

            let expectation = manifest_to_expectation(&manifest)?;
            match wt_handle.open_snapshot_nofollow(&manifest.snapshot_file) {
                Ok(file) => {
                    let file_len = file.metadata()?.len();
                    return Self::from_reader_bounded(
                        file,
                        Some(file_len),
                        MAX_SNAPSHOT_BYTES,
                        Some(&expectation),
                    );
                }
                Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    if attempt == MAX_READER_GC_RETRIES {
                        return Err(GraphOpenError::GcRaceExhausted { last_path });
                    }
                    continue;
                }
                Err(e) => return Err(GraphOpenError::Storage(e)),
            }
        }
        Err(GraphOpenError::GcRaceExhausted { last_path })
    }

    /// Safe, non-`mmap`, bounded read & validation of a manifest's snapshot file.
    pub fn open_for_manifest(
        layout: &GraphWorktreeLayout,
        manifest: &GraphManifest,
    ) -> Result<Self, GraphOpenError> {
        Self::open_for_manifest_with_max_bytes(layout, manifest, MAX_SNAPSHOT_BYTES)
    }

    /// Safe, non-`mmap`, bounded read & validation with an explicit maximum byte budget.
    pub fn open_for_manifest_with_max_bytes(
        layout: &GraphWorktreeLayout,
        manifest: &GraphManifest,
        max_bytes: u64,
    ) -> Result<Self, GraphOpenError> {
        let expectation = manifest_to_expectation(manifest)?;
        let file = layout.open_snapshot_nofollow(&manifest.snapshot_file)?;
        let file_len = file.metadata()?.len();
        Self::from_reader_bounded(file, Some(file_len), max_bytes, Some(&expectation))
    }

    /// Descriptor-anchored bounded read & validation reusing an already-verified `AnchoredWorktreeLayout`.
    #[cfg(test)]
    pub(crate) fn open_for_manifest_anchored(
        anchored: &AnchoredWorktreeLayout,
        manifest: &GraphManifest,
    ) -> Result<Self, GraphOpenError> {
        Self::open_for_manifest_anchored_with_max_bytes(anchored, manifest, MAX_SNAPSHOT_BYTES)
    }

    /// Descriptor-anchored bounded read & validation with an explicit maximum byte budget.
    #[cfg(test)]
    pub(crate) fn open_for_manifest_anchored_with_max_bytes(
        anchored: &AnchoredWorktreeLayout,
        manifest: &GraphManifest,
        max_bytes: u64,
    ) -> Result<Self, GraphOpenError> {
        let expectation = manifest_to_expectation(manifest)?;
        let file = anchored.open_snapshot_nofollow(&manifest.snapshot_file)?;
        let file_len = file.metadata()?.len();
        Self::from_reader_bounded(file, Some(file_len), max_bytes, Some(&expectation))
    }

    /// Safe, non-`mmap`, bounded streaming read into a single `AlignedVec<16>` buffer.
    pub fn from_reader_bounded<R: Read>(
        reader: R,
        advertised_len: Option<u64>,
        max_bytes: u64,
        expectation: Option<&ManifestExpectation>,
    ) -> Result<Self, GraphOpenError> {
        let effective_max = max_bytes.min(MAX_SNAPSHOT_BYTES);
        if let Some(len) = advertised_len {
            if len < PREAMBLE_SIZE as u64 || len > effective_max {
                return Err(GraphOpenError::Validation(
                    SnapshotValidationError::InvalidFileSize {
                        actual: len,
                        min: PREAMBLE_SIZE as u64,
                        max: effective_max,
                    },
                ));
            }
        }
        let initial_cap = advertised_len
            .unwrap_or(0)
            .min(16 * 1024 * 1024) as usize;
        let mut aligned = AlignedVec::<16>::with_capacity(initial_cap);
        let mut limited = reader.take(effective_max.saturating_add(1));
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = limited.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if (aligned.len() as u64).saturating_add(n as u64) > effective_max {
                return Err(GraphOpenError::Validation(
                    SnapshotValidationError::InvalidFileSize {
                        actual: (aligned.len() as u64).saturating_add(n as u64),
                        min: PREAMBLE_SIZE as u64,
                        max: effective_max,
                    },
                ));
            }
            aligned.extend_from_slice(&chunk[..n]);
        }
        if (aligned.len() as u64) < PREAMBLE_SIZE as u64 {
            return Err(GraphOpenError::Validation(
                SnapshotValidationError::InvalidFileSize {
                    actual: aligned.len() as u64,
                    min: PREAMBLE_SIZE as u64,
                    max: effective_max,
                },
            ));
        }
        Ok(Self::from_aligned_bytes(aligned, expectation)?)
    }
}

/// Runs the full framed `JEVIDX02` validation over a read-only mapping of an
/// already opened, descriptor-anchored snapshot file. No owned copy of the
/// snapshot is made: validation reads mapped pages, and the mapping is
/// released when this returns. The mapped length must equal the descriptor's
/// length observed by the caller and lie within the snapshot size bounds.
///
/// # Safety
/// The file must not be mutated or truncated while this function runs
/// (the same immutability posture as [`MmapCsrView`]): publication only
/// validates `0400` snapshots inside the private managed layout while it holds
/// the worktree build lock.
pub(crate) unsafe fn validate_snapshot_file_mapped(
    file: &std::fs::File,
    advertised_len: u64,
    max_bytes: u64,
    expectation: Option<&ManifestExpectation>,
) -> Result<IndexHeader, GraphOpenError> {
    let effective_max = max_bytes.min(MAX_SNAPSHOT_BYTES);
    let size_error = |actual: u64| GraphOpenError::Validation(SnapshotValidationError::InvalidFileSize {
        actual,
        min: PREAMBLE_SIZE as u64,
        max: effective_max,
    });
    if advertised_len < PREAMBLE_SIZE as u64 || advertised_len > effective_max {
        return Err(size_error(advertised_len));
    }
    // SAFETY: guaranteed by the caller (see above).
    let mmap = unsafe { MmapOptions::new().map(file)? };
    if mmap.len() as u64 != advertised_len {
        return Err(size_error(mmap.len() as u64));
    }
    let (header, _) = validate_framed_snapshot(&mmap, expectation)?;
    Ok(header)
}

/// Descriptor-anchored no-follow open of a manifest's snapshot followed by
/// mapped validation against the manifest expectation (no owned copy).
///
/// # Safety
/// Same requirement as [`validate_snapshot_file_mapped`].
#[cfg(any(
    test,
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
pub(crate) unsafe fn validate_manifest_snapshot_anchored(
    anchored: &AnchoredWorktreeLayout,
    manifest: &GraphManifest,
) -> Result<IndexHeader, GraphOpenError> {
    let expectation = manifest_to_expectation(manifest)?;
    let file = anchored.open_snapshot_nofollow(&manifest.snapshot_file)?;
    let file_len = file.metadata()?.len();
    // SAFETY: forwarded to the caller.
    unsafe { validate_snapshot_file_mapped(&file, file_len, MAX_SNAPSHOT_BYTES, Some(&expectation)) }
}

impl GraphIndexView for MmapCsrView {
    fn generation_id(&self) -> &str {
        &self.generation_id
    }

    fn source_revision(&self) -> Option<&str> {
        self.source_revision.as_deref()
    }

    fn node_count(&self) -> usize {
        self.archived().nodes.len()
    }

    fn edge_count(&self) -> usize {
        self.archived().out_edges.len()
    }

    fn lookup_symbol(&self, canonical_key: &str) -> Option<GraphNodeRef> {
        archived_lookup_symbol(self.archived(), canonical_key)
    }

    fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef> {
        archived_symbols_in_file(self.archived(), rel_path)
    }

    fn file_id(&self, rel_path: &str) -> Option<FileId> {
        archived_file_id(self.archived(), rel_path)
    }

    fn representative_symbol_in_file(&self, rel_path: &str) -> Option<GraphNodeRef> {
        archived_representative_symbol_in_file(self.archived(), rel_path)
    }

    fn incoming_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        archived_incoming_edges(self.archived(), node)
    }

    fn outgoing_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        archived_outgoing_edges(self.archived(), node)
    }

    fn search_terms(&self, terms: &[String], limit: usize) -> Vec<SearchHit> {
        archived_search_terms(self.archived(), terms, limit)
    }

    fn search_terms_partitioned(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        quota: &PartitionedSearchQuota,
    ) -> Result<PartitionedSearchResult, PartitionedSearchError> {
        archived_search_terms_partitioned_single_base(self.archived(), terms, scope_prefix, quota)
    }

    fn stored_docstring_capability(&self) -> CapabilitySupport {
        CapabilitySupport::Supported
    }

    fn search_stored_docstrings(
        &self,
        terms: &[String],
        scope_prefix: Option<&str>,
        limits: &DocstringSearchLimits,
    ) -> Result<DocstringSearchResult, DocstringSearchError> {
        archived_search_stored_docstrings_single_base(self.archived(), terms, scope_prefix, limits)
    }

    fn file_capability(&self, rel_path: &str) -> Option<FileCapability> {
        archived_file_capability(self.archived(), rel_path)
    }

    fn capabilities(&self) -> GraphViewCapabilities {
        archived_capabilities(self.archived())
    }

    fn file_count(&self) -> usize {
        archived_file_count(self.archived())
    }

    fn file_path(&self, file_id: FileId) -> Option<String> {
        archived_file_path(self.archived(), file_id)
    }

    fn files(&self) -> Vec<String> {
        archived_files(self.archived())
    }

    fn files_with_prefix(&self, prefix: &str, limit: usize) -> Vec<String> {
        archived_files_with_prefix(self.archived(), prefix, limit)
    }

    fn node_by_id(&self, node: NodeId) -> Option<GraphNodeRef> {
        archived_node_by_id(self.archived(), node)
    }

    fn lookup_symbols_by_name(&self, name: &str, limit: usize) -> Vec<GraphNodeRef> {
        archived_lookup_symbols_by_name(self.archived(), name, limit)
    }

    fn lookup_symbols_by_prefix(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef> {
        archived_lookup_symbols_by_prefix(self.archived(), prefix, limit)
    }

    fn community_names(&self) -> Vec<String> {
        archived_community_names(self.archived())
    }

    fn node_community_id(&self, node: NodeId) -> Option<u32> {
        archived_node_community_id(self.archived(), node)
    }

    fn file_community_id(&self, rel_path: &str) -> Option<u32> {
        archived_file_community_id(self.archived(), rel_path)
    }

    fn node_ast_fp(&self, node: NodeId) -> NodeAstFp {
        archived_node_ast_fp(self.archived(), node)
    }

    fn unresolved_items_in_file(&self, rel_path: &str) -> FileUnresolvedItems {
        archived_unresolved_items_in_file(self.archived(), rel_path)
    }

    fn bounded_adjacency_capability(&self) -> CapabilitySupport {
        CapabilitySupport::Supported
    }

    fn edges_bounded(
        &self,
        node: NodeId,
        direction: EdgeDirection,
        budgets: &BoundedEdgeQueryBudgets,
        aggregate: &mut AggregateImpactBudgetState,
    ) -> BoundedEdgesResult {
        archived_edges_bounded_excluding(
            self.archived(),
            node,
            direction,
            budgets,
            aggregate,
            &[],
            false,
            |raw| raw,
        )
    }

    fn symbols_in_file_bounded(&self, rel_path: &str, max_symbols: usize) -> BoundedSymbolsResult {
        archived_symbols_in_file_bounded(self.archived(), rel_path, max_symbols, |raw| raw)
    }

    fn community_peers_bounded(
        &self,
        rel_path: &str,
        scope: &CommunityPeerScope,
        max_peers: usize,
        max_file_records_inspected: usize,
    ) -> CommunityPeersResult {
        archived_community_peers_bounded(
            self.archived(),
            rel_path,
            &[],
            false,
            scope,
            max_peers,
            max_file_records_inspected,
            |raw| raw,
            |_| CommunityProvenance::CurrentBaseSnapshot,
        )
    }

    fn file_rationale_with_provenance(&self, rel_path: &str) -> Vec<RationaleProvenanceEntry> {
        archived_file_rationale_entries(self.archived(), rel_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csr::{
        compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata,
        CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION,
    };
    use crate::ir::{FileIrSummary, GraphIr, IrIdentityStability, IrNode, IrResolutionCompleteness, NodeIdentityKind};
    use tempfile::TempDir;

    #[test]
    fn p2a4_t03_mmap_view_no_default_features_open_latest() {
        let tmp = TempDir::new().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_nodef").unwrap();
        layout.ensure_dirs().unwrap();

        let mut ir = GraphIr::default();
        let cap = FileCapability {
            language: "python".to_string(),
            analysis_tier: 1,
            parse_status: "ok".to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "python_ast_v2_cross_file".to_string(),
            unresolved_references: 0,
        };
        ir.files.insert(
            "m.py".to_string(),
            FileIrSummary {
                rel_path: "m.py".to_string(),
                module_name: "m".to_string(),
                content_blake3: "0".repeat(64),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: cap.clone(),
            },
        );
        ir.nodes.insert(
            "m.py::<module>#module".to_string(),
            IrNode {
                canonical_key: "m.py::<module>#module".to_string(),
                file_path: "m.py".to_string(),
                module_name: "m".to_string(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: "m".to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            }.into(),
        );
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };
        let snap = compile_graph_ir_to_csr(&ir, meta).unwrap();
        let (bytes, hdr) = serialize_framed_snapshot(&snap).unwrap();
        let snap_path = layout.snapshot_path(1);
        std::fs::write(&snap_path, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&snap_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let manifest = GraphManifest {
            schema_version: 1,
            generation_id: 1,
            snapshot_file: "snapshots/gen-000001.jev".to_string(),
            format_version: JEVIDX_FORMAT_VERSION,
            abi_flags: CURRENT_ABI_FLAGS,
            builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
            payload_blake3: hex::encode(hdr.payload_blake3),
            git_oid_len: 0,
            git_head_oid_hex: String::new(),
            dirty_sig_hex: hex::encode(hdr.dirty_sig),
            built_at_unix: hdr.built_at_unix,
            file_count: 1,
            node_count: 1,
            edge_count: 0,
            ast_coverage_bps: hdr.ast_coverage_bps,
        };
        std::fs::write(&layout.manifest_file, manifest.to_bounded_json_bytes().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&layout.manifest_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }

        let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        assert_eq!(view.generation_id(), "gen-000001");
        assert_eq!(view.node_count(), 1);
        assert_eq!(view.file_capability("m.py"), Some(cap.clone()));

        let owned = OwnedCsrView::open_latest(&layout).unwrap();
        assert_eq!(owned.generation_id(), "gen-000001");
        assert_eq!(owned.node_count(), 1);
        assert_eq!(owned.file_capability("m.py"), Some(cap));

        let anchored = layout.ensure_dirs_anchored().unwrap();
        let manifest = anchored.read_manifest().unwrap().unwrap();
        let owned_anch = OwnedCsrView::open_for_manifest_anchored(&anchored, &manifest).unwrap();
        assert_eq!(owned_anch.generation_id(), "gen-000001");
        assert_eq!(owned_anch.node_count(), 1);

        let too_small = OwnedCsrView::open_for_manifest_anchored_with_max_bytes(&anchored, &manifest, 16);
        assert!(too_small.is_err());

        let mut bad_manifest = manifest.clone();
        bad_manifest.node_count = 999;
        assert!(OwnedCsrView::open_for_manifest_anchored(&anchored, &bad_manifest).is_err());

        #[cfg(unix)]
        {
            let target = layout.worktree_dir.parent().unwrap().join("outside.jev");
            std::fs::write(&target, b"dummy").unwrap();
            let snap_path = layout.snapshot_path(1);
            std::fs::remove_file(&snap_path).unwrap();
            std::os::unix::fs::symlink(&target, &snap_path).unwrap();
            assert!(matches!(
                OwnedCsrView::open_for_manifest_anchored(&anchored, &manifest),
                Err(GraphOpenError::Storage(StorageError::UnsafePath(_)))
            ));
        }
    }
}
