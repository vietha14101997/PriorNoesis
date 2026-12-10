//! Phase 3-L2 Delta Overlay (`BasePlusDeltaView` & `DirtyChangeSet`) Verification Controls.
//!
//! Exercises `OwnedCsrView`, `MmapCsrView`, and external `GraphIndexView` test doubles
//! across all frozen feature configurations (`--no-default-features` through `--all-features`).

use priornoesis_graph::scanner::{
    ScanHooks, ScanOptions, LANG_MASK_PYTHON, RESOLUTION_PROFILE_ID_V1,
};
use priornoesis_graph::{
    compile_graph_ir_to_csr_with_communities, compute_dirty_sig_v2_with_borrowed_inputs,
    compute_external_view_content_binding, docstring_hit_estimated_bytes,
    scan_workspace_worktree_digest_only_with_limits, scan_workspace_worktree_with_limits,
    serialize_framed_snapshot, BasePlusDeltaView, CapabilitySupport, CommunityAssignment,
    Confidence, CsrHeaderMetadata, DeltaViewError, DirtyChangeSet, DirtyFileChange,
    DocstringLimitHit, DocstringPartition, DocstringScanStatus, DocstringSearchError,
    DocstringSearchLimits, EdgeProvenanceKind, FileCapability, FileId, FileIrSummary,
    FileUnresolvedItems, GraphEdgeRef, GraphIndexView, GraphIr, GraphNodeRef,
    GraphViewCapabilities, IrEdge, IrIdentityStability, IrNode, IrResolutionCompleteness,
    LexicalPartition, MmapCsrView, NodeAstFp, NodeId, NodeIdentityKind, OverlayBudgets,
    OwnedCsrView, PartitionedSearchError, PartitionedSearchQuota, RelationKind, ScanLimits,
    SearchHit, SnapshotScanError, TopologyCompleteness, UnresolvedItemsUnavailableReason,
    WorktreeSigV2BorrowedInputs, BASE_TAG, CURRENT_BUILDER_SEMANTICS_VER,
    DEFAULT_MAX_OVERLAY_FILES, DELTA_TAG, HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    HARD_MAX_DOCSTRING_NODES_INSPECTED, HARD_MAX_DOCSTRING_QUERY_BYTES,
    HARD_MAX_DOCSTRING_QUERY_TERMS, HARD_MAX_PARTITION_RAW_FETCH, HARD_MAX_PARTITION_TOTAL_LIMIT,
    ID_PAYLOAD_MASK,
};

#[allow(clippy::too_many_arguments)]
fn test_oracle_gen_id_v2(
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
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use tempfile::TempDir;

struct MaterializedBase {
    _tmp: TempDir,
    owned: OwnedCsrView,
    mmap: MmapCsrView,
}

fn materialize_base(
    ir: &GraphIr,
    meta: CsrHeaderMetadata,
    communities: Option<&CommunityAssignment>,
    git_head_oid_hex: &str,
    worktree_tag: &str,
) -> MaterializedBase {
    let snap = compile_graph_ir_to_csr_with_communities(ir, meta, communities)
        .expect("compile_graph_ir_to_csr_with_communities");
    let (bytes, hdr) = serialize_framed_snapshot(&snap).expect("serialize_framed_snapshot");

    let tmp = TempDir::new().expect("tempdir");
    let layout = GraphWorktreeLayout::new(tmp.path(), worktree_tag).expect("layout");
    layout.ensure_dirs().expect("ensure_dirs");

    let snap_path = layout.snapshot_path(hdr.generation_id);
    fs::write(&snap_path, &bytes).expect("write snapshot");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o400)).expect("chmod snap");
    }

    let manifest = GraphManifest {
        schema_version: 1,
        generation_id: hdr.generation_id,
        snapshot_file: format!("snapshots/gen-{:06}.jev", hdr.generation_id),
        format_version: hdr.format_version,
        abi_flags: hdr.abi_flags,
        builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
        payload_blake3: hex::encode(hdr.payload_blake3),
        git_oid_len: hdr.git_oid_len,
        git_head_oid_hex: git_head_oid_hex.to_string(),
        dirty_sig_hex: hex::encode(hdr.dirty_sig),
        built_at_unix: hdr.built_at_unix,
        file_count: snap.files.len() as u32,
        node_count: snap.nodes.len() as u32,
        edge_count: snap.out_edges.len() as u32,
        ast_coverage_bps: hdr.ast_coverage_bps,
    };
    fs::write(
        &layout.manifest_file,
        manifest.to_bounded_json_bytes().expect("manifest json"),
    )
    .expect("write manifest");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600))
            .expect("chmod manifest");
    }

    let owned = OwnedCsrView::from_bytes(&bytes).expect("OwnedCsrView::from_bytes");
    // SAFETY: Temporary snapshot file is 0400 and stays immutable across mmap lifetime.
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.expect("MmapCsrView::open_latest");

    MaterializedBase {
        _tmp: tmp,
        owned,
        mmap,
    }
}

fn cap_py(parse_status: &str, unresolved: u32) -> FileCapability {
    FileCapability {
        language: "python".to_string(),
        analysis_tier: 1,
        parse_status: parse_status.to_string(),
        symbol_resolution: "ast_v2_local".to_string(),
        call_graph: "python_ast_v2_cross_file".to_string(),
        unresolved_references: unresolved,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_ir_node(
    canonical_key: &str,
    file_path: &str,
    module_name: &str,
    container: Option<&str>,
    name: &str,
    kind: &str,
    start_line: u32,
    end_line: u32,
    identity_kind: NodeIdentityKind,
    has_parse_error: bool,
    ast_v2_fp: Option<&str>,
) -> IrNode {
    IrNode {
        canonical_key: canonical_key.to_string(),
        file_path: file_path.to_string(),
        module_name: module_name.to_string(),
        container: container.map(str::to_string),
        name: name.to_string(),
        qualified_name: match container {
            Some(c) => format!("{c}.{name}"),
            None if identity_kind == NodeIdentityKind::Module => module_name.to_string(),
            None => name.to_string(),
        },
        kind: kind.to_string(),
        start_line,
        end_line,
        identity_kind,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error,
        ast_v2_fp: ast_v2_fp.map(str::to_string),
        resolution_fp: "res_fp_fx".to_string(),
        docstring: None,
    }
}

fn make_summary(
    rel_path: &str,
    module_name: &str,
    parse_error_count: u32,
    capability: FileCapability,
) -> FileIrSummary {
    FileIrSummary {
        rel_path: rel_path.to_string(),
        module_name: module_name.to_string(),
        content_blake3: "0".repeat(64),
        body_fp: "body_fp_fx".to_string(),
        resolution_fp: "res_fp_fx".to_string(),
        resolution_completeness: IrResolutionCompleteness::Complete,
        has_wildcard_import: false,
        parse_error_count,
        capability,
    }
}

fn build_graph_ir(
    files: Vec<FileIrSummary>,
    nodes: Vec<IrNode>,
    edges: Vec<IrEdge>,
) -> GraphIr {
    GraphIr {
        files: files.into_iter().map(|f| (f.rel_path.clone(), f)).collect(),
        nodes: nodes
            .into_iter()
            .map(|n| (n.canonical_key.clone(), std::sync::Arc::new(n)))
            .collect(),
        edges: edges.into_iter().map(std::sync::Arc::new).collect(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    }
}

fn fx_l2_py_base_ir() -> GraphIr {
    let files = vec![
        make_summary("pkg/alpha.py", "pkg.alpha", 0, cap_py("ok", 0)),
        make_summary("pkg/beta.py", "pkg.beta", 0, cap_py("ok", 0)),
        make_summary("pkg/gamma.py", "pkg.gamma", 0, cap_py("ok", 0)),
        make_summary("pkg/shared.py", "pkg.shared", 0, cap_py("ok", 0)),
    ];
    let nodes = vec![
        make_ir_node("pkg/alpha.py::<module>#module", "pkg/alpha.py", "pkg.alpha", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/alpha.py::alpha_entry#function", "pkg/alpha.py", "pkg.alpha", None, "alpha_entry", "function", 1, 2, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/alpha.py::helper_call#function", "pkg/alpha.py", "pkg.alpha", None, "helper_call", "function", 4, 5, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/beta.py::<module>#module", "pkg/beta.py", "pkg.beta", None, "<module>", "module", 1, 8, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/beta.py::obsolete_token#function", "pkg/beta.py", "pkg.beta", None, "obsolete_token", "function", 4, 5, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/beta.py::stale_fn#function", "pkg/beta.py", "pkg.beta", None, "stale_fn", "function", 7, 8, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/gamma.py::<module>#module", "pkg/gamma.py", "pkg.gamma", None, "<module>", "module", 1, 2, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/gamma.py::gamma_target#function", "pkg/gamma.py", "pkg.gamma", None, "gamma_target", "function", 1, 2, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/shared.py::<module>#module", "pkg/shared.py", "pkg.shared", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/shared.py::shared_core#function", "pkg/shared.py", "pkg.shared", None, "shared_core", "function", 1, 2, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/shared.py::shared_leaf#function", "pkg/shared.py", "pkg.shared", None, "shared_leaf", "function", 4, 5, NodeIdentityKind::Symbol, false, None),
    ];
    let edges = vec![
        IrEdge::new("pkg/beta.py::<module>#module", "pkg/alpha.py::<module>#module", RelationKind::ImportsFrom, EdgeProvenanceKind::ExplicitFromImportSymbol, "pkg/beta.py", 1, vec![]),
        IrEdge::new("pkg/beta.py::<module>#module", "pkg/gamma.py::<module>#module", RelationKind::ImportsFrom, EdgeProvenanceKind::ExplicitFromImportSymbol, "pkg/beta.py", 2, vec![]),
        IrEdge::new("pkg/alpha.py::alpha_entry#function", "pkg/alpha.py::helper_call#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "pkg/alpha.py", 2, vec![]),
        IrEdge::new("pkg/beta.py::obsolete_token#function", "pkg/gamma.py::gamma_target#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "pkg/beta.py", 5, vec![]),
        IrEdge::new("pkg/beta.py::stale_fn#function", "pkg/alpha.py::helper_call#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "pkg/beta.py", 8, vec![]),
        IrEdge::new("pkg/shared.py::shared_core#function", "pkg/shared.py::shared_leaf#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "pkg/shared.py", 2, vec![]),
    ];
    build_graph_ir(files, nodes, edges)
}

fn fx_l2_py_dirty_changes() -> Vec<DirtyFileChange> {
    vec![
        DirtyFileChange::Modified {
            rel_path: "pkg/beta.py".to_string(),
            new_bytes: b"def fresh_delta_token():\n    return 99\n".to_vec(),
        },
        DirtyFileChange::Deleted {
            rel_path: "pkg/gamma.py".to_string(),
        },
        DirtyFileChange::Added {
            rel_path: "pkg/delta_new.py".to_string(),
            new_bytes: b"from pkg.beta import fresh_delta_token\n\ndef new_handler():\n    return fresh_delta_token()\n".to_vec(),
        },
        DirtyFileChange::Renamed {
            old_rel_path: "pkg/alpha.py".to_string(),
            new_rel_path: "pkg/alpha_renamed.py".to_string(),
            new_bytes: b"def alpha_entry():\n    return helper_call()\n\ndef helper_call():\n    return 1\n".to_vec(),
        },
    ]
}

fn fx_l2_py_dirty_synthetic_ir() -> GraphIr {
    let files = vec![
        make_summary("pkg/alpha_renamed.py", "pkg.alpha_renamed", 0, cap_py("ok", 0)),
        make_summary("pkg/beta.py", "pkg.beta", 0, cap_py("ok", 0)),
        make_summary("pkg/delta_new.py", "pkg.delta_new", 0, cap_py("ok", 0)),
    ];
    let nodes = vec![
        make_ir_node("pkg/alpha_renamed.py::<module>#module", "pkg/alpha_renamed.py", "pkg.alpha_renamed", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/alpha_renamed.py::alpha_entry#function", "pkg/alpha_renamed.py", "pkg.alpha_renamed", None, "alpha_entry", "function", 1, 2, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/alpha_renamed.py::helper_call#function", "pkg/alpha_renamed.py", "pkg.alpha_renamed", None, "helper_call", "function", 4, 5, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/beta.py::<module>#module", "pkg/beta.py", "pkg.beta", None, "<module>", "module", 1, 2, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/beta.py::fresh_delta_token#function", "pkg/beta.py", "pkg.beta", None, "fresh_delta_token", "function", 1, 2, NodeIdentityKind::Symbol, false, None),
        make_ir_node("pkg/delta_new.py::<module>#module", "pkg/delta_new.py", "pkg.delta_new", None, "<module>", "module", 1, 4, NodeIdentityKind::Module, false, None),
        make_ir_node("pkg/delta_new.py::new_handler#function", "pkg/delta_new.py", "pkg.delta_new", None, "new_handler", "function", 3, 4, NodeIdentityKind::Symbol, false, None),
    ];
    let edges = vec![
        IrEdge::new("pkg/alpha_renamed.py::alpha_entry#function", "pkg/alpha_renamed.py::helper_call#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "pkg/alpha_renamed.py", 2, vec![]),
        IrEdge::new("pkg/delta_new.py::<module>#module", "pkg/beta.py::<module>#module", RelationKind::ImportsFrom, EdgeProvenanceKind::ExplicitFromImportSymbol, "pkg/delta_new.py", 1, vec![]),
        IrEdge::new("pkg/delta_new.py::new_handler#function", "pkg/beta.py::fresh_delta_token#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "pkg/delta_new.py", 4, vec![]),
    ];
    build_graph_ir(files, nodes, edges)
}

fn build_synthetic_owned_delta(ir: &GraphIr) -> OwnedCsrView {
    let snap = compile_graph_ir_to_csr_with_communities(
        ir,
        CsrHeaderMetadata {
            generation_id: 0,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 0,
        },
        None,
    )
    .expect("compile synthetic delta csr");
    let (bytes, _) = serialize_framed_snapshot(&snap).expect("serialize synthetic delta");
    OwnedCsrView::from_bytes(&bytes).expect("OwnedCsrView::from_bytes delta")
}

fn assert_overlay_parity(owned_view: &dyn GraphIndexView, mmap_view: &dyn GraphIndexView) {
    assert_eq!(owned_view.generation_id(), mmap_view.generation_id());
    assert_eq!(owned_view.file_count(), mmap_view.file_count());
    assert_eq!(owned_view.node_count(), mmap_view.node_count());
    assert_eq!(owned_view.edge_count(), mmap_view.edge_count());
    assert_eq!(owned_view.files(), mmap_view.files());
    assert_eq!(owned_view.capabilities(), mmap_view.capabilities());
    assert_eq!(owned_view.community_names(), mmap_view.community_names());
    assert_eq!(owned_view.source_revision(), mmap_view.source_revision());
    for f in owned_view.files() {
        assert_eq!(owned_view.symbols_in_file(&f), mmap_view.symbols_in_file(&f));
        assert_eq!(owned_view.file_capability(&f), mmap_view.file_capability(&f));
        assert_eq!(owned_view.unresolved_items_in_file(&f), mmap_view.unresolved_items_in_file(&f));
        assert_eq!(owned_view.file_community_id(&f), mmap_view.file_community_id(&f));
        for sym in owned_view.symbols_in_file(&f) {
            assert_eq!(owned_view.node_by_id(sym.id), mmap_view.node_by_id(sym.id));
            assert_eq!(owned_view.outgoing_edges(sym.id), mmap_view.outgoing_edges(sym.id));
            assert_eq!(owned_view.incoming_edges(sym.id), mmap_view.incoming_edges(sym.id));
            assert_eq!(owned_view.node_ast_fp(sym.id), mmap_view.node_ast_fp(sym.id));
        }
    }
}

/// Minimal external `GraphIndexView` implementing ONLY the 18 required trait methods
/// (all 5 optional default methods left at their trait defaults).
struct MinimalExternalView {
    gen_id: String,
    rev: Option<String>,
    files: Vec<String>,
    nodes: Vec<GraphNodeRef>,
    out_edges: BTreeMap<u32, Vec<GraphEdgeRef>>,
    in_edges: BTreeMap<u32, Vec<GraphEdgeRef>>,
}

impl MinimalExternalView {
    fn from_ir(gen_id: &str, ir: &GraphIr, rev: Option<&str>) -> Self {
        let mut sorted_files: Vec<String> = ir.files.keys().cloned().collect();
        sorted_files.sort();
        let file_to_id: BTreeMap<String, FileId> = sorted_files
            .iter()
            .enumerate()
            .map(|(i, p)| (p.clone(), FileId(i as u32)))
            .collect();
        let mut ir_nodes: Vec<IrNode> = ir.nodes.values().map(|n| (**n).clone()).collect();
        ir_nodes.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.canonical_key.cmp(&b.canonical_key))
        });
        let mut nodes = Vec::new();
        let mut ck_to_id = BTreeMap::new();
        for (i, n) in ir_nodes.into_iter().enumerate() {
            let nid = NodeId(i as u32);
            ck_to_id.insert(n.canonical_key.clone(), nid);
            let fid = file_to_id[&n.file_path];
            nodes.push(GraphNodeRef {
                id: nid,
                file_id: fid,
                canonical_key: n.canonical_key,
                name: n.name,
                kind: n.kind,
                start_line: n.start_line,
                end_line: n.end_line,
            });
        }
        let mut out_edges: BTreeMap<u32, Vec<GraphEdgeRef>> = BTreeMap::new();
        let mut in_edges: BTreeMap<u32, Vec<GraphEdgeRef>> = BTreeMap::new();
        for e in &ir.edges {
            if let (Some(&s), Some(&d)) = (ck_to_id.get(&e.src), ck_to_id.get(&e.dst)) {
                out_edges.entry(s.0).or_default().push(GraphEdgeRef {
                    src: s,
                    dst: d,
                    relation: e.relation,
                    confidence: Confidence::Extracted,
                });
                in_edges.entry(d.0).or_default().push(GraphEdgeRef {
                    src: s,
                    dst: d,
                    relation: e.relation,
                    confidence: Confidence::Extracted,
                });
            }
        }
        Self {
            gen_id: gen_id.to_string(),
            rev: rev.map(str::to_string),
            files: sorted_files,
            nodes,
            out_edges,
            in_edges,
        }
    }
}

impl GraphIndexView for MinimalExternalView {
    fn generation_id(&self) -> &str {
        &self.gen_id
    }

    fn source_revision(&self) -> Option<&str> {
        self.rev.as_deref()
    }

    fn file_count(&self) -> usize {
        self.files.len()
    }

    fn node_count(&self) -> usize {
        self.nodes.len()
    }

    fn edge_count(&self) -> usize {
        self.out_edges.values().map(Vec::len).sum()
    }

    fn files(&self) -> Vec<String> {
        self.files.clone()
    }

    fn files_with_prefix(&self, prefix: &str, limit: usize) -> Vec<String> {
        self.files
            .iter()
            .filter(|f| f.starts_with(prefix))
            .take(limit)
            .cloned()
            .collect()
    }

    fn file_path(&self, file_id: FileId) -> Option<String> {
        self.files.get(file_id.0 as usize).cloned()
    }

    fn node_by_id(&self, id: NodeId) -> Option<GraphNodeRef> {
        self.nodes.get(id.0 as usize).cloned()
    }

    fn lookup_symbol(&self, canonical_key: &str) -> Option<GraphNodeRef> {
        self.nodes.iter().find(|n| n.canonical_key == canonical_key).cloned()
    }

    fn lookup_symbols_by_name(&self, name: &str, limit: usize) -> Vec<GraphNodeRef> {
        let mut hits: Vec<GraphNodeRef> = self
            .nodes
            .iter()
            .filter(|n| n.name == name)
            .cloned()
            .collect();
        hits.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
        hits.truncate(limit);
        hits
    }

    fn lookup_symbols_by_prefix(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef> {
        let mut hits: Vec<GraphNodeRef> = self
            .nodes
            .iter()
            .filter(|n| n.name.starts_with(prefix))
            .cloned()
            .collect();
        hits.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
        hits.truncate(limit);
        hits
    }

    fn symbols_in_file(&self, file_path: &str) -> Vec<GraphNodeRef> {
        let Some(fid) = self.files.iter().position(|p| p == file_path) else {
            return Vec::new();
        };
        self.nodes
            .iter()
            .filter(|n| n.file_id.0 as usize == fid)
            .cloned()
            .collect()
    }

    fn outgoing_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        self.out_edges.get(&node.0).cloned().unwrap_or_default()
    }

    fn incoming_edges(&self, node: NodeId) -> Vec<GraphEdgeRef> {
        self.in_edges.get(&node.0).cloned().unwrap_or_default()
    }

    fn file_capability(&self, file_path: &str) -> Option<FileCapability> {
        if self.files.iter().any(|f| f == file_path) {
            Some(cap_py("ok", 0))
        } else {
            None
        }
    }

    fn capabilities(&self) -> GraphViewCapabilities {
        GraphViewCapabilities {
            node_by_id: CapabilitySupport::Supported,
            file_enumeration: CapabilitySupport::Supported,
            short_name_lookup: CapabilitySupport::Supported,
            prefix_lookup: CapabilitySupport::Supported,
            ast_fp_prefilter: CapabilitySupport::Unsupported,
            unresolved_items: CapabilitySupport::Unsupported,
            communities: CapabilitySupport::Unsupported,
            source_revision: if self.rev.is_some() {
                CapabilitySupport::Supported
            } else {
                CapabilitySupport::Unsupported
            },
        }
    }

    fn search_terms(&self, _terms: &[String], _limit: usize) -> Vec<SearchHit> {
        Vec::new()
    }
}

#[test]
fn l2_pc03_dirty_add_modify_rename_overlay_controls() {
    let base_ir = fx_l2_py_base_ir();
    let mut oid_ab = [0u8; 32];
    oid_ab[..20].fill(0xab);
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 20,
            git_head_oid: oid_ab,
            dirty_sig: [0x01u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        &"ab".repeat(20),
        "pc03-base",
    );
    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &OverlayBudgets::default())
        .expect("dirty change set");
    assert_eq!(dirty_cs.change_set_digest_hex(), "812c6c365da08d25d77423e40aa800bd");
    let expected_shadowed: BTreeSet<String> = [
        "pkg/alpha.py",
        "pkg/alpha_renamed.py",
        "pkg/beta.py",
        "pkg/delta_new.py",
        "pkg/gamma.py",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(dirty_cs.shadowed_paths(), &expected_shadowed);

    let delta_ir = fx_l2_py_dirty_synthetic_ir();
    let owned_delta = build_synthetic_owned_delta(&delta_ir);
    let owned_delta2 = build_synthetic_owned_delta(&delta_ir);
    let base_hdr_hex = hex::encode(mat.owned.header().payload_blake3);
    let delta_hdr_hex = hex::encode(owned_delta.header().payload_blake3);

    let view_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        owned_delta,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_owned_base");
    let view_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        owned_delta2,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_mmap_base");

    assert_overlay_parity(&view_owned, &view_mmap);

    for v in [&view_owned as &dyn GraphIndexView, &view_mmap as &dyn GraphIndexView] {
        let expected_gen = test_oracle_gen_id_v2(
            "gen-000001",
            v.source_revision(),
            &base_hdr_hex,
            &delta_hdr_hex,
            dirty_cs.shadowed_paths(),
            dirty_cs.change_set_digest_hex(),
            1,
            RESOLUTION_PROFILE_ID_V1,
        );
        assert_eq!(v.generation_id(), expected_gen);
        assert_eq!(
            dirty_cs.change_set_digest_hex(),
            "812c6c365da08d25d77423e40aa800bd"
        );
        assert_eq!(view_owned.provenance().base_payload_binding_hex, base_hdr_hex);
        assert_eq!(view_owned.provenance().delta_payload_binding_hex, delta_hdr_hex);
        assert!(view_owned.is_native_csr_backed());
        assert!(view_owned.uses_native_csr_base_dispatch());
        assert_ne!(
            v.generation_id(),
            "gen-000001+delta:e1213b4d6ba8a1911939c301a512ded3"
        );
        assert_eq!(v.file_count(), 4);
        assert_eq!(v.node_count(), 10);
        assert_eq!(v.edge_count(), 4);
        assert_eq!(
            v.files(),
            vec![
                "pkg/alpha_renamed.py",
                "pkg/beta.py",
                "pkg/delta_new.py",
                "pkg/shared.py",
            ]
        );
        let alpha_entry = v
            .lookup_symbol("pkg/alpha_renamed.py::alpha_entry#function")
            .expect("renamed alpha_entry");
        assert_eq!(alpha_entry.id, NodeId(DELTA_TAG | 1));
        assert_eq!(alpha_entry.file_id, FileId(DELTA_TAG));

        let shared_core = v
            .lookup_symbol("pkg/shared.py::shared_core#function")
            .expect("base shared_core");
        assert_eq!(shared_core.id, NodeId(BASE_TAG | 9));
        assert_eq!(shared_core.file_id, FileId(BASE_TAG | 3));

        assert!(v.file_capability("pkg/alpha.py").is_none());
        assert!(v.file_capability("pkg/shared.py").is_some());
        assert!(v.file_capability("pkg/delta_new.py").is_some());
    }

    let prov = view_owned.provenance();
    assert_eq!(prov.shadowed_base_paths, expected_shadowed);
    assert_eq!(
        prov.topology_completeness,
        TopologyCompleteness::PartialDirtyOverlay {
            dirty_file_count: 5,
            omitted_cross_boundary_edges_possible: true,
            shadowed_base_edges_dropped: 5,
        }
    );
}

#[test]
fn l2_pc04_edges_parallel_inclusion_exclusion_and_symmetry_controls() {
    let base_ir = build_graph_ir(
        vec![
            make_summary("a.py", "a", 0, cap_py("ok", 0)),
            make_summary("b.py", "b", 0, cap_py("ok", 0)),
            make_summary("c.py", "c", 0, cap_py("ok", 0)),
        ],
        vec![
            make_ir_node("a.py::<module>#module", "a.py", "a", None, "<module>", "module", 1, 20, NodeIdentityKind::Module, false, None),
            make_ir_node("a.py::caller#function", "a.py", "a", None, "caller", "function", 1, 15, NodeIdentityKind::Symbol, false, None),
            make_ir_node("b.py::<module>#module", "b.py", "b", None, "<module>", "module", 1, 10, NodeIdentityKind::Module, false, None),
            make_ir_node("b.py::callee#function", "b.py", "b", None, "callee", "function", 1, 5, NodeIdentityKind::Symbol, false, None),
            make_ir_node("c.py::<module>#module", "c.py", "c", None, "<module>", "module", 1, 10, NodeIdentityKind::Module, false, None),
            make_ir_node("c.py::gone#function", "c.py", "c", None, "gone", "function", 1, 5, NodeIdentityKind::Symbol, false, None),
            make_ir_node("c.py::other#function", "c.py", "c", None, "other", "function", 6, 9, NodeIdentityKind::Symbol, false, None),
        ],
        vec![
            IrEdge::new("a.py::caller#function", "b.py::callee#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "a.py", 4, vec![]),
            IrEdge::new("a.py::caller#function", "b.py::callee#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "a.py", 7, vec![]),
            IrEdge::new("a.py::caller#function", "c.py::gone#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "a.py", 10, vec![]),
            IrEdge::new("a.py::caller#function", "c.py::gone#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "a.py", 12, vec![]),
            IrEdge::new("c.py::gone#function", "b.py::callee#function", RelationKind::Calls, EdgeProvenanceKind::LocalCallableAlias, "c.py", 3, vec![]),
            IrEdge::new("c.py::gone#function", "c.py::other#function", RelationKind::Calls, EdgeProvenanceKind::LexicalDirectCall, "c.py", 6, vec![]),
        ],
    );
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 2,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "pc04-parallel",
    );
    let empty_delta_ir = build_graph_ir(vec![], vec![], vec![]);
    let d1 = build_synthetic_owned_delta(&empty_delta_ir);
    let d2 = build_synthetic_owned_delta(&empty_delta_ir);
    let shadowed = BTreeSet::from(["c.py".to_string()]);
    let view_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        d1,
        shadowed.clone(),
        BTreeSet::new(),
        "00".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_owned_base");
    let view_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        d2,
        shadowed,
        BTreeSet::new(),
        "00".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_mmap_base");

    assert_overlay_parity(&view_owned, &view_mmap);
    assert_eq!(view_owned.edge_count(), 2);
    assert_eq!(
        view_owned.provenance().topology_completeness,
        TopologyCompleteness::PartialDirtyOverlay {
            dirty_file_count: 1,
            omitted_cross_boundary_edges_possible: true,
            shadowed_base_edges_dropped: 4,
        }
    );

    let caller = view_owned.lookup_symbol("a.py::caller#function").expect("caller");
    let callee = view_owned.lookup_symbol("b.py::callee#function").expect("callee");
    let out = view_owned.outgoing_edges(caller.id);
    assert_eq!(out.len(), 2, "parallel edges must NOT be deduplicated");
    assert!(out.iter().all(|e| e.src == caller.id
        && e.dst == callee.id
        && e.relation == RelationKind::Calls
        && e.confidence == Confidence::Extracted));
    let inc = view_owned.incoming_edges(callee.id);
    assert_eq!(inc.len(), 2, "incoming parallel edges must preserve multiset symmetry");
    assert!(inc.iter().all(|e| e.src == caller.id
        && e.dst == callee.id
        && e.relation == RelationKind::Calls
        && e.confidence == Confidence::Extracted));
    assert!(view_owned.outgoing_edges(NodeId(BASE_TAG | 5)).is_empty());
    assert!(view_owned.incoming_edges(NodeId(BASE_TAG | 5)).is_empty());
}

#[test]
fn l2_nc01_nc02_deleted_and_modified_no_resurrection_or_stale_postings() {
    let base_ir = fx_l2_py_base_ir();
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "nc01-nc02",
    );
    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &OverlayBudgets::default())
        .expect("dirty cs");
    let delta_ir = fx_l2_py_dirty_synthetic_ir();
    let view = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_owned_base");

    // Deleted file pkg/gamma.py cannot resurrect on any channel
    assert!(view.lookup_symbol("pkg/gamma.py::gamma_target#function").is_none());
    assert!(view.lookup_symbols_by_name("gamma_target", 10).is_empty());
    assert!(view.lookup_symbols_by_prefix("gamma", 10).is_empty());
    assert!(view.symbols_in_file("pkg/gamma.py").is_empty());
    assert!(view.files_with_prefix("pkg/gamma", 10).is_empty());
    assert!(view.file_capability("pkg/gamma.py").is_none());
    assert!(view.search_terms(&["gamma".to_string()], 10).is_empty());
    assert!(view.node_by_id(NodeId(BASE_TAG | 7)).is_none());
    assert!(view.file_path(FileId(BASE_TAG | 2)).is_none());

    // Modified file pkg/beta.py never resurrects obsolete_token or stale_fn
    assert!(view.lookup_symbol("pkg/beta.py::obsolete_token#function").is_none());
    assert!(view.lookup_symbols_by_name("obsolete_token", 10).is_empty());
    assert!(view.lookup_symbols_by_name("stale_fn", 10).is_empty());
    assert!(view.search_terms(&["obsolete".to_string()], 10).is_empty());
    assert!(view.node_by_id(NodeId(BASE_TAG | 4)).is_none());
    assert!(view.file_path(FileId(BASE_TAG | 1)).is_none());
    assert!(view.lookup_symbol("pkg/beta.py::fresh_delta_token#function").is_some());

    // Renamed file old path pkg/alpha.py is completely absent
    assert!(view.lookup_symbol("pkg/alpha.py::alpha_entry#function").is_none());
    assert!(view.symbols_in_file("pkg/alpha.py").is_empty());
    assert!(view.file_path(FileId(BASE_TAG)).is_none());
}

#[test]
fn l2_nc03_id_collision_sparse_highbit_doubletag_and_nested_rejections() {
    assert_eq!(BASE_TAG, 0x8000_0000);
    assert_eq!(DELTA_TAG, 0x4000_0000);
    assert_eq!(ID_PAYLOAD_MASK, 0x3FFF_FFFF);

    let base_ir = build_graph_ir(
        vec![make_summary("a.py", "a", 0, cap_py("ok", 0))],
        vec![
            make_ir_node("a.py::<module>#module", "a.py", "a", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
            make_ir_node("a.py::fn_a#function", "a.py", "a", None, "fn_a", "function", 1, 5, NodeIdentityKind::Symbol, false, None),
        ],
        vec![],
    );
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "nc03-base",
    );
    let delta_ir = build_graph_ir(
        vec![make_summary("b.py", "b", 0, cap_py("ok", 0))],
        vec![
            make_ir_node("b.py::<module>#module", "b.py", "b", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
            make_ir_node("b.py::fn_b#function", "b.py", "b", None, "fn_b", "function", 1, 5, NodeIdentityKind::Symbol, false, None),
        ],
        vec![],
    );

    let composed = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        BTreeSet::from(["b.py".to_string()]),
        BTreeSet::new(),
        "11".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("composed view");

    // Raw untagged 0, double-tagged 0xc000_0000, and out-of-range raw payloads never match
    for bad_u32 in [0u32, BASE_TAG | DELTA_TAG, 0xC000_0000, BASE_TAG | 999, DELTA_TAG | 999] {
        assert!(composed.node_by_id(NodeId(bad_u32)).is_none(), "node {bad_u32:#x}");
        assert!(composed.file_path(FileId(bad_u32)).is_none(), "file {bad_u32:#x}");
        assert!(composed.outgoing_edges(NodeId(bad_u32)).is_empty());
        assert!(composed.incoming_edges(NodeId(bad_u32)).is_empty());
    }

    // Nested BasePlusDeltaView as base OR delta must fail fail-closed
    let Err(err) = BasePlusDeltaView::from_views(
        composed,
        build_synthetic_owned_delta(&delta_ir),
        BTreeSet::from(["b.py".to_string()]),
        BTreeSet::new(),
        "22".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    ) else {
        panic!("nested composed base must be rejected");
    };
    assert!(matches!(err, DeltaViewError::NestedComposedViewUnsupported { .. }));

    // Sparse external node ID / high-bit external ID / sparse FileId rejections
    struct BadExtView {
        files: Vec<String>,
        file_ids: Vec<FileId>,
        node: GraphNodeRef,
    }
    impl GraphIndexView for BadExtView {
        fn generation_id(&self) -> &str { "bad-ext" }
        fn source_revision(&self) -> Option<&str> { None }
        fn file_count(&self) -> usize { self.files.len() }
        fn node_count(&self) -> usize { 1 }
        fn edge_count(&self) -> usize { 0 }
        fn files(&self) -> Vec<String> { self.files.clone() }
        fn files_with_prefix(&self, _: &str, _: usize) -> Vec<String> { vec![] }
        fn file_path(&self, file_id: FileId) -> Option<String> {
            self.file_ids.iter().position(|f| *f == file_id).map(|i| self.files[i].clone())
        }
        fn node_by_id(&self, id: NodeId) -> Option<GraphNodeRef> {
            if id == self.node.id { Some(self.node.clone()) } else { None }
        }
        fn lookup_symbol(&self, ck: &str) -> Option<GraphNodeRef> {
            if ck == self.node.canonical_key { Some(self.node.clone()) } else { None }
        }
        fn lookup_symbols_by_name(&self, _: &str, _: usize) -> Vec<GraphNodeRef> { vec![] }
        fn lookup_symbols_by_prefix(&self, _: &str, _: usize) -> Vec<GraphNodeRef> { vec![] }
        fn symbols_in_file(&self, fp: &str) -> Vec<GraphNodeRef> {
            if self.files.iter().position(|f| f == fp) == Some(0) { vec![self.node.clone()] } else { vec![] }
        }
        fn outgoing_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { vec![] }
        fn incoming_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { vec![] }
        fn file_capability(&self, _: &str) -> Option<FileCapability> { None }
        fn capabilities(&self) -> GraphViewCapabilities {
            GraphViewCapabilities {
                node_by_id: CapabilitySupport::Supported,
                file_enumeration: CapabilitySupport::Supported,
                short_name_lookup: CapabilitySupport::Supported,
                prefix_lookup: CapabilitySupport::Supported,
                ast_fp_prefilter: CapabilitySupport::Unsupported,
                unresolved_items: CapabilitySupport::Unsupported,
                communities: CapabilitySupport::Unsupported,
                source_revision: CapabilitySupport::Unsupported,
            }
        }
        fn search_terms(&self, _: &[String], _: usize) -> Vec<SearchHit> { vec![] }
    }

    let highbit_node = BadExtView {
        files: vec!["x.py".into()],
        file_ids: vec![FileId(0)],
        node: GraphNodeRef {
            id: NodeId(DELTA_TAG),
            file_id: FileId(0),
            canonical_key: "x.py::f#function".into(),
            name: "f".into(),
            kind: "function".into(),
            start_line: 1,
            end_line: 2,
        },
    };
    let Err(e_nid) = BasePlusDeltaView::from_views(
        highbit_node,
        MinimalExternalView::from_ir("ext-d", &delta_ir, None),
        BTreeSet::from(["b.py".into()]),
        BTreeSet::new(),
        "33".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    ) else {
        panic!("highbit external node must fail");
    };
    assert!(matches!(e_nid, DeltaViewError::InvalidExternalNodeId { .. }));

    let sparse_fid = BadExtView {
        files: vec!["x.py".into(), "y.py".into()],
        file_ids: vec![FileId(0), FileId(2)],
        node: GraphNodeRef {
            id: NodeId(0),
            file_id: FileId(0),
            canonical_key: "x.py::f#function".into(),
            name: "f".into(),
            kind: "function".into(),
            start_line: 1,
            end_line: 2,
        },
    };
    let Err(e_fid) = BasePlusDeltaView::from_views(
        sparse_fid,
        MinimalExternalView::from_ir("ext-d", &delta_ir, None),
        BTreeSet::from(["b.py".into()]),
        BTreeSet::new(),
        "33".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    ) else {
        panic!("sparse external file_id must fail");
    };
    assert!(matches!(e_fid, DeltaViewError::DenseFileIdInvariantViolated { .. }));

    // Unshadowed delta file must fail fail-closed
    let Err(unshadowed) = BasePlusDeltaView::from_views(
        MinimalExternalView::from_ir("ext-b", &base_ir, None),
        MinimalExternalView::from_ir("ext-d", &delta_ir, None),
        BTreeSet::new(),
        BTreeSet::new(),
        "44".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    ) else {
        panic!("unshadowed delta file must fail");
    };
    assert!(matches!(unshadowed, DeltaViewError::UnshadowedDeltaFile { .. }));
}

#[test]
fn l2_nc05_nc06_shadowing_invalid_utf8_and_input_order_determinism() {
    let budgets = OverlayBudgets::default();
    let mut reversed = fx_l2_py_dirty_changes();
    reversed.reverse();
    let cs_a = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &budgets).expect("cs_a");
    let cs_b = DirtyChangeSet::from_changes(reversed, &budgets).expect("cs_b");
    assert_eq!(cs_a.change_set_digest_hex(), cs_b.change_set_digest_hex());
    assert_eq!(cs_a.shadowed_paths(), cs_b.shadowed_paths());
    assert_eq!(cs_a.upserted_sources(), cs_b.upserted_sources());

    // Invalid paths & conflicting ops rejected
    assert!(matches!(
        DirtyChangeSet::from_changes(
            vec![DirtyFileChange::Deleted { rel_path: "../escape.py".into() }],
            &budgets,
        ),
        Err(DeltaViewError::InvalidPath { .. })
    ));
    assert!(matches!(
        DirtyChangeSet::from_changes(
            vec![
                DirtyFileChange::Added { rel_path: "./pkg/dup.py".into(), new_bytes: b"x=1".to_vec() },
            ],
            &budgets,
        ),
        Err(DeltaViewError::InvalidPath { .. })
    ));
    assert!(matches!(
        DirtyChangeSet::from_changes(
            vec![
                DirtyFileChange::Added { rel_path: "pkg/dup.py".into(), new_bytes: b"x=1".to_vec() },
                DirtyFileChange::Deleted { rel_path: "pkg/dup.py".into() },
            ],
            &budgets,
        ),
        Err(DeltaViewError::ConflictingDirtyOps { .. })
    ));

    // Previously indexed file turned into invalid UTF-8 bytes (`ff fe 00 ba`):
    // Stage 0 records it in `unsupported_or_rejected_dirty_paths` + `shadowed`
    // so stale base symbols NEVER resurface.
    let base_ir = build_graph_ir(
        vec![make_summary("pkg/was_valid.py", "pkg.was_valid", 0, cap_py("ok", 0))],
        vec![
            make_ir_node("pkg/was_valid.py::<module>#module", "pkg/was_valid.py", "pkg.was_valid", None, "<module>", "module", 1, 4, NodeIdentityKind::Module, false, None),
            make_ir_node("pkg/was_valid.py::old_secret#function", "pkg/was_valid.py", "pkg.was_valid", None, "old_secret", "function", 1, 3, NodeIdentityKind::Symbol, false, None),
        ],
        vec![],
    );
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 9,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "nc05-invalid-utf8",
    );
    let bad_utf8: &[u8] = std::hint::black_box(&[0xff, 0xfe, 0x00, 0xba]);
    assert!(std::str::from_utf8(bad_utf8).is_err());
    let delta_empty = build_synthetic_owned_delta(&build_graph_ir(vec![], vec![], vec![]));
    let view = BasePlusDeltaView::from_owned_base(
        mat.owned,
        delta_empty,
        BTreeSet::from(["pkg/was_valid.py".to_string()]),
        BTreeSet::from(["pkg/was_valid.py".to_string()]),
        "55".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_owned_base");
    assert!(view.lookup_symbol("pkg/was_valid.py::old_secret#function").is_none());
    assert!(view.lookup_symbols_by_name("old_secret", 10).is_empty());
    assert!(view.symbols_in_file("pkg/was_valid.py").is_empty());
}

#[test]
fn l2_nc09_nc10_nc11_nc12_many_symbols_in_shadowed_file_and_single_normative_order() {
    let mut base_nodes = vec![
        make_ir_node("a_shadowed.py::<module>#module", "a_shadowed.py", "a_shadowed", None, "<module>", "module", 1, 50, NodeIdentityKind::Module, false, None),
    ];
    for i in 0..12u32 {
        let ck = format!("a_shadowed.py::dup_sym#function#{i:04}");
        base_nodes.push(make_ir_node(
            &ck,
            "a_shadowed.py",
            "a_shadowed",
            None,
            "dup_sym",
            "function",
            i + 1,
            i + 1,
            NodeIdentityKind::Symbol,
            false,
            None,
        ));
    }
    base_nodes.extend([
        make_ir_node("b_keep.py::<module>#module", "b_keep.py", "b_keep", None, "<module>", "module", 1, 20, NodeIdentityKind::Module, false, None),
        make_ir_node("b_keep.py::Box.dup_sym#method#1111", "b_keep.py", "b_keep", Some("Box"), "dup_sym", "method", 2, 4, NodeIdentityKind::Symbol, false, None),
        make_ir_node("b_keep.py::dup_sym#function#2222", "b_keep.py", "b_keep", None, "dup_sym", "function", 6, 8, NodeIdentityKind::Symbol, false, None),
        make_ir_node("c_delta.py::<module>#module", "c_delta.py", "c_delta", None, "<module>", "module", 1, 10, NodeIdentityKind::Module, false, None),
        make_ir_node("c_delta.py::dup_sym#function#old", "c_delta.py", "c_delta", None, "dup_sym", "function", 2, 4, NodeIdentityKind::Symbol, false, None),
        make_ir_node("d_keep.py::<module>#module", "d_keep.py", "d_keep", None, "<module>", "module", 1, 10, NodeIdentityKind::Module, false, None),
        make_ir_node("d_keep.py::dup_sym#function", "d_keep.py", "d_keep", None, "dup_sym", "function", 2, 4, NodeIdentityKind::Symbol, false, None),
    ]);
    let base_ir = build_graph_ir(
        vec![
            make_summary("a_shadowed.py", "a_shadowed", 0, cap_py("ok", 0)),
            make_summary("b_keep.py", "b_keep", 0, cap_py("ok", 0)),
            make_summary("c_delta.py", "c_delta", 0, cap_py("ok", 0)),
            make_summary("d_keep.py", "d_keep", 0, cap_py("ok", 0)),
        ],
        base_nodes,
        vec![],
    );
    let delta_ir = build_graph_ir(
        vec![make_summary("c_delta.py", "c_delta", 0, cap_py("ok", 0))],
        vec![
            make_ir_node("c_delta.py::<module>#module", "c_delta.py", "c_delta", None, "<module>", "module", 1, 10, NodeIdentityKind::Module, false, None),
            make_ir_node("c_delta.py::dup_sym#function#aaaa", "c_delta.py", "c_delta", None, "dup_sym", "function", 2, 4, NodeIdentityKind::Symbol, false, None),
        ],
        vec![],
    );
    let shadowed = BTreeSet::from(["a_shadowed.py".to_string(), "c_delta.py".to_string()]);
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 3,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "nc09-many",
    );
    let owned_v = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "66".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("owned");
    let mmap_v = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        build_synthetic_owned_delta(&delta_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "66".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("mmap");
    let ext_v = BasePlusDeltaView::from_views(
        MinimalExternalView::from_ir("ext-b", &base_ir, None),
        MinimalExternalView::from_ir("ext-d", &delta_ir, None),
        shadowed,
        BTreeSet::new(),
        "66".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("ext");

    let exp3 = [
        "b_keep.py::Box.dup_sym#method#1111",
        "b_keep.py::dup_sym#function#2222",
        "c_delta.py::dup_sym#function#aaaa",
    ];
    let exp_all = [
        "b_keep.py::Box.dup_sym#method#1111",
        "b_keep.py::dup_sym#function#2222",
        "c_delta.py::dup_sym#function#aaaa",
        "d_keep.py::dup_sym#function",
    ];

    for v in [&owned_v as &dyn GraphIndexView, &mmap_v as &dyn GraphIndexView, &ext_v as &dyn GraphIndexView] {
        let got3: Vec<String> = v
            .lookup_symbols_by_name("dup_sym", 3)
            .into_iter()
            .map(|n| n.canonical_key)
            .collect();
        assert_eq!(got3, exp3);

        let got_max: Vec<String> = v
            .lookup_symbols_by_name("dup_sym", usize::MAX)
            .into_iter()
            .map(|n| n.canonical_key)
            .collect();
        assert_eq!(got_max, exp_all);

        assert!(v.lookup_symbols_by_name("dup_sym", 0).is_empty());

        let got_pfx4: Vec<String> = v
            .lookup_symbols_by_prefix("dup", 4)
            .into_iter()
            .map(|n| n.canonical_key)
            .collect();
        assert_eq!(got_pfx4, exp_all);
    }

    // Production trait dispatch uses native CSR excluding fast path cleanly without helper aliases.
    let dyn_v: &dyn GraphIndexView = &owned_v;
    let fast3: Vec<String> = dyn_v
        .lookup_symbols_by_name("dup_sym", 3)
        .into_iter()
        .map(|n| n.canonical_key)
        .collect();
    assert_eq!(fast3, exp3);
    let fast_pfx4: Vec<String> = dyn_v
        .lookup_symbols_by_prefix("dup", 4)
        .into_iter()
        .map(|n| n.canonical_key)
        .collect();
    assert_eq!(fast_pfx4, exp_all);
}

#[test]
fn l2_nc13_deletion_only_and_empty_delta_community_masking() {
    let base_ir = build_graph_ir(
        vec![
            make_summary("a.py", "a", 0, cap_py("ok", 0)),
            make_summary("b.py", "b", 0, cap_py("ok", 0)),
            make_summary("c.py", "c", 0, cap_py("ok", 0)),
        ],
        vec![
            make_ir_node("a.py::<module>#module", "a.py", "a", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
            make_ir_node("b.py::<module>#module", "b.py", "b", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
            make_ir_node("c.py::<module>#module", "c.py", "c", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None),
        ],
        vec![
            IrEdge::new("a.py::<module>#module", "b.py::<module>#module", RelationKind::ImportsFrom, EdgeProvenanceKind::ExplicitImportModule, "a.py", 1, vec![]),
            IrEdge::new("b.py::<module>#module", "c.py::<module>#module", RelationKind::ImportsFrom, EdgeProvenanceKind::ExplicitImportModule, "b.py", 1, vec![]),
        ],
    );
    let comm = CommunityAssignment {
        community_count: 1,
        community_names: vec!["core-comm".to_string()],
        node_communities: BTreeMap::from([
            ("a.py::<module>#module".to_string(), 1),
            ("b.py::<module>#module".to_string(), 1),
            ("c.py::<module>#module".to_string(), 1),
        ]),
        file_communities: BTreeMap::from([
            ("a.py".to_string(), 1),
            ("b.py".to_string(), 1),
            ("c.py".to_string(), 1),
        ]),
        node_communities_vec: vec![1, 1, 1],
        canonical_node_keys: vec![
            "a.py::<module>#module".to_string(),
            "b.py::<module>#module".to_string(),
            "c.py::<module>#module".to_string(),
        ],
    };
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 5,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        Some(&comm),
        "",
        "nc13-comm",
    );
    assert_eq!(mat.owned.capabilities().communities, CapabilitySupport::Supported);
    assert_eq!(mat.owned.community_names(), vec!["core-comm"]);
    assert_eq!(mat.owned.file_community_id("a.py"), Some(1));
    assert!(!mat.owned.generation_id().contains("+delta:"));

    let empty_delta = build_synthetic_owned_delta(&build_graph_ir(vec![], vec![], vec![]));
    let deletion_only = BasePlusDeltaView::from_owned_base(
        mat.owned,
        empty_delta,
        BTreeSet::from(["c.py".to_string()]),
        BTreeSet::new(),
        "77".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("deletion only overlay");

    assert!(deletion_only.generation_id().contains("+delta:"));
    assert_eq!(
        deletion_only.capabilities().communities,
        CapabilitySupport::Unsupported
    );
    assert!(deletion_only.community_names().is_empty());
    assert!(deletion_only.file_community_id("a.py").is_none());
    assert!(deletion_only.file_community_id("c.py").is_none());
    assert!(deletion_only.node_community_id(NodeId(BASE_TAG)).is_none());

    // Empty shadowed + empty delta forwards base community metadata cleanly per NC-L2-13
    let empty_delta2 = build_synthetic_owned_delta(&build_graph_ir(vec![], vec![], vec![]));
    let empty_overlay = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        empty_delta2,
        BTreeSet::new(),
        BTreeSet::new(),
        "00".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("empty mmap overlay");
    assert!(empty_overlay.generation_id().contains("+delta:"));
    assert_eq!(empty_overlay.capabilities().communities, CapabilitySupport::Supported);
    assert_eq!(empty_overlay.community_names(), vec!["core-comm"]);
    assert_eq!(empty_overlay.node_community_id(NodeId(BASE_TAG)), Some(1));
    assert_eq!(empty_overlay.file_community_id("a.py"), Some(1));
}

#[test]
fn l2_rc02_payload_bound_generation_id_and_source_revision_provenance() {
    let shadowed_fx: BTreeSet<String> = [
        "pkg/alpha.py",
        "pkg/alpha_renamed.py",
        "pkg/beta.py",
        "pkg/delta_new.py",
        "pkg/gamma.py",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let base_hex = "11".repeat(32);
    let delta_hex_a = "22".repeat(32);
    let delta_hex_b = "33".repeat(32);
    let dirty_digest = "812c6c365da08d25d77423e40aa800bd";

    let ext_gen = test_oracle_gen_id_v2(
        "ext-gen-1",
        None,
        &base_hex,
        &delta_hex_a,
        &shadowed_fx,
        dirty_digest,
        1,
        RESOLUTION_PROFILE_ID_V1,
    );
    assert_eq!(ext_gen, "ext-gen-1+delta:9602299f03da52eadb9cba75c50d08b2");

    let ext_gen_b = test_oracle_gen_id_v2(
        "ext-gen-1",
        None,
        &base_hex,
        &delta_hex_b,
        &shadowed_fx,
        dirty_digest,
        1,
        RESOLUTION_PROFILE_ID_V1,
    );
    assert_eq!(ext_gen_b, "ext-gen-1+delta:a2f242bbb403ec429d764688c3d45aaf");

    // Sensitivity to source_revision, base_payload, delta_payload, shadowed set, and mask
    assert_ne!(
        test_oracle_gen_id_v2(
            "ext-gen-1",
            Some("deadbeef"),
            &base_hex,
            &delta_hex_a,
            &shadowed_fx,
            dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        ),
        ext_gen
    );
    assert_ne!(
        test_oracle_gen_id_v2(
            "ext-gen-1",
            None,
            &"bb".repeat(32),
            &delta_hex_a,
            &shadowed_fx,
            dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        ),
        ext_gen
    );
    assert_ne!(
        test_oracle_gen_id_v2(
            "ext-gen-1",
            None,
            &base_hex,
            &delta_hex_b,
            &shadowed_fx,
            dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        ),
        ext_gen
    );
    assert_ne!(
        test_oracle_gen_id_v2(
            "ext-gen-1",
            None,
            &base_hex,
            &delta_hex_a,
            &BTreeSet::new(),
            dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        ),
        ext_gen
    );

    // Same base IR with different source revision yields different generation ID
    let base_ir = fx_l2_py_base_ir();
    let mut oid_11 = [0u8; 32];
    oid_11[..20].fill(0x11);
    let mut oid_22 = [0u8; 32];
    oid_22[..20].fill(0x22);
    let mat_a = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 20,
            git_head_oid: oid_11,
            dirty_sig: [0x01u8; 16],
            built_at_unix: 100,
        },
        None,
        &"11".repeat(20),
        "rc02-a",
    );
    let mat_b = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 20,
            git_head_oid: oid_22,
            dirty_sig: [0x01u8; 16],
            built_at_unix: 100,
        },
        None,
        &"22".repeat(20),
        "rc02-b",
    );
    let delta_ir = fx_l2_py_dirty_synthetic_ir();
    let delta_a = build_synthetic_owned_delta(&delta_ir);
    let delta_b = build_synthetic_owned_delta(&delta_ir);
    let base_a_hex = hex::encode(mat_a.owned.header().payload_blake3);
    let delta_a_hex = hex::encode(delta_a.header().payload_blake3);
    let base_b_hex = hex::encode(mat_b.owned.header().payload_blake3);
    let delta_b_hex = hex::encode(delta_b.header().payload_blake3);

    let v_a = BasePlusDeltaView::from_owned_base(
        mat_a.owned,
        delta_a,
        shadowed_fx.clone(),
        BTreeSet::new(),
        dirty_digest.to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_a");
    let v_b = BasePlusDeltaView::from_owned_base(
        mat_b.owned,
        delta_b,
        shadowed_fx.clone(),
        BTreeSet::new(),
        dirty_digest.to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_b");
    assert_ne!(v_a.source_revision(), v_b.source_revision());
    assert_ne!(v_a.generation_id(), v_b.generation_id());
    assert_eq!(v_a.provenance().base_payload_binding_hex, base_a_hex);
    assert_eq!(v_a.provenance().delta_payload_binding_hex, delta_a_hex);
    assert_eq!(
        v_a.generation_id(),
        test_oracle_gen_id_v2(
            "gen-000001",
            v_a.source_revision(),
            &base_a_hex,
            &delta_a_hex,
            &shadowed_fx,
            dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        )
    );
    assert_eq!(
        v_b.generation_id(),
        test_oracle_gen_id_v2(
            "gen-000001",
            v_b.source_revision(),
            &base_b_hex,
            &delta_b_hex,
            &shadowed_fx,
            dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        )
    );
}

#[test]
fn l2_rc05_exact_bm25_idf_posting_f32_bits_and_s1a_dual_limit_controls() {
    let base_ir = fx_l2_py_base_ir();
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "rc05-bm25",
    );
    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &OverlayBudgets::default())
        .expect("dirty");
    let delta_ir = fx_l2_py_dirty_synthetic_ir();

    let owned_v = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("owned");
    let mmap_v = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        build_synthetic_owned_delta(&delta_ir),
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("mmap");

    // Bit-exact verification across Owned, Mmap, and Owned CSR-fast paths
    for v in [&owned_v as &dyn GraphIndexView, &mmap_v as &dyn GraphIndexView] {
        let h_alpha = v.search_terms(&["alpha".to_string()], 10);
        assert_eq!(h_alpha.len(), 1);
        assert_eq!(h_alpha[0].node_id, NodeId(1073741824));
        assert_eq!(h_alpha[0].score.to_bits(), 0x3fa370dd);

        let h_fs_10 = v.search_terms(&["fresh".to_string(), "shared".to_string()], 10);
        assert_eq!(h_fs_10.len(), 2);
        assert_eq!(h_fs_10[0].node_id, NodeId(1073741827));
        assert_eq!(h_fs_10[0].score.to_bits(), 0x3f82e981);
        assert_eq!(h_fs_10[1].node_id, NodeId(2147483656));
        assert_eq!(h_fs_10[1].score.to_bits(), 0x3fee420b);

        // S1a Partitioned Dual-Limit control: limit=1 yields Delta hit ONLY
        let h_fs_1 = v.search_terms(&["fresh".to_string(), "shared".to_string()], 1);
        assert_eq!(h_fs_1.len(), 1);
        assert_eq!(h_fs_1[0].node_id, NodeId(1073741827));
        assert_eq!(h_fs_1[0].score.to_bits(), 0x3f82e981);

        assert!(v.search_terms(&["fresh".to_string()], 0).is_empty());
        assert!(v.search_terms(&[], 10).is_empty());
    }

    assert!(owned_v.uses_native_csr_base_dispatch());
    assert!(mmap_v.uses_native_csr_base_dispatch());
}

#[test]
fn l2_er04_bounded_csr_shadow_selection_and_budget_exhaustion() {
    // Budget enforcement in DirtyChangeSet
    assert_eq!(DEFAULT_MAX_OVERLAY_FILES, 64);

    let err_ops = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Deleted { rel_path: "a.py".into() },
            DirtyFileChange::Deleted { rel_path: "b.py".into() },
        ],
        &OverlayBudgets {
            max_dirty_ops: 1,
            ..OverlayBudgets::default()
        },
    )
    .expect_err("max_dirty_ops");
    assert!(matches!(
        err_ops,
        DeltaViewError::BudgetExceeded {
            resource: "max_dirty_ops",
            actual: 2,
            limit: 1
        }
    ));

    let err_files = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Added { rel_path: "a.py".into(), new_bytes: b"def a(): pass\n".to_vec() },
            DirtyFileChange::Added { rel_path: "b.py".into(), new_bytes: b"def b(): pass\n".to_vec() },
        ],
        &OverlayBudgets {
            max_overlay_files: 1,
            ..OverlayBudgets::default()
        },
    )
    .expect_err("max_overlay_files");
    assert!(matches!(
        err_files,
        DeltaViewError::BudgetExceeded {
            resource: "max_overlay_files",
            ..
        }
    ));

    let err_single = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "big.py".into(),
            new_bytes: vec![b'a'; 128],
        }],
        &OverlayBudgets {
            max_single_file_bytes: 64,
            ..OverlayBudgets::default()
        },
    )
    .expect_err("max_single_file_bytes");
    assert!(matches!(
        err_single,
        DeltaViewError::BudgetExceeded {
            resource: "max_single_file_bytes",
            actual: 128,
            limit: 64
        }
    ));

    let err_agg = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Added { rel_path: "a.py".into(), new_bytes: vec![b'a'; 60] },
            DirtyFileChange::Added { rel_path: "b.py".into(), new_bytes: vec![b'b'; 60] },
        ],
        &OverlayBudgets {
            max_aggregate_delta_source_bytes: 100,
            ..OverlayBudgets::default()
        },
    )
    .expect_err("max_aggregate_delta_source_bytes");
    assert!(matches!(
        err_agg,
        DeltaViewError::BudgetExceeded {
            resource: "max_aggregate_delta_source_bytes",
            actual: 120,
            limit: 100
        }
    ));

    // Bounded CSR selection across 500 shadowed symbols (no OOM with usize::MAX)
    let mut nodes = vec![
        make_ir_node("a_shadow.py::<module>#module", "a_shadow.py", "a_shadow", None, "<module>", "module", 1, 600, NodeIdentityKind::Module, false, None),
    ];
    for i in 0..500u32 {
        let ck = format!("a_shadow.py::many_sym#function#{i:04}");
        nodes.push(make_ir_node(&ck, "a_shadow.py", "a_shadow", None, "many_sym", "function", i + 2, i + 2, NodeIdentityKind::Symbol, false, None));
    }
    nodes.push(make_ir_node("z_keep.py::<module>#module", "z_keep.py", "z_keep", None, "<module>", "module", 1, 5, NodeIdentityKind::Module, false, None));
    nodes.push(make_ir_node("z_keep.py::many_sym#function", "z_keep.py", "z_keep", None, "many_sym", "function", 1, 3, NodeIdentityKind::Symbol, false, None));

    let ir = build_graph_ir(
        vec![
            make_summary("a_shadow.py", "a_shadow", 0, cap_py("ok", 0)),
            make_summary("z_keep.py", "z_keep", 0, cap_py("ok", 0)),
        ],
        nodes,
        vec![],
    );
    let mat = materialize_base(
        &ir,
        CsrHeaderMetadata {
            generation_id: 4,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "er04-bounded",
    );
    let empty_delta = build_synthetic_owned_delta(&build_graph_ir(vec![], vec![], vec![]));
    let view = BasePlusDeltaView::from_owned_base(
        mat.owned,
        empty_delta,
        BTreeSet::from(["a_shadow.py".to_string()]),
        BTreeSet::new(),
        "88".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("from_owned_base");

    let hits = view.lookup_symbols_by_name("many_sym", usize::MAX);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].canonical_key, "z_keep.py::many_sym#function");
}

#[test]
fn l2_pc08_external_minimal_graph_index_view_composition_parity() {
    let base_ir = fx_l2_py_base_ir();
    let delta_ir = fx_l2_py_dirty_synthetic_ir();
    let ext_base = MinimalExternalView::from_ir("ext-gen-1", &base_ir, None);
    let ext_delta = MinimalExternalView::from_ir("ext-delta", &delta_ir, None);

    // Direct minimal view reports strict Unsupported capability honesty
    let caps = ext_base.capabilities();
    assert_eq!(caps.node_by_id, CapabilitySupport::Supported);
    assert_eq!(caps.ast_fp_prefilter, CapabilitySupport::Unsupported);
    assert_eq!(caps.unresolved_items, CapabilitySupport::Unsupported);
    assert_eq!(caps.communities, CapabilitySupport::Unsupported);
    assert_eq!(caps.source_revision, CapabilitySupport::Unsupported);
    assert_eq!(ext_base.node_ast_fp(NodeId(0)), NodeAstFp::UnsupportedByView);
    assert!(ext_base.community_names().is_empty());
    assert_eq!(
        ext_base.unresolved_items_in_file("pkg/alpha.py"),
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::UnsupportedByView,
        }
    );

    let base_binding = compute_external_view_content_binding(&ext_base);
    assert_eq!(base_binding.len(), 64);
    assert_eq!(
        base_binding,
        "4c428262a58db24c405f459457ce41607e88a8196270ccd7c515aa7ab5c8d3ab"
    );
    let delta_binding = compute_external_view_content_binding(&ext_delta);
    assert_eq!(
        delta_binding,
        "a67c29d14c7c2523a4a2d183e62898f8a43f14a7cc573a9aa4c9781d1138ae51"
    );

    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &OverlayBudgets::default())
        .expect("dirty");
    let composed = BasePlusDeltaView::from_views(
        ext_base,
        ext_delta,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("composed external");
    assert_eq!(
        composed.generation_id(),
        "ext-gen-1+delta:8d5c496458a93f69be0a47ce7906fb52"
    );
    assert!(!composed.is_native_csr_backed());
    assert!(!composed.uses_native_csr_base_dispatch());
    assert_eq!(composed.provenance().base_payload_binding_hex, base_binding);
    assert_eq!(composed.provenance().delta_payload_binding_hex, delta_binding);

    let comp_caps = composed.capabilities();
    assert_eq!(comp_caps.ast_fp_prefilter, CapabilitySupport::Unsupported);
    assert_eq!(comp_caps.unresolved_items, CapabilitySupport::Unsupported);
    assert_eq!(comp_caps.communities, CapabilitySupport::Unsupported);
    assert_eq!(comp_caps.source_revision, CapabilitySupport::Unsupported);
    assert_eq!(composed.file_count(), 4);
    assert_eq!(composed.node_count(), 10);
    assert_eq!(composed.edge_count(), 4);
    assert_eq!(
        composed.node_ast_fp(NodeId(DELTA_TAG)),
        NodeAstFp::UnsupportedByView
    );
    assert_eq!(
        composed.unresolved_items_in_file("pkg/shared.py"),
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::UnsupportedByView,
        }
    );
    assert!(composed.lookup_symbol("pkg/gamma.py::gamma_target#function").is_none());
    assert!(composed.lookup_symbol("pkg/alpha_renamed.py::alpha_entry#function").is_some());
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_adapter_python_dirty_overlay_owned_and_mmap_controls() {
    use priornoesis_graph::{compile_dirty_overlay, WorkspaceGraphBuilder};

    let mut base_map = BTreeMap::new();
    base_map.insert(
        "pkg/alpha.py".to_string(),
        b"def alpha_entry():\n    return helper_call()\n\ndef helper_call():\n    return 1\n".to_vec(),
    );
    base_map.insert(
        "pkg/beta.py".to_string(),
        b"from pkg.alpha import helper_call\nfrom pkg.gamma import gamma_target\n\ndef obsolete_token():\n    return gamma_target()\n\ndef stale_fn():\n    return helper_call()\n".to_vec(),
    );
    base_map.insert(
        "pkg/gamma.py".to_string(),
        b"def gamma_target():\n    return 42\n".to_vec(),
    );
    base_map.insert(
        "pkg/shared.py".to_string(),
        b"def shared_core():\n    return shared_leaf()\n\ndef shared_leaf():\n    return 7\n".to_vec(),
    );
    let base_builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("build python base");
    let mat = materialize_base(
        &base_builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "py-real-adapter",
    );

    let budgets = OverlayBudgets::default();
    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &budgets).expect("dirty");
    let delta_owned = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("delta1");
    let delta_mmap = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("delta2");
    let base_hdr_hex = hex::encode(mat.owned.header().payload_blake3);
    let delta_hdr_hex = hex::encode(delta_owned.header().payload_blake3);

    let view_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        delta_owned,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("owned");
    let view_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        delta_mmap,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("mmap");

    assert_overlay_parity(&view_owned, &view_mmap);
    let expected_gen = test_oracle_gen_id_v2(
        "gen-000001",
        None,
        &base_hdr_hex,
        &delta_hdr_hex,
        dirty_cs.shadowed_paths(),
        dirty_cs.change_set_digest_hex(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    );
    assert_eq!(view_owned.generation_id(), expected_gen);
    assert_ne!(
        view_owned.generation_id(),
        "gen-000001+delta:e1213b4d6ba8a1911939c301a512ded3"
    );
    assert_eq!(view_owned.file_count(), 4);
    assert_eq!(view_owned.node_count(), 10);
    // Real Python adapter extracts both ImportsFrom module+symbol edges for `from pkg.beta import fresh_delta_token`
    assert_eq!(view_owned.edge_count(), 5);

    let h_alpha = view_owned.search_terms(&["alpha".to_string()], 10);
    assert_eq!(h_alpha.len(), 1);
    assert_eq!(h_alpha[0].node_id, NodeId(1073741824));
    assert_eq!(h_alpha[0].score.to_bits(), 0x3fa370dd);

    let h_fs = view_owned.search_terms(&["fresh".to_string(), "shared".to_string()], 10);
    assert_eq!(h_fs.len(), 2);
    assert_eq!(h_fs[0].node_id, NodeId(1073741827));
    assert_eq!(h_fs[0].score.to_bits(), 0x3f82e981);
    assert_eq!(h_fs[1].node_id, NodeId(2147483656));
    assert_eq!(h_fs[1].score.to_bits(), 0x3fee420b);

    // Partial parse + unsupported Ruby + delta node/edge budgets
    let partial_cs = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "src/broken.py".to_string(),
            new_bytes: b"def recovered_before_err():\n    return 1\n\ndef broken_body(:\n".to_vec(),
        }],
        &budgets,
    )
    .expect("partial cs");
    let partial_delta =
        compile_dirty_overlay(&partial_cs, &BTreeMap::new(), &budgets).expect("partial delta");
    let rec = partial_delta
        .lookup_symbol("src/broken.py::recovered_before_err#function")
        .expect("recovered function");
    assert!(matches!(
        partial_delta.node_ast_fp(rec.id),
        NodeAstFp::Prefix64PreFilterOnly { prefix: _ }
    ));
    assert_eq!(
        partial_delta.file_capability("src/broken.py").expect("cap").parse_status,
        "partial_error"
    );

    let Err(node_budget_err) = compile_dirty_overlay(
        &dirty_cs,
        &BTreeMap::new(),
        &OverlayBudgets {
            max_delta_nodes: 2,
            ..budgets
        },
    ) else {
        panic!("max_delta_nodes budget");
    };
    assert!(matches!(
        node_budget_err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            ..
        }
    ));
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn l2_adapter_tier1a_dirty_overlay_controls() {
    use priornoesis_graph::scanner::enabled_implemented_langs_mask;
    use priornoesis_graph::{compile_dirty_overlay, WorkspaceGraphBuilder};

    let mut base_map = BTreeMap::new();
    base_map.insert("py/mod_a.py".into(), b"def keep_py():\n    return 1\n".to_vec());
    base_map.insert("py/dead.py".into(), b"def gone_py():\n    return 2\n".to_vec());
    base_map.insert("ts/app.ts".into(), b"export function tsOld(): number { return 1; }\n".to_vec());
    let base_builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("tier1a base");
    let mat = materialize_base(
        &base_builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 10,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "tier1a-overlay",
    );

    let budgets = OverlayBudgets::default();
    let cs = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Deleted { rel_path: "py/dead.py".into() },
            DirtyFileChange::Modified {
                rel_path: "ts/app.ts".into(),
                new_bytes: b"export function tsFresh(): number { return 9; }\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "js/util.js".into(),
                new_bytes: b"export function jsAdded() { return 42; }\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "rs/lib.rs".into(),
                new_bytes: b"pub fn rust_added() -> i32 { 7 }\n".to_vec(),
            },
        ],
        &budgets,
    )
    .expect("tier1a cs");
    let delta = compile_dirty_overlay(&cs, &BTreeMap::new(), &budgets).expect("tier1a delta");
    let view = BasePlusDeltaView::from_owned_base(
        mat.owned,
        delta,
        cs.shadowed_paths().clone(),
        BTreeSet::new(),
        cs.change_set_digest_hex().to_string(),
        enabled_implemented_langs_mask(),
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("tier1a view");

    assert!(view.lookup_symbols_by_name("gone_py", 10).is_empty());
    assert!(view.lookup_symbols_by_name("tsOld", 10).is_empty());
    assert!(!view.lookup_symbols_by_name("keep_py", 10).is_empty());
    assert!(!view.lookup_symbols_by_name("tsFresh", 10).is_empty());
    assert!(!view.lookup_symbols_by_name("jsAdded", 10).is_empty());
    assert!(!view.lookup_symbols_by_name("rust_added", 10).is_empty());
}

#[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
#[test]
fn l2_adapter_all_langs_dirty_overlay_excluding_frozen_go() {
    use priornoesis_graph::scanner::enabled_implemented_langs_mask;
    use priornoesis_graph::{compile_dirty_overlay, WorkspaceGraphBuilder};

    let mut base_map = BTreeMap::new();
    base_map.insert("base/a.py".into(), b"def base_alive():\n    return 1\n".to_vec());
    let base_builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("all langs base");
    let mat = materialize_base(
        &base_builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 11,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "all-langs-overlay",
    );

    let budgets = OverlayBudgets::default();
    let cs = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Added {
                rel_path: "src/App.java".into(),
                new_bytes: b"public class App { public void javaFn() {} }\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "src/Svc.cs".into(),
                new_bytes: b"public class Svc { public void CsFn() {} }\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "src/native.c".into(),
                new_bytes: b"int c_fn(void) { return 1; }\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "src/native_cpp.cpp".into(),
                new_bytes: b"int cpp_fn() { return 2; }\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "scripts/run.sh".into(),
                new_bytes: b"#!/usr/bin/env bash\nbash_fn() {\n  echo ok\n}\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "src/Main.kt".into(),
                new_bytes: b"fun ktFn(): Int = 3\n".to_vec(),
            },
            DirtyFileChange::Added {
                rel_path: "src/Main.swift".into(),
                new_bytes: b"func swiftFn() -> Int { return 4 }\n".to_vec(),
            },
            // Go remains FROZEN and is excluded from this all-active-languages test;
            // verify unsupported extensions (.rb) stay unindexed.
            DirtyFileChange::Added {
                rel_path: "scripts/unsupported.rb".into(),
                new_bytes: b"def ruby_fn; 1; end\n".to_vec(),
            },
        ],
        &budgets,
    )
    .expect("all langs cs");
    let delta = compile_dirty_overlay(&cs, &BTreeMap::new(), &budgets).expect("all langs delta");
    let view = BasePlusDeltaView::from_owned_base(
        mat.owned,
        delta,
        cs.shadowed_paths().clone(),
        BTreeSet::from(["scripts/unsupported.rb".to_string()]),
        cs.change_set_digest_hex().to_string(),
        enabled_implemented_langs_mask(),
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("all langs view");

    assert!(!view.lookup_symbols_by_name("javaFn", 5).is_empty());
    assert!(!view.lookup_symbols_by_name("CsFn", 5).is_empty());
    assert!(!view.lookup_symbols_by_name("c_fn", 5).is_empty());
    assert!(!view.lookup_symbols_by_name("cpp_fn", 5).is_empty());
    assert!(!view.lookup_symbols_by_name("bash_fn", 5).is_empty());
    assert!(!view.lookup_symbols_by_name("ktFn", 5).is_empty());
    assert!(!view.lookup_symbols_by_name("swiftFn", 5).is_empty());
    assert!(view.lookup_symbols_by_name("ruby_fn", 5).is_empty());
    assert!(view.symbols_in_file("scripts/unsupported.rb").is_empty());
}

#[test]
fn l2_succ_adj02_dual_payload_binding_and_delta_non_aliasing() {
    let base_ir = fx_l2_py_base_ir();
    let mat_a = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "succ-adj02-a",
    );
    let mat_b = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "succ-adj02-b",
    );

    let mut delta_ir_a = fx_l2_py_dirty_synthetic_ir();
    delta_ir_a.nodes.insert(
        "pkg/beta.py::variant_alpha_one#function".to_string(),
        make_ir_node(
            "pkg/beta.py::variant_alpha_one#function",
            "pkg/beta.py",
            "pkg.beta",
            None,
            "variant_alpha_one",
            "function",
            10,
            11,
            NodeIdentityKind::Symbol,
            false,
            None,
        ).into(),
    );

    let mut delta_ir_b = fx_l2_py_dirty_synthetic_ir();
    delta_ir_b.nodes.insert(
        "pkg/beta.py::variant_alpha_two#function".to_string(),
        make_ir_node(
            "pkg/beta.py::variant_alpha_two#function",
            "pkg/beta.py",
            "pkg.beta",
            None,
            "variant_alpha_two",
            "function",
            10,
            11,
            NodeIdentityKind::Symbol,
            false,
            None,
        ).into(),
    );

    let owned_delta_a = build_synthetic_owned_delta(&delta_ir_a);
    let owned_delta_b = build_synthetic_owned_delta(&delta_ir_b);
    let owned_delta_b_mmap = build_synthetic_owned_delta(&delta_ir_b);

    let base_hex = hex::encode(mat_a.owned.header().payload_blake3);
    let delta_a_hex = hex::encode(owned_delta_a.header().payload_blake3);
    let delta_b_hex = hex::encode(owned_delta_b.header().payload_blake3);
    assert_ne!(delta_a_hex, delta_b_hex);

    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &OverlayBudgets::default())
        .expect("dirty");
    let shadowed = dirty_cs.shadowed_paths().clone();
    let dirty_digest = dirty_cs.change_set_digest_hex().to_string();

    let view_a = BasePlusDeltaView::from_owned_base(
        mat_a.owned,
        owned_delta_a,
        shadowed.clone(),
        BTreeSet::new(),
        dirty_digest.clone(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("view_a");
    let view_b = BasePlusDeltaView::from_owned_base(
        mat_b.owned,
        owned_delta_b,
        shadowed.clone(),
        BTreeSet::new(),
        dirty_digest.clone(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("view_b");
    let view_b_mmap = BasePlusDeltaView::from_mmap_base(
        mat_b.mmap,
        owned_delta_b_mmap,
        shadowed.clone(),
        BTreeSet::new(),
        dirty_digest.clone(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("view_b_mmap");

    // Distinct delta payloads cannot alias effective generation IDs even with identical base/shadowed/dirty_digest.
    assert_eq!(view_a.provenance().base_payload_binding_hex, base_hex);
    assert_eq!(view_b.provenance().base_payload_binding_hex, base_hex);
    assert_eq!(view_a.provenance().delta_payload_binding_hex, delta_a_hex);
    assert_eq!(view_b.provenance().delta_payload_binding_hex, delta_b_hex);
    assert_ne!(view_a.generation_id(), view_b.generation_id());
    assert_eq!(view_b.generation_id(), view_b_mmap.generation_id());
    assert_eq!(
        view_a.generation_id(),
        test_oracle_gen_id_v2(
            "gen-000001",
            None,
            &base_hex,
            &delta_a_hex,
            &shadowed,
            &dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        )
    );
    assert_eq!(
        view_b.generation_id(),
        test_oracle_gen_id_v2(
            "gen-000001",
            None,
            &base_hex,
            &delta_b_hex,
            &shadowed,
            &dirty_digest,
            1,
            RESOLUTION_PROFILE_ID_V1,
        )
    );
    assert!(matches!(
        view_a.provenance().topology_completeness,
        TopologyCompleteness::PartialDirtyOverlay { .. }
    ));

    // HARD_MAX_* budget validation is non-bypassable.
    assert_eq!(HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY, 200_000);
    let bad_budgets = OverlayBudgets {
        max_overlay_files: priornoesis_graph::HARD_MAX_OVERLAY_FILES + 1,
        ..OverlayBudgets::default()
    };
    assert!(matches!(
        bad_budgets.validate(),
        Err(DeltaViewError::BudgetExceeded { .. })
    ));
}

#[test]
fn l2_succ_adj03_production_trait_dispatch_owned_and_mmap_shadow_free() {
    let base_ir = fx_l2_py_base_ir();
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "succ-adj03-dispatch",
    );
    let dirty_cs = DirtyChangeSet::from_changes(fx_l2_py_dirty_changes(), &OverlayBudgets::default())
        .expect("dirty");
    let delta_ir = fx_l2_py_dirty_synthetic_ir();

    let owned_v = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("owned");
    let mmap_v = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        build_synthetic_owned_delta(&delta_ir),
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("mmap");

    assert!(owned_v.is_native_csr_backed());
    assert!(mmap_v.is_native_csr_backed());
    assert!(owned_v.uses_native_csr_base_dispatch());
    assert!(mmap_v.uses_native_csr_base_dispatch());

    let owned_dyn: &dyn GraphIndexView = &owned_v;
    let mmap_dyn: &dyn GraphIndexView = &mmap_v;

    // Exercise production trait dispatch only; compare Owned vs Mmap and ensure shadowed files never appear.
    assert_eq!(
        owned_dyn.search_terms(&["alpha".to_string()], 5),
        mmap_dyn.search_terms(&["alpha".to_string()], 5)
    );
    let fs_owned = owned_dyn.search_terms(&["fresh".to_string(), "shared".to_string()], 10);
    let fs_mmap = mmap_dyn.search_terms(&["fresh".to_string(), "shared".to_string()], 10);
    assert_eq!(fs_owned, fs_mmap);
    assert_eq!(fs_owned.len(), 2);

    // Bounded top-K heap with tight limit=1 picks delta hit without losing determinism across backends.
    let top1_owned = owned_dyn.search_terms(&["fresh".to_string(), "shared".to_string()], 1);
    let top1_mmap = mmap_dyn.search_terms(&["fresh".to_string(), "shared".to_string()], 1);
    assert_eq!(top1_owned, top1_mmap);
    assert_eq!(top1_owned.len(), 1);
    assert_eq!(top1_owned[0].node_id, NodeId(1073741827));

    // Name/prefix dispatch skips shadowed base symbols and matches across Owned & Mmap.
    assert!(owned_dyn.lookup_symbols_by_name("gamma_target", 5).is_empty());
    assert!(mmap_dyn.lookup_symbols_by_name("gamma_target", 5).is_empty());
    assert_eq!(
        owned_dyn.lookup_symbols_by_prefix("alpha", 10),
        mmap_dyn.lookup_symbols_by_prefix("alpha", 10)
    );
}

#[test]
fn l2_succ_adj03_scanner_pre_accumulation_limits_and_zero_clone_sig() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pkg = dir.path().join("pkg");
    std::fs::create_dir_all(&pkg).expect("mkdir");
    std::fs::write(pkg.join("a.py"), b"def alpha_fn():\n    return 1\n").expect("a.py");
    std::fs::write(pkg.join("b.py"), b"def beta_fn():\n    return 2\n").expect("b.py");
    std::fs::write(pkg.join("c.py"), b"def gamma_fn():\n    return 3\n").expect("c.py");

    let opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_PYTHON,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
    };
    let hooks = ScanHooks::default();

    let file_err = scan_workspace_worktree_with_limits(
        dir.path(),
        &hooks,
        opts,
        &ScanLimits {
            max_source_files: 2,
            max_total_source_bytes: 1_000_000,
            max_total_manifest_bytes: 1_000_000,
        },
    )
    .expect_err("file limit must fail pre-accumulation");
    assert!(matches!(
        file_err,
        SnapshotScanError::BudgetExceeded {
            resource: "max_observed_worktree_files",
            actual: 3,
            limit: 2,
        }
    ));

    let byte_err = scan_workspace_worktree_with_limits(
        dir.path(),
        &hooks,
        opts,
        &ScanLimits {
            max_source_files: 1_000,
            max_total_source_bytes: 40,
            max_total_manifest_bytes: 1_000_000,
        },
    )
    .expect_err("byte limit must fail pre-accumulation");
    assert!(matches!(
        byte_err,
        SnapshotScanError::BudgetExceeded {
            resource: "max_observed_source_bytes",
            limit: 40,
            ..
        }
    ));

    let digest_file_err = scan_workspace_worktree_digest_only_with_limits(
        dir.path(),
        &hooks,
        opts,
        &ScanLimits {
            max_source_files: 2,
            max_total_source_bytes: 1_000_000,
            max_total_manifest_bytes: 1_000_000,
        },
    )
    .expect_err("digest scan file limit must fail");
    assert!(matches!(
        digest_file_err,
        SnapshotScanError::BudgetExceeded {
            resource: "max_observed_worktree_files",
            actual: 3,
            limit: 2,
        }
    ));

    let full = scan_workspace_worktree_with_limits(
        dir.path(),
        &hooks,
        opts,
        &ScanLimits {
            max_source_files: 10,
            max_total_source_bytes: 4096,
            max_total_manifest_bytes: 4096,
        },
    )
    .expect("generous scan passes");
    assert_eq!(full.sources.len(), 3);

    // Borrowed-slice dirty_sig_v2 helper matches owned digest bit-for-bit without cloning buffers.
    let borrowed_sources: BTreeMap<&str, &[u8]> = full
        .sources
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let sig_borrowed = compute_dirty_sig_v2_with_borrowed_inputs(&WorktreeSigV2BorrowedInputs {
        enabled_langs_mask: LANG_MASK_PYTHON,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
        git_oid_len: full.digest.git_oid_len,
        git_head_oid: &full.digest.git_head_oid,
        manifests: &full.manifests,
        sources: &borrowed_sources,
        c_rejected_header_paths: &full.c_rejected_header_paths,
        cpp_rejected_header_paths: &full.cpp_rejected_header_paths,
        kt_rejected_paths: &full.kotlin_inventory.rejected_kt_paths,
        kt_colocated_java_paths: &full.kotlin_inventory.colocated_java_paths,
        swift_rejected_paths: &full.swift_inventory.rejected_swift_paths,
    });
    assert_eq!(sig_borrowed, full.digest.dirty_sig);
}

#[test]
fn l2_final_rc01_bounded_file_id_and_representative_symbol_navigation() {
    let mut base_files = BTreeMap::new();
    base_files.insert(
        "pkg/alpha_many.py".to_string(),
        FileIrSummary {
            rel_path: "pkg/alpha_many.py".to_string(),
            module_name: "pkg.alpha_many".to_string(),
            content_blake3: "11".repeat(32),
            body_fp: "fp_alpha".to_string(),
            resolution_fp: "res_alpha".to_string(),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: cap_py("ok", 0),
        },
    );
    base_files.insert(
        "pkg/beta_small.py".to_string(),
        FileIrSummary {
            rel_path: "pkg/beta_small.py".to_string(),
            module_name: "pkg.beta_small".to_string(),
            content_blake3: "22".repeat(32),
            body_fp: "fp_beta".to_string(),
            resolution_fp: "res_beta".to_string(),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: cap_py("ok", 0),
        },
    );
    base_files.insert(
        "pkg/deleted.py".to_string(),
        FileIrSummary {
            rel_path: "pkg/deleted.py".to_string(),
            module_name: "pkg.deleted".to_string(),
            content_blake3: "33".repeat(32),
            body_fp: "fp_deleted".to_string(),
            resolution_fp: "res_deleted".to_string(),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: cap_py("ok", 0),
        },
    );

    let mut base_nodes = BTreeMap::new();
    let alpha_mod = make_ir_node(
        "pkg/alpha_many.py::<module>#module",
        "pkg/alpha_many.py",
        "pkg.alpha_many",
        None,
        "<module>",
        "module",
        1,
        2500,
        NodeIdentityKind::Module,
        false,
        None,
    );
    base_nodes.insert(alpha_mod.canonical_key.clone(), alpha_mod);
    for i in 0..2000u32 {
        let name = format!("sym_{i:04}");
        let ck = format!("pkg/alpha_many.py::{name}#function");
        base_nodes.insert(
            ck.clone(),
            make_ir_node(
                &ck,
                "pkg/alpha_many.py",
                "pkg.alpha_many",
                None,
                &name,
                "function",
                i + 2,
                i + 3,
                NodeIdentityKind::Symbol,
                false,
                None,
            ),
        );
    }
    for (p, m, fn_name) in [
        ("pkg/beta_small.py", "pkg.beta_small", "beta_old"),
        ("pkg/deleted.py", "pkg.deleted", "deleted_fn"),
    ] {
        let mck = format!("{p}::<module>#module");
        base_nodes.insert(
            mck.clone(),
            make_ir_node(
                &mck,
                p,
                m,
                None,
                "<module>",
                "module",
                1,
                10,
                NodeIdentityKind::Module,
                false,
                None,
            ),
        );
        let fck = format!("{p}::{fn_name}#function");
        base_nodes.insert(
            fck.clone(),
            make_ir_node(
                &fck,
                p,
                m,
                None,
                fn_name,
                "function",
                2,
                5,
                NodeIdentityKind::Symbol,
                false,
                None,
            ),
        );
    }

    let base_ir = GraphIr {
        files: base_files,
        nodes: base_nodes
            .into_iter()
            .map(|(k, n)| (k, std::sync::Arc::new(n)))
            .collect(),
        edges: BTreeSet::new(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    };
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "final-rc01-nav",
    );

    // Verify raw OwnedCsrView and raw MmapCsrView preserve exact raw FileId & first non-module symbol
    for raw_v in [&mat.owned as &dyn GraphIndexView, &mat.mmap as &dyn GraphIndexView] {
        assert_eq!(raw_v.file_id("pkg/alpha_many.py"), Some(FileId(0)));
        assert_eq!(raw_v.file_id("pkg/missing.py"), None);
        let rep = raw_v
            .representative_symbol_in_file("pkg/alpha_many.py")
            .expect("rep raw");
        assert_eq!(rep.canonical_key, "pkg/alpha_many.py::sym_0000#function");
        assert_eq!(rep.file_id, FileId(0));
    }

    // Build delta overriding pkg/beta_small.py and shadowing pkg/deleted.py
    let mut delta_files = BTreeMap::new();
    delta_files.insert(
        "pkg/beta_small.py".to_string(),
        FileIrSummary {
            rel_path: "pkg/beta_small.py".to_string(),
            module_name: "pkg.beta_small".to_string(),
            content_blake3: "44".repeat(32),
            body_fp: "fp_beta_delta".to_string(),
            resolution_fp: "res_beta_delta".to_string(),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: cap_py("ok", 0),
        },
    );
    let mut delta_nodes = BTreeMap::new();
    let d_mod = make_ir_node(
        "pkg/beta_small.py::<module>#module",
        "pkg/beta_small.py",
        "pkg.beta_small",
        None,
        "<module>",
        "module",
        1,
        10,
        NodeIdentityKind::Module,
        false,
        None,
    );
    let d_fn = make_ir_node(
        "pkg/beta_small.py::beta_fresh#function",
        "pkg/beta_small.py",
        "pkg.beta_small",
        None,
        "beta_fresh",
        "function",
        2,
        5,
        NodeIdentityKind::Symbol,
        false,
        None,
    );
    delta_nodes.insert(d_mod.canonical_key.clone(), d_mod);
    delta_nodes.insert(d_fn.canonical_key.clone(), d_fn);
    let delta_ir = GraphIr {
        files: delta_files,
        nodes: delta_nodes
            .into_iter()
            .map(|(k, n)| (k, std::sync::Arc::new(n)))
            .collect(),
        edges: BTreeSet::new(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    };

    let shadowed = BTreeSet::from(["pkg/beta_small.py".to_string(), "pkg/deleted.py".to_string()]);
    let v_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "99".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_owned");
    let v_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        build_synthetic_owned_delta(&delta_ir),
        shadowed,
        BTreeSet::new(),
        "99".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_mmap");

    for v in [&v_owned as &dyn GraphIndexView, &v_mmap as &dyn GraphIndexView] {
        // Unshadowed base file -> tagged BASE_TAG | 0 = 2147483648
        assert_eq!(v.file_id("pkg/alpha_many.py"), Some(FileId(BASE_TAG)));
        let alpha_rep = v
            .representative_symbol_in_file("pkg/alpha_many.py")
            .expect("alpha rep");
        assert_eq!(alpha_rep.canonical_key, "pkg/alpha_many.py::sym_0000#function");
        assert_eq!(alpha_rep.file_id, FileId(BASE_TAG));
        assert_eq!(alpha_rep.id, NodeId(BASE_TAG | 1));

        // Delta file -> tagged DELTA_TAG | 0 = 1073741824
        assert_eq!(v.file_id("pkg/beta_small.py"), Some(FileId(DELTA_TAG)));
        let beta_rep = v
            .representative_symbol_in_file("pkg/beta_small.py")
            .expect("beta rep");
        assert_eq!(beta_rep.canonical_key, "pkg/beta_small.py::beta_fresh#function");
        assert_eq!(beta_rep.file_id, FileId(DELTA_TAG));

        // Deleted/shadowed file -> None on both file_id and representative_symbol_in_file
        assert_eq!(v.file_id("pkg/deleted.py"), None);
        assert_eq!(v.representative_symbol_in_file("pkg/deleted.py"), None);
    }
}

fn make_doc_ir_with_files(spec: &[(&str, &str, Option<&str>)]) -> GraphIr {
    let mut files = BTreeMap::new();
    let mut nodes = BTreeMap::new();
    for (rel_path, fn_name, doc) in spec {
        let mod_name = rel_path.trim_end_matches(".py").replace('/', ".");
        files.insert(
            (*rel_path).to_string(),
            make_summary(rel_path, &mod_name, 0, cap_py("ok", 0)),
        );
        let mod_ck = format!("{rel_path}::<module>#module");
        nodes.insert(
            mod_ck.clone(),
            make_ir_node(
                &mod_ck,
                rel_path,
                &mod_name,
                None,
                "<module>",
                "module",
                1,
                10,
                NodeIdentityKind::Module,
                false,
                None,
            ),
        );
        let fn_ck = format!("{rel_path}::{fn_name}#function");
        let mut fn_node = make_ir_node(
            &fn_ck,
            rel_path,
            &mod_name,
            None,
            fn_name,
            "function",
            2,
            8,
            NodeIdentityKind::Symbol,
            false,
            None,
        );
        fn_node.docstring = doc.map(str::to_string);
        nodes.insert(fn_ck, fn_node);
    }
    GraphIr {
        files,
        nodes: nodes
            .into_iter()
            .map(|(k, n)| (k, std::sync::Arc::new(n)))
            .collect(),
        edges: BTreeSet::new(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    }
}

#[test]
fn l3_rc01_partitioned_quota_overflow_zero_and_preselection_csr_controls() {
    // 1. L3-FIX-03 invalid quota arithmetic & zero limits
    assert_eq!(
        PartitionedSearchQuota {
            total_limit: 5,
            min_delta_quota: 3,
            min_base_quota: 3,
            per_partition_raw_limit: 16,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        }
        .validate(),
        Err(PartitionedSearchError::FloorsExceedTotalLimit {
            min_delta: 3,
            min_base: 3,
            total_limit: 5,
        })
    );
    assert_eq!(
        PartitionedSearchQuota {
            total_limit: 1024,
            min_delta_quota: usize::MAX,
            min_base_quota: 1,
            per_partition_raw_limit: 16,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        }
        .validate(),
        Err(PartitionedSearchError::QuotaOverflow)
    );
    assert_eq!(
        PartitionedSearchQuota {
            total_limit: 0,
            min_delta_quota: 0,
            min_base_quota: 1,
            per_partition_raw_limit: 16,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        }
        .validate(),
        Err(PartitionedSearchError::FloorsExceedTotalLimit {
            min_delta: 0,
            min_base: 1,
            total_limit: 0,
        })
    );
    assert_eq!(
        PartitionedSearchQuota {
            total_limit: HARD_MAX_PARTITION_TOTAL_LIMIT + 1,
            min_delta_quota: 0,
            min_base_quota: 0,
            per_partition_raw_limit: 16,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        }
        .validate(),
        Err(PartitionedSearchError::BudgetExceeded {
            resource: "total_limit",
            actual: HARD_MAX_PARTITION_TOTAL_LIMIT + 1,
            limit: HARD_MAX_PARTITION_TOTAL_LIMIT,
        })
    );
    assert_eq!(
        PartitionedSearchQuota {
            total_limit: 10,
            min_delta_quota: 0,
            min_base_quota: 0,
            per_partition_raw_limit: HARD_MAX_PARTITION_RAW_FETCH + 1,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        }
        .validate(),
        Err(PartitionedSearchError::BudgetExceeded {
            resource: "per_partition_raw_limit",
            actual: HARD_MAX_PARTITION_RAW_FETCH + 1,
            limit: HARD_MAX_PARTITION_RAW_FETCH,
        })
    );

    // 2. Scope pre-selection + 2-way borrowing on clean OwnedCsrView, MmapCsrView, & BasePlusDeltaView
    let mut base_spec = Vec::new();
    for i in 0..12u32 {
        base_spec.push((
            Box::leak(format!("vendor/noise_{i:02}.py").into_boxed_str()) as &str,
            "ledger_entry_noise",
            None,
        ));
    }
    base_spec.push(("app/core/ledger.py", "ledger", None));
    let base_ir = make_doc_ir_with_files(&base_spec);
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "l3-rc01-scope",
    );

    let zero_q = PartitionedSearchQuota {
        total_limit: 0,
        min_delta_quota: 0,
        min_base_quota: 0,
        per_partition_raw_limit: 16,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    };
    let zres = mat
        .owned
        .search_terms_partitioned(&["ledger".to_string()], None, &zero_q)
        .expect("zero total_limit is legal");
    assert!(zres.hits.is_empty());
    assert!(zres.upstream_truncated);

    let scope_q = PartitionedSearchQuota {
        total_limit: 2,
        min_delta_quota: 0,
        min_base_quota: 2,
        per_partition_raw_limit: 2,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    };
    for v in [&mat.owned as &dyn GraphIndexView, &mat.mmap as &dyn GraphIndexView] {
        let r = v
            .search_terms_partitioned(&["ledger".to_string()], Some("app/core/"), &scope_q)
            .expect("scoped clean partitioned search");
        assert!(!r.scope_filter_applied_post_fetch);
        assert_eq!(r.base_coverage.exact_eligible_total, Some(1));
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].rel_path, "app/core/ledger.py");
        assert_eq!(r.hits[0].partition, LexicalPartition::Base);
        assert_eq!(r.hits[0].partition_local_rank, 1);
    }

    // 3. Delta + Base 2-way borrowing with shadowed file exclusion
    let delta_ir = make_doc_ir_with_files(&[("app/core/dirty_ledger.py", "ledger_dirty", None)]);
    let shadowed = BTreeSet::from([
        "vendor/noise_00.py".to_string(),
        "app/core/dirty_ledger.py".to_string(),
    ]);
    let v_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "aa".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_owned");
    let v_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        build_synthetic_owned_delta(&delta_ir),
        shadowed,
        BTreeSet::new(),
        "aa".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_mmap");
    let borrow_q = PartitionedSearchQuota {
        total_limit: 4,
        min_delta_quota: 3,
        min_base_quota: 1,
        per_partition_raw_limit: 8,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    };
    let ro = v_owned
        .search_terms_partitioned(&["ledger".to_string()], Some("app/core/"), &borrow_q)
        .expect("owned overlay partitioned");
    let rm = v_mmap
        .search_terms_partitioned(&["ledger".to_string()], Some("app/core/"), &borrow_q)
        .expect("mmap overlay partitioned");
    assert_eq!(ro.hits.len(), 2);
    assert_eq!(ro.delta_coverage.allocated_slots, 1);
    assert_eq!(ro.base_coverage.allocated_slots, 1);
    assert_eq!(ro.hits[0].rel_path, "app/core/dirty_ledger.py");
    assert_eq!(ro.hits[0].partition, LexicalPartition::Delta);
    assert_eq!(ro.hits[1].rel_path, "app/core/ledger.py");
    assert_eq!(ro.hits[1].partition, LexicalPartition::Base);
    assert_eq!(rm.hits.len(), ro.hits.len());
    assert_eq!(rm.hits[0].rel_path, ro.hits[0].rel_path);
    assert_eq!(rm.hits[1].rel_path, ro.hits[1].rel_path);
}

#[test]
fn l3_er02_raw_limit_zero_fetch_corpus_bound_and_invalid_score_controls() {
    let base_ir = make_doc_ir_with_files(&[
        ("src/b1.py", "token_b1", None),
        ("src/b2.py", "token_b2", None),
        ("src/b3.py", "token_b3", None),
        ("src/b4.py", "token_b4", None),
        ("src/b5.py", "token_b5", None),
        ("src/b6.py", "token_b6", None),
    ]);
    let delta_ir = make_doc_ir_with_files(&[
        ("src/d1.py", "token_d1", None),
        ("src/d2.py", "token_d2", None),
        ("src/d3.py", "token_d3", None),
        ("src/d4.py", "token_d4", None),
        ("src/d5.py", "token_d5", None),
        ("src/d6.py", "token_d6", None),
    ]);
    let mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "er02-ctrl",
    );
    let delta_shadowed: BTreeSet<String> = ["src/d1.py", "src/d2.py", "src/d3.py", "src/d4.py", "src/d5.py", "src/d6.py"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let view = BasePlusDeltaView::from_owned_base(
        mat.owned,
        build_synthetic_owned_delta(&delta_ir),
        delta_shadowed,
        BTreeSet::new(),
        "bb".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("overlay");

    // 1. raw_limit < total_limit is actual ceiling (eff_fetch = 3, NOT inflated to 10)
    let raw_lt_total = PartitionedSearchQuota {
        total_limit: 10,
        min_delta_quota: 2,
        min_base_quota: 2,
        per_partition_raw_limit: 3,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    };
    let r1 = view
        .search_terms_partitioned(&["token".to_string()], None, &raw_lt_total)
        .expect("raw_lt_total");
    assert_eq!(r1.delta_coverage.fetch_limit, 3);
    assert_eq!(r1.base_coverage.fetch_limit, 3);
    assert_eq!(r1.delta_coverage.allocated_slots, 3);
    assert_eq!(r1.base_coverage.allocated_slots, 3);
    assert_eq!(r1.hits.len(), 6);
    assert!(r1.delta_coverage.proven_truncated_at_fetch);
    assert!(r1.base_coverage.proven_truncated_at_fetch);

    // 2. per_partition_raw_limit == 0 with non-zero total_limit
    let raw_zero = PartitionedSearchQuota {
        total_limit: 6,
        min_delta_quota: 2,
        min_base_quota: 2,
        per_partition_raw_limit: 0,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    };
    let r2 = view
        .search_terms_partitioned(&["token".to_string()], None, &raw_zero)
        .expect("raw_zero");
    assert!(r2.hits.is_empty());
    assert_eq!(r2.delta_coverage.fetch_limit, 0);
    assert_eq!(r2.delta_coverage.exact_eligible_total, None);
    assert!(r2.delta_coverage.raw_fetch_limit_zero);
    assert!(r2.delta_coverage.hit_cap_possibly_saturated);
    assert!(r2.delta_coverage.floor_limited_by_raw_fetch);

    // 3. max_corpus_files_scanned exceeded on clean and overlay views
    let tight_corpus = PartitionedSearchQuota {
        total_limit: 4,
        min_delta_quota: 0,
        min_base_quota: 2,
        per_partition_raw_limit: 4,
        max_corpus_files_scanned: 3,
    };
    let err_c = view
        .search_terms_partitioned(&["token".to_string()], None, &tight_corpus)
        .unwrap_err();
    assert!(matches!(
        err_c,
        PartitionedSearchError::CorpusBoundExceeded { limit: 3, .. }
    ));

    let clean_mat = materialize_base(
        &base_ir,
        CsrHeaderMetadata {
            generation_id: 2,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "er02-clean-bound",
    );
    assert_eq!(
        clean_mat
            .owned
            .search_terms_partitioned(&["token".to_string()], None, &tight_corpus)
            .unwrap_err(),
        PartitionedSearchError::CorpusBoundExceeded {
            partition: LexicalPartition::Base,
            file_count: 6,
            limit: 3,
        }
    );

    // 4. Invalid non-finite / negative scores rejected fail-closed in partitioned search
    struct BadScoreView {
        bad_score: f32,
        node: GraphNodeRef,
    }
    impl GraphIndexView for BadScoreView {
        fn generation_id(&self) -> &str { "bad-score" }
        fn source_revision(&self) -> Option<&str> { None }
        fn node_count(&self) -> usize { 1 }
        fn edge_count(&self) -> usize { 0 }
        fn lookup_symbol(&self, _: &str) -> Option<GraphNodeRef> { None }
        fn symbols_in_file(&self, _: &str) -> Vec<GraphNodeRef> { vec![self.node.clone()] }
        fn incoming_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { Vec::new() }
        fn outgoing_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { Vec::new() }
        fn search_terms(&self, _: &[String], _: usize) -> Vec<SearchHit> {
            vec![SearchHit { node_id: self.node.id, score: self.bad_score }]
        }
        fn file_capability(&self, _: &str) -> Option<FileCapability> { Some(cap_py("ok", 0)) }
        fn capabilities(&self) -> GraphViewCapabilities {
            GraphViewCapabilities {
                node_by_id: CapabilitySupport::Supported,
                file_enumeration: CapabilitySupport::Supported,
                short_name_lookup: CapabilitySupport::Supported,
                prefix_lookup: CapabilitySupport::Supported,
                ast_fp_prefilter: CapabilitySupport::Unsupported,
                unresolved_items: CapabilitySupport::Unsupported,
                communities: CapabilitySupport::Unsupported,
                source_revision: CapabilitySupport::Unsupported,
            }
        }
        fn file_count(&self) -> usize { 1 }
        fn file_path(&self, fid: FileId) -> Option<String> {
            (fid == FileId(0)).then(|| "src/bad.py".to_string())
        }
        fn files(&self) -> Vec<String> { vec!["src/bad.py".to_string()] }
        fn files_with_prefix(&self, _: &str, _: usize) -> Vec<String> { vec!["src/bad.py".to_string()] }
        fn node_by_id(&self, nid: NodeId) -> Option<GraphNodeRef> {
            (nid == self.node.id).then(|| self.node.clone())
        }
        fn lookup_symbols_by_name(&self, _: &str, _: usize) -> Vec<GraphNodeRef> { Vec::new() }
        fn lookup_symbols_by_prefix(&self, _: &str, _: usize) -> Vec<GraphNodeRef> { Vec::new() }
    }

    for bad in [f32::NAN, f32::INFINITY, -0.01f32] {
        let v = BadScoreView {
            bad_score: bad,
            node: GraphNodeRef {
                id: NodeId(0),
                file_id: FileId(0),
                canonical_key: "src/bad.py::<module>#module".to_string(),
                name: "<module>".to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
            },
        };
        let err = v
            .search_terms_partitioned(&["token".to_string()], None, &PartitionedSearchQuota::default())
            .unwrap_err();
        assert_eq!(
            err,
            PartitionedSearchError::InvalidLexicalScore {
                partition: LexicalPartition::UnverifiedExternal,
                rel_path: "src/bad.py".to_string(),
                bits: bad.to_bits(),
            }
        );
    }
}

#[test]
fn l3_ds_csr_docstring_scan_bounds_shadow_scope_owned_mmap_and_unsupported() {
    let ext = MinimalExternalView {
        gen_id: "ext-unsup".to_string(),
        rev: None,
        files: vec!["src/a.py".to_string()],
        nodes: vec![],
        out_edges: BTreeMap::new(),
        in_edges: BTreeMap::new(),
    };
    assert_eq!(ext.stored_docstring_capability(), CapabilitySupport::Unsupported);
    let unsup_res = ext
        .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
        .expect("unsupported default trait");
    assert_eq!(unsup_res.capability_support, CapabilitySupport::Unsupported);
    assert_eq!(unsup_res.status, DocstringScanStatus::UnsupportedCapability);

    // Pre-allocation query-term & byte checks on BOTH native CSR and unsupported default trait
    let ir_gamma = make_doc_ir_with_files(&[(
        "src/gamma.py",
        "rotate_keys",
        Some("Applies the mirendol schedule to the ring."),
    )]);
    let mat_g = materialize_base(
        &ir_gamma,
        CsrHeaderMetadata {
            generation_id: 10,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "ds-csr-gamma",
    );
    assert_eq!(mat_g.owned.stored_docstring_capability(), CapabilitySupport::Supported);
    assert_eq!(mat_g.mmap.stored_docstring_capability(), CapabilitySupport::Supported);

    // Pre-allocation max_query_terms = 2 rejected before set alloc on BOTH native CSR & unsupported
    let q_terms_lim = DocstringSearchLimits {
        max_query_terms: 2,
        ..DocstringSearchLimits::default()
    };
    let terms3 = vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()];
    assert_eq!(
        mat_g.owned.search_stored_docstrings(&terms3, None, &q_terms_lim),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_query_terms",
            actual: 3,
            limit: 2,
        })
    );
    assert_eq!(
        ext.search_stored_docstrings(&terms3, None, &q_terms_lim),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_query_terms",
            actual: 3,
            limit: 2,
        })
    );

    // Pre-allocation max_total_query_term_bytes = 10 rejected on BOTH
    let q_bytes_lim = DocstringSearchLimits {
        max_total_query_term_bytes: 10,
        ..DocstringSearchLimits::default()
    };
    let terms2 = vec!["mirendol".to_string(), "veldrin".to_string()];
    assert_eq!(
        mat_g.owned.search_stored_docstrings(&terms2, None, &q_bytes_lim),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_total_query_term_bytes",
            actual: 15,
            limit: 10,
        })
    );
    assert_eq!(
        ext.search_stored_docstrings(&terms2, None, &q_bytes_lim),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_total_query_term_bytes",
            actual: 15,
            limit: 10,
        })
    );

    // Exact hard ceiling check (> HARD_MAX_DOCSTRING_NODES_INSPECTED / QUERY_TERMS / QUERY_BYTES)
    assert_eq!(
        mat_g.owned.search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_nodes_inspected: HARD_MAX_DOCSTRING_NODES_INSPECTED + 1,
                ..DocstringSearchLimits::default()
            }
        ),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_nodes_inspected",
            actual: HARD_MAX_DOCSTRING_NODES_INSPECTED + 1,
            limit: HARD_MAX_DOCSTRING_NODES_INSPECTED,
        })
    );
    assert_eq!(
        DocstringSearchLimits {
            max_query_terms: HARD_MAX_DOCSTRING_QUERY_TERMS + 1,
            ..DocstringSearchLimits::default()
        }
        .validate(),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_query_terms",
            actual: HARD_MAX_DOCSTRING_QUERY_TERMS + 1,
            limit: HARD_MAX_DOCSTRING_QUERY_TERMS,
        })
    );
    assert_eq!(
        DocstringSearchLimits {
            max_total_query_term_bytes: HARD_MAX_DOCSTRING_QUERY_BYTES + 1,
            ..DocstringSearchLimits::default()
        }
        .validate(),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_total_query_term_bytes",
            actual: HARD_MAX_DOCSTRING_QUERY_BYTES + 1,
            limit: HARD_MAX_DOCSTRING_QUERY_BYTES,
        })
    );

    // DS07 exact 233-byte hit charge checks (intermediate 120, returned 150)
    let ok_g = mat_g
        .owned
        .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
        .expect("ok gamma");
    assert_eq!(ok_g.hits.len(), 1);
    assert_eq!(docstring_hit_estimated_bytes(&ok_g.hits[0]), 233);
    assert_eq!(ok_g.estimated_returned_bytes, 233);
    assert_eq!(
        mat_g.owned.search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_intermediate_retained_bytes: 120,
                ..DocstringSearchLimits::default()
            }
        ),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_intermediate_retained_bytes",
            actual: 233,
            limit: 120,
        })
    );
    assert_eq!(
        mat_g.owned.search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_returned_evidence_bytes: 150,
                ..DocstringSearchLimits::default()
            }
        ),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_returned_evidence_bytes",
            actual: 233,
            limit: 150,
        })
    );

    // DS07 max_nodes_inspected=2 stops cleanly with incomplete-empty
    let ir_nodes_stop = make_doc_ir_with_files(&[
        ("src/a_first.py", "f1", None),
        ("src/z_match.py", "rotate_keys", Some("Uses mirendol later.")),
    ]);
    let mat_ns = materialize_base(
        &ir_nodes_stop,
        CsrHeaderMetadata {
            generation_id: 11,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "ds-nodes-stop",
    );
    let r_ns = mat_ns
        .owned
        .search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_nodes_inspected: 2,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("nodes limit");
    assert_eq!(r_ns.hits.len(), 0);
    assert_eq!(r_ns.nodes_inspected, 2);
    assert_eq!(r_ns.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_ns.limit_hit, Some(DocstringLimitHit::MaxNodesInspected));

    // DS07 max_docstring_bytes_inspected = 20
    let ir_bytes_stop = make_doc_ir_with_files(&[
        ("src/a_first.py", "f1", Some("Twenty bytes exact!!")),
        ("src/z_match.py", "rotate_keys", Some("Contains mirendol payload")),
    ]);
    let mat_bs = materialize_base(
        &ir_bytes_stop,
        CsrHeaderMetadata {
            generation_id: 12,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "ds-bytes-stop",
    );
    let r_bs = mat_bs
        .mmap
        .search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_docstring_bytes_inspected: 20,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("bytes limit");
    assert_eq!(r_bs.hits.len(), 0);
    assert_eq!(r_bs.docstring_bytes_inspected, 20);
    assert_eq!(r_bs.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_bs.limit_hit, Some(DocstringLimitHit::MaxDocstringBytesInspected));

    // DS07 max_bytes_per_node_docstring = 16 & max_tokens_per_node_docstring = 2
    let ir_per_node = make_doc_ir_with_files(&[(
        "src/longdoc.py",
        "f",
        Some("alpha beta gamma mirendol"),
    )]);
    let mat_pn = materialize_base(
        &ir_per_node,
        CsrHeaderMetadata {
            generation_id: 13,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "ds-per-node",
    );
    let r_pnb = mat_pn
        .owned
        .search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_bytes_per_node_docstring: 16,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("per node bytes");
    assert_eq!(r_pnb.hits.len(), 0);
    assert_eq!(r_pnb.per_node_truncations, 1);
    assert_eq!(r_pnb.docstring_bytes_inspected, 16);
    assert_eq!(r_pnb.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_pnb.limit_hit, Some(DocstringLimitHit::MaxBytesPerNodeDocstring));

    let ir_many_toks = make_doc_ir_with_files(&[(
        "src/manytoks.py",
        "f",
        Some("alpha beta mirendol"),
    )]);
    let mat_mt = materialize_base(
        &ir_many_toks,
        CsrHeaderMetadata {
            generation_id: 14,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "ds-many-toks",
    );
    let r_pnt = mat_mt
        .owned
        .search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_tokens_per_node_docstring: 2,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("per node tokens");
    assert_eq!(r_pnt.hits.len(), 0);
    assert_eq!(r_pnt.per_node_truncations, 1);
    assert_eq!(r_pnt.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_pnt.limit_hit, Some(DocstringLimitHit::MaxTokensPerNodeDocstring));

    // DS07 max_raw_matches=1, max_file_candidates=1, max_file_candidates=0, plus DS04/DS05/DS08
    let ir_multi = make_doc_ir_with_files(&[
        ("other/noise_01.py", "f1", Some("Uses mirendol out of scope.")),
        ("other/noise_02.py", "f2", Some("Uses mirendol out of scope.")),
        ("src/target/m1.py", "f1", Some("Uses mirendol.")),
        ("src/target/m2.py", "f2", Some("Uses mirendol.")),
        ("src/target/m3.py", "f3", Some("Uses mirendol.")),
    ]);
    let mat_m = materialize_base(
        &ir_multi,
        CsrHeaderMetadata {
            generation_id: 15,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "ds-multi",
    );
    let r_raw = mat_m
        .owned
        .search_stored_docstrings(
            &["mirendol".to_string()],
            Some("src/target/"),
            &DocstringSearchLimits {
                max_raw_matches: 1,
                max_file_candidates: 10,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("raw limit");
    assert_eq!(r_raw.hits.len(), 1);
    assert_eq!(r_raw.raw_matches_observed, 1);
    assert_eq!(r_raw.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_raw.limit_hit, Some(DocstringLimitHit::MaxRawMatches));

    let r_fc = mat_m
        .owned
        .search_stored_docstrings(
            &["mirendol".to_string()],
            Some("src/target/"),
            &DocstringSearchLimits {
                max_raw_matches: 10,
                max_file_candidates: 1,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("file cand limit");
    assert_eq!(r_fc.hits.len(), 1);
    assert_eq!(r_fc.raw_matches_observed, 3);
    assert_eq!(r_fc.matching_files_observed, 3);
    assert_eq!(r_fc.truncated_file_candidates, 2);
    assert_eq!(r_fc.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_fc.limit_hit, Some(DocstringLimitHit::MaxFileCandidates));

    let r_zero_fc = mat_m
        .owned
        .search_stored_docstrings(
            &["mirendol".to_string()],
            None,
            &DocstringSearchLimits {
                max_file_candidates: 0,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("zero fc");
    assert_eq!(r_zero_fc.hits.len(), 0);
    assert_eq!(r_zero_fc.nodes_inspected, 0);
    assert_eq!(r_zero_fc.status, DocstringScanStatus::BudgetLimited);
    assert_eq!(r_zero_fc.limit_hit, Some(DocstringLimitHit::MaxFileCandidates));

    // DS04 + DS05 + DS08 parity across Owned & Mmap with deleted/shadowed base files
    let delta_shadow_ir = make_doc_ir_with_files(&[
        ("src/target/m4_dirty.py", "fd", Some("Uses mirendol dirty.")),
    ]);
    let shadowed = BTreeSet::from([
        "src/target/m2.py".to_string(),
        "src/target/m3.py".to_string(),
        "src/target/m4_dirty.py".to_string(),
    ]);
    let ov_owned = BasePlusDeltaView::from_owned_base(
        mat_m.owned,
        build_synthetic_owned_delta(&delta_shadow_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "cc".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("ov_owned");
    let ov_mmap = BasePlusDeltaView::from_mmap_base(
        mat_m.mmap,
        build_synthetic_owned_delta(&delta_shadow_ir),
        shadowed,
        BTreeSet::new(),
        "cc".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("ov_mmap");
    let ds05_lim = DocstringSearchLimits {
        max_raw_matches: 2,
        max_file_candidates: 2,
        ..DocstringSearchLimits::default()
    };
    let ro_ds = ov_owned
        .search_stored_docstrings(&["mirendol".to_string()], Some("src/target/"), &ds05_lim)
        .expect("ov_owned ds");
    let rm_ds = ov_mmap
        .search_stored_docstrings(&["mirendol".to_string()], Some("src/target/"), &ds05_lim)
        .expect("ov_mmap ds");
    assert_eq!(ro_ds.hits.len(), 2);
    assert_eq!(ro_ds.nodes_inspected, 4);
    assert_eq!(ro_ds.status, DocstringScanStatus::PossiblySaturated);
    assert_eq!(ro_ds.hits[0].partition, DocstringPartition::Base);
    assert_eq!(ro_ds.hits[0].rel_path, "src/target/m1.py");
    assert_eq!(ro_ds.hits[1].partition, DocstringPartition::Delta);
    assert_eq!(ro_ds.hits[1].rel_path, "src/target/m4_dirty.py");
    assert_eq!(ro_ds.hits.len(), rm_ds.hits.len());
    assert_eq!(ro_ds.status, rm_ds.status);
    assert_eq!(ro_ds.nodes_inspected, rm_ds.nodes_inspected);
    assert_eq!(ro_ds.hits[0].rel_path, rm_ds.hits[0].rel_path);
    assert_eq!(ro_ds.hits[1].rel_path, rm_ds.hits[1].rel_path);
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_rc01_partitioned_search_owned_mmap_deleted_and_scope_adapter_controls() {
    use priornoesis_graph::{compile_dirty_overlay, WorkspaceGraphBuilder};

    // L3-FIX-01 + L3-FIX-04 + L3-FIX-05 via real Python adapters (Owned + Mmap)
    let mut base_map = BTreeMap::new();
    for (p, s) in [
        ("src/alpha.py", "def dispatch_token():\n    return 1\n"),
        ("src/beta.py", "def route_token():\n    return 2\n"),
        ("src/gamma.py", "def parse_token():\n    return 3\n"),
        ("src/delta_b.py", "def verify_token():\n    return 4\n"),
        ("src/epsilon.py", "def emit_token():\n    return 5\n"),
        ("src/zeta.py", "def clean_token():\n    return 6\n"),
        ("vendor/noise_01.py", "def token_noise():\n    return token_noise()\n"),
        ("svc/deleted_auth.py", "def token_deleted():\n    return 9\n"),
    ] {
        base_map.insert(p.to_string(), s.as_bytes().to_vec());
    }
    let builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("build base");
    let mat = materialize_base(
        &builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 21,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "l3-py-part",
    );
    let budgets = OverlayBudgets::default();
    let dirty_cs = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Modified {
                rel_path: "src/alpha.py".to_string(),
                new_bytes: b"def dispatch_token():\n    return token_helper() + dispatch_token_fast()\ndef token_helper():\n    return 10\ndef dispatch_token_fast():\n    return 11\n".to_vec(),
            },
            DirtyFileChange::Deleted {
                rel_path: "svc/deleted_auth.py".to_string(),
            },
        ],
        &budgets,
    )
    .expect("dirty cs");
    let d_own = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("d_own");
    let d_mmap = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("d_mmap");
    let v_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        d_own,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_owned");
    let v_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        d_mmap,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_mmap");

    let q_scope = PartitionedSearchQuota {
        total_limit: 6,
        min_delta_quota: 4,
        min_base_quota: 2,
        per_partition_raw_limit: 16,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    };
    let ro = v_owned
        .search_terms_partitioned(&["token".to_string()], Some("src/"), &q_scope)
        .expect("ro");
    let rm = v_mmap
        .search_terms_partitioned(&["token".to_string()], Some("src/"), &q_scope)
        .expect("rm");
    assert_eq!(ro.delta_coverage.allocated_slots, 1);
    assert_eq!(ro.base_coverage.allocated_slots, 5);
    assert_eq!(ro.hits.len(), 6);
    assert_eq!(ro.hits[0].rel_path, "src/alpha.py");
    assert_eq!(ro.hits[0].partition, LexicalPartition::Delta);
    assert_eq!(ro.hits[0].partition_local_rank, 1);
    let base_paths: Vec<&str> = ro.hits[1..].iter().map(|h| h.rel_path.as_str()).collect();
    assert_eq!(
        base_paths,
        vec![
            "src/beta.py",
            "src/delta_b.py",
            "src/epsilon.py",
            "src/gamma.py",
            "src/zeta.py"
        ]
    );
    assert!(!ro.hits.iter().any(|h| h.rel_path == "svc/deleted_auth.py"));
    assert!(!ro.hits.iter().any(|h| h.rel_path.starts_with("vendor/")));
    assert_eq!(ro.hits.len(), rm.hits.len());
    for (a, b) in ro.hits.iter().zip(rm.hits.iter()) {
        assert_eq!(a.rel_path, b.rel_path);
        assert_eq!(a.partition, b.partition);
        assert_eq!(a.partition_local_rank, b.partition_local_rank);
        assert_eq!(a.score.to_bits(), b.score.to_bits());
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_ds_adapter_python_docstring_vs_body_comment_and_dirty_overlay() {
    use priornoesis_graph::{compile_dirty_overlay, WorkspaceGraphBuilder};

    let mut base_map = BTreeMap::new();
    base_map.insert(
        "src/gamma.py".to_string(),
        b"def rotate_keys(ring):\n    \"\"\"Applies the mirendol schedule to the ring.\"\"\"\n    return ring\n".to_vec(),
    );
    base_map.insert(
        "src/body_only.py".to_string(),
        b"def apply_schedule():\n    token = \"mirendol\"\n    return token\n".to_vec(),
    );
    base_map.insert(
        "src/comment_only.py".to_string(),
        b"# mirendol schedule rationale comment outside docstring\ndef helper():\n    return 1\n".to_vec(),
    );
    let builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("build py ds base");
    let mat = materialize_base(
        &builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 22,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "l3-py-ds",
    );

    // Clean DS01 + DS02
    for v in [&mat.owned as &dyn GraphIndexView, &mat.mmap as &dyn GraphIndexView] {
        let r = v
            .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
            .expect("clean ds");
        assert_eq!(r.status, DocstringScanStatus::CompleteScan);
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].rel_path, "src/gamma.py");
        assert_eq!(r.hits[0].matched_symbols[0].name, "rotate_keys");
        assert!(!r.hits.iter().any(|h| h.rel_path == "src/body_only.py"));
        assert!(!r.hits.iter().any(|h| h.rel_path == "src/comment_only.py"));
    }

    // Dirty DS03 overlay modifies src/gamma.py docstring mirendol -> veldrin
    let budgets = OverlayBudgets::default();
    let dirty_cs = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Modified {
            rel_path: "src/gamma.py".to_string(),
            new_bytes: b"def rotate_keys(ring):\n    \"\"\"Applies the veldrin schedule to the ring.\"\"\"\n    return ring\n".to_vec(),
        }],
        &budgets,
    )
    .expect("dirty cs");
    let d_own = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("d_own");
    let d_mmap = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("d_mmap");
    let v_owned = BasePlusDeltaView::from_owned_base(
        mat.owned,
        d_own,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_owned");
    let v_mmap = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        d_mmap,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_mmap");

    for v in [&v_owned as &dyn GraphIndexView, &v_mmap as &dyn GraphIndexView] {
        let old_r = v
            .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
            .expect("old term suppressed");
        assert_eq!(old_r.hits.len(), 0);
        let new_r = v
            .search_stored_docstrings(&["veldrin".to_string()], None, &DocstringSearchLimits::default())
            .expect("new term discovered");
        assert_eq!(new_r.hits.len(), 1);
        assert_eq!(new_r.hits[0].rel_path, "src/gamma.py");
        assert_eq!(new_r.hits[0].partition, DocstringPartition::Delta);
    }
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn l3_ds_adapter_tier1a_rust_ts_docstring_controls() {
    use priornoesis_graph::{compile_dirty_overlay, WorkspaceGraphBuilder};

    let mut base_map = BTreeMap::new();
    base_map.insert(
        "src/lib.rs".to_string(),
        b"/// Applies the mirendol quorum protocol.\npub fn apply_quorum() -> bool { true }\n".to_vec(),
    );
    base_map.insert(
        "src/index.ts".to_string(),
        b"/** Executes mirendol pipeline validation. */\nexport function validatePipeline(): boolean { return true; }\n".to_vec(),
    );
    let builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("build tier1a base");
    let mat = materialize_base(
        &builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 23,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "l3-t1a-ds",
    );
    let r_base = mat
        .owned
        .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
        .expect("tier1a clean ds");
    assert_eq!(r_base.hits.len(), 2);
    assert_eq!(r_base.hits[0].rel_path, "src/index.ts");
    assert_eq!(r_base.hits[1].rel_path, "src/lib.rs");

    let budgets = OverlayBudgets::default();
    let dirty_cs = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Modified {
            rel_path: "src/lib.rs".to_string(),
            new_bytes: b"/// Updated veldrin quorum protocol.\npub fn apply_quorum() -> bool { true }\n".to_vec(),
        }],
        &budgets,
    )
    .expect("dirty cs");
    let d_own = compile_dirty_overlay(&dirty_cs, &BTreeMap::new(), &budgets).expect("d_own");
    let v_ov = BasePlusDeltaView::from_mmap_base(
        mat.mmap,
        d_own,
        dirty_cs.shadowed_paths().clone(),
        BTreeSet::new(),
        dirty_cs.change_set_digest_hex().to_string(),
        2,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("v_ov");
    let r_ov_old = v_ov
        .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
        .expect("ov old");
    assert_eq!(r_ov_old.hits.len(), 1);
    assert_eq!(r_ov_old.hits[0].rel_path, "src/index.ts");
    assert_eq!(r_ov_old.hits[0].partition, DocstringPartition::Base);
    let r_ov_new = v_ov
        .search_stored_docstrings(&["veldrin".to_string()], None, &DocstringSearchLimits::default())
        .expect("ov new");
    assert_eq!(r_ov_new.hits.len(), 1);
    assert_eq!(r_ov_new.hits[0].rel_path, "src/lib.rs");
    assert_eq!(r_ov_new.hits[0].partition, DocstringPartition::Delta);
}

#[cfg(all(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
#[test]
fn l3_ds_adapter_all_features_unsupported_adapter_docstring_honesty() {
    use priornoesis_graph::WorkspaceGraphBuilder;

    let mut base_map = BTreeMap::new();
    base_map.insert(
        "src/ring.c".to_string(),
        b"/**\n * Applies the mirendol schedule in C.\n */\nvoid rotate_keys_c(void) {}\n".to_vec(),
    );
    base_map.insert(
        "scripts/ring.sh".to_string(),
        b"# Applies mirendol in bash\nrotate_keys_sh() { return 0; }\n".to_vec(),
    );
    base_map.insert(
        "src/Ring.java".to_string(),
        b"public class Ring {\n    /** Executes mirendol java path. */\n    public void run() {}\n}\n".to_vec(),
    );
    let builder =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&base_map, &BTreeMap::new())
            .expect("build all-features");
    let mat = materialize_base(
        &builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 24,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
        None,
        "",
        "l3-all-ds",
    );
    let r = mat
        .owned
        .search_stored_docstrings(&["mirendol".to_string()], None, &DocstringSearchLimits::default())
        .expect("all-features ds");
    assert!(!r.hits.iter().any(|h| h.rel_path == "src/ring.c"));
    assert!(!r.hits.iter().any(|h| h.rel_path == "scripts/ring.sh"));
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].rel_path, "src/Ring.java");
}

#[test]
fn l3_succ_cand02_docstring_pending_buffer_simultaneous_accounting_controls() {
    let hdr = CsrHeaderMetadata {
        generation_id: 25,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0u8; 16],
        built_at_unix: 1_700_000_000,
    };

    // A: Single file exact 233B hit charge exceeds limit=232
    let ir_single = make_doc_ir_with_files(&[(
        "src/alpha.py",
        "rotate_keys",
        Some("Uses mirendol token."),
    )]);
    let mat_a = materialize_base(&ir_single, hdr, None, "", "cand02-a");
    let q_mir = vec!["mirendol".to_string()];
    assert_eq!(
        mat_a.owned.search_stored_docstrings(
            &q_mir,
            None,
            &DocstringSearchLimits {
                max_intermediate_retained_bytes: 232,
                ..DocstringSearchLimits::default()
            }
        ),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_intermediate_retained_bytes",
            actual: 233,
            limit: 232,
        })
    );
    let ok_a = mat_a
        .owned
        .search_stored_docstrings(
            &q_mir,
            None,
            &DocstringSearchLimits {
                max_intermediate_retained_bytes: 233,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("exact 233 boundary");
    assert_eq!(ok_a.hits.len(), 1);
    assert_eq!(ok_a.estimated_returned_bytes, 233);

    // B & D: Existing heap (233B src/alpha.py) + pending worse second hit (233B src/gamma.py) = 466B
    let ir_worse = make_doc_ir_with_files(&[
        ("src/alpha.py", "rotate_keys", Some("Uses mirendol token.")),
        ("src/gamma.py", "rotate_keys", Some("Also uses mirendol token.")),
    ]);
    let mat_b = materialize_base(&ir_worse, hdr, None, "", "cand02-b");
    for view in [&mat_b.owned as &dyn GraphIndexView, &mat_b.mmap as &dyn GraphIndexView] {
        for bad_lim in [300usize, 465usize] {
            assert_eq!(
                view.search_stored_docstrings(
                    &q_mir,
                    None,
                    &DocstringSearchLimits {
                        max_file_candidates: 1,
                        max_intermediate_retained_bytes: bad_lim,
                        ..DocstringSearchLimits::default()
                    }
                ),
                Err(DocstringSearchError::BudgetExceeded {
                    resource: "max_intermediate_retained_bytes",
                    actual: 466,
                    limit: bad_lim,
                })
            );
        }
        let ok_b = view
            .search_stored_docstrings(
                &q_mir,
                None,
                &DocstringSearchLimits {
                    max_file_candidates: 1,
                    max_intermediate_retained_bytes: 466,
                    ..DocstringSearchLimits::default()
                },
            )
            .expect("exact 466 boundary");
        assert_eq!(ok_b.hits.len(), 1);
        assert_eq!(ok_b.hits[0].rel_path, "src/alpha.py");
        assert_eq!(ok_b.estimated_returned_bytes, 233);
        assert_eq!(ok_b.matching_files_observed, 2);
        assert_eq!(ok_b.truncated_file_candidates, 1);
    }

    // C & D: Existing heap (233B src/alpha.py, 1 term) + pending better replacement (255B src/gamma.py, 2 terms) = 488B
    let ir_replace = make_doc_ir_with_files(&[
        ("src/alpha.py", "rotate_keys", Some("Uses mirendol once.")),
        ("src/gamma.py", "rotate_keys", Some("Uses mirendol and quasar.")),
    ]);
    let mat_c = materialize_base(&ir_replace, hdr, None, "", "cand02-c");
    let q_both = vec!["mirendol".to_string(), "quasar".to_string()];
    for view in [&mat_c.owned as &dyn GraphIndexView, &mat_c.mmap as &dyn GraphIndexView] {
        for bad_lim in [300usize, 487usize] {
            assert_eq!(
                view.search_stored_docstrings(
                    &q_both,
                    None,
                    &DocstringSearchLimits {
                        max_file_candidates: 1,
                        max_intermediate_retained_bytes: bad_lim,
                        ..DocstringSearchLimits::default()
                    }
                ),
                Err(DocstringSearchError::BudgetExceeded {
                    resource: "max_intermediate_retained_bytes",
                    actual: 488,
                    limit: bad_lim,
                })
            );
        }
        let ok_c = view
            .search_stored_docstrings(
                &q_both,
                None,
                &DocstringSearchLimits {
                    max_file_candidates: 1,
                    max_intermediate_retained_bytes: 488,
                    ..DocstringSearchLimits::default()
                },
            )
            .expect("exact 488 replacement boundary");
        assert_eq!(ok_c.hits.len(), 1);
        assert_eq!(ok_c.hits[0].rel_path, "src/gamma.py");
        assert_eq!(ok_c.estimated_returned_bytes, 255);
        assert_eq!(ok_c.truncated_file_candidates, 1);
    }

    // E: Multiple matched symbols (fn_a, fn_b -> 87B each) + duplicate query terms -> 96 + 12 + 24 + 87 + 87 = 306B
    let ir_multi = {
        let mut ir = make_doc_ir_with_files(&[("src/alpha.py", "fn_a", Some("Uses mirendol in a."))]);
        let mut fn_b = make_ir_node(
            "src/alpha.py::fn_b#function",
            "src/alpha.py",
            "src.alpha",
            None,
            "fn_b",
            "function",
            11,
            20,
            NodeIdentityKind::Symbol,
            false,
            None,
        );
        fn_b.docstring = Some("Uses mirendol in b.".to_string());
        ir.nodes.insert("src/alpha.py::fn_b#function".to_string(), fn_b.into());
        ir
    };
    let mat_e = materialize_base(&ir_multi, hdr, None, "", "cand02-e");
    let q_dup = vec!["mirendol".to_string(), "MIRENDOL".to_string()];
    assert_eq!(
        mat_e.owned.search_stored_docstrings(
            &q_dup,
            None,
            &DocstringSearchLimits {
                max_intermediate_retained_bytes: 305,
                ..DocstringSearchLimits::default()
            }
        ),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_intermediate_retained_bytes",
            actual: 306,
            limit: 305,
        })
    );
    let ok_e = mat_e
        .owned
        .search_stored_docstrings(
            &q_dup,
            None,
            &DocstringSearchLimits {
                max_intermediate_retained_bytes: 306,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("exact 306 multi-sym");
    assert_eq!(ok_e.hits[0].matched_terms, vec!["mirendol"]);
    assert_eq!(ok_e.hits[0].matched_symbols.len(), 2);
    assert_eq!(ok_e.estimated_returned_bytes, 306);

    // F: max_matched_symbols_per_file == 0 -> 96 + 12 + 24 + 0 = 132B
    let ir_g = make_doc_ir_with_files(&[("src/gamma.py", "rotate_keys", Some("Uses mirendol."))]);
    let mat_f = materialize_base(&ir_g, hdr, None, "", "cand02-f");
    assert_eq!(
        mat_f.owned.search_stored_docstrings(
            &q_mir,
            None,
            &DocstringSearchLimits {
                max_matched_symbols_per_file: 0,
                max_intermediate_retained_bytes: 131,
                ..DocstringSearchLimits::default()
            }
        ),
        Err(DocstringSearchError::BudgetExceeded {
            resource: "max_intermediate_retained_bytes",
            actual: 132,
            limit: 131,
        })
    );
    let ok_f = mat_f
        .owned
        .search_stored_docstrings(
            &q_mir,
            None,
            &DocstringSearchLimits {
                max_matched_symbols_per_file: 0,
                max_intermediate_retained_bytes: 132,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("exact 132 zero-sym");
    assert!(ok_f.hits[0].matched_symbols.is_empty());
    assert_eq!(ok_f.estimated_returned_bytes, 132);

    // G & H: Unshadowed Base + Delta merged accounting (Shadowed base file incurs 0B; Delta 233B + unshadowed Base 233B = 466B)
    let ir_base = make_doc_ir_with_files(&[
        ("src/base1.py", "rotate_keys", Some("Uses mirendol in base.")),
        ("src/delta.py", "rotate_keys", Some("Shadowed base mirendol.")),
    ]);
    let mat_g = materialize_base(&ir_base, hdr, None, "", "cand02-g-base");
    let delta_only_shadow = build_doc_ir_with_empty_delta_for_shadow();
    let delta_hit_ir = make_doc_ir_with_files(&[(
        "src/delta.py",
        "rotate_keys",
        Some("Dirty delta mirendol."),
    )]);
    let shadowed = BTreeSet::from(["src/delta.py".to_string()]);
    let view_owned = BasePlusDeltaView::from_owned_base(
        mat_g.owned,
        build_synthetic_owned_delta(&delta_hit_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "01".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("owned b+d");
    let view_mmap = BasePlusDeltaView::from_mmap_base(
        mat_g.mmap,
        build_synthetic_owned_delta(&delta_hit_ir),
        shadowed.clone(),
        BTreeSet::new(),
        "01".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("mmap b+d");
    let _ = delta_only_shadow;

    for bdv in [&view_owned as &dyn GraphIndexView, &view_mmap as &dyn GraphIndexView] {
        assert_eq!(
            bdv.search_stored_docstrings(
                &q_mir,
                None,
                &DocstringSearchLimits {
                    max_file_candidates: 1,
                    max_intermediate_retained_bytes: 465,
                    ..DocstringSearchLimits::default()
                }
            ),
            Err(DocstringSearchError::BudgetExceeded {
                resource: "max_intermediate_retained_bytes",
                actual: 466,
                limit: 465,
            })
        );
        let ok_g = bdv
            .search_stored_docstrings(
                &q_mir,
                None,
                &DocstringSearchLimits {
                    max_file_candidates: 1,
                    max_intermediate_retained_bytes: 466,
                    ..DocstringSearchLimits::default()
                },
            )
            .expect("exact 466 merged");
        assert_eq!(ok_g.hits.len(), 1);
        assert_eq!(ok_g.hits[0].rel_path, "src/base1.py");
        assert_eq!(ok_g.hits[0].partition, DocstringPartition::Base);
        assert_eq!(ok_g.matching_files_observed, 2);
        assert_eq!(ok_g.truncated_file_candidates, 1);
    }

    // Shadowed base file alone (without matching delta content) consumes 0B pending bytes when replaced by non-matching delta
    let mat_shadow = materialize_base(&ir_base, hdr, None, "", "cand02-g-sh");
    let delta_non_match = make_doc_ir_with_files(&[("src/delta.py", "rotate_keys", Some("Unrelated text."))]);
    let view_sh = BasePlusDeltaView::from_owned_base(
        mat_shadow.owned,
        build_synthetic_owned_delta(&delta_non_match),
        shadowed,
        BTreeSet::new(),
        "02".repeat(16),
        1,
        RESOLUTION_PROFILE_ID_V1,
    )
    .expect("shadow view");
    let ok_sh = view_sh
        .search_stored_docstrings(
            &q_mir,
            None,
            &DocstringSearchLimits {
                max_file_candidates: 1,
                max_intermediate_retained_bytes: 233,
                ..DocstringSearchLimits::default()
            },
        )
        .expect("shadowed base excluded before pending charge");
    assert_eq!(ok_sh.hits.len(), 1);
    assert_eq!(ok_sh.hits[0].rel_path, "src/base1.py");
}

fn build_doc_ir_with_empty_delta_for_shadow() -> GraphIr {
    build_graph_ir(vec![], vec![], vec![])
}
