//! Phase 3-L4 Bounded 1-Hop Adjacency, Deduplication, Shadow Isolation, and C1 Controls.

use priornoesis_graph::{
    compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot,
    AggregateImpactBudgetState, BasePlusDeltaView, BoundedEdgeQueryBudgets, CapabilitySupport,
    CommunityAssignment, Confidence, CsrHeaderMetadata, EdgeDirection, EdgeProvenanceKind,
    FileCapability, FileId, FileIrSummary, FileUnresolvedItems, GraphEdgeRef, GraphIndexView,
    GraphIr, GraphNodeRef, GraphViewCapabilities, ImpactCompletenessStatus, IrEdge,
    IrIdentityStability, IrNode, IrResolutionCompleteness, MmapCsrView, NodeId,
    NodeIdentityKind, OrderingScope, OwnedCsrView, RelationKind, SearchHit, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference, UnresolvedItemsUnavailableReason,
    CURRENT_BUILDER_SEMANTICS_VER,
};
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use tempfile::TempDir;

fn python_cap(unresolved_references: u32, parse_status: &str) -> FileCapability {
    FileCapability {
        language: "python".to_string(),
        analysis_tier: 1,
        parse_status: parse_status.to_string(),
        symbol_resolution: "ast_v2_local".to_string(),
        call_graph: "python_ast_v2_cross_file".to_string(),
        unresolved_references,
    }
}

fn add_file(ir: &mut GraphIr, rel_path: &str, module_name: &str, unresolved: u32, parse_status: &str) {
    ir.files.insert(
        rel_path.to_string(),
        FileIrSummary {
            rel_path: rel_path.to_string(),
            module_name: module_name.to_string(),
            content_blake3: "0".repeat(64),
            body_fp: "b".to_string(),
            resolution_fp: "r".to_string(),
            resolution_completeness: if unresolved == 0 && parse_status == "ok" {
                IrResolutionCompleteness::Complete
            } else {
                IrResolutionCompleteness::ConservativeApproximate
            },
            has_wildcard_import: false,
            parse_error_count: u32::from(parse_status != "ok"),
            capability: python_cap(unresolved, parse_status),
        },
    );
    ir.nodes.insert(
        format!("{rel_path}::<module>#module"),
        IrNode {
            canonical_key: format!("{rel_path}::<module>#module"),
            file_path: rel_path.to_string(),
            module_name: module_name.to_string(),
            container: None,
            name: "<module>".to_string(),
            qualified_name: module_name.to_string(),
            kind: "module".to_string(),
            start_line: 1,
            end_line: 1,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: parse_status != "ok",
            ast_v2_fp: None,
            resolution_fp: "r".to_string(),
            docstring: None,
        }.into(),
    );
    for idx in 0..unresolved {
        ir.unresolved_references.insert(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: None,
            line: idx + 1,
            kind: UnresolvedRefKind::Call,
            raw_target: format!("dyn_call_{idx}"),
            reason: UnresolvedRefReason::DynamicCallee,
        }.into());
    }
}

fn add_fn_node(
    ir: &mut GraphIr,
    rel_path: &str,
    module_name: &str,
    fn_name: &str,
    start_line: u32,
    end_line: u32,
) -> String {
    let ck = format!("{rel_path}::{fn_name}#function");
    ir.nodes.insert(
        ck.clone(),
        IrNode {
            canonical_key: ck.clone(),
            file_path: rel_path.to_string(),
            module_name: module_name.to_string(),
            container: None,
            name: fn_name.to_string(),
            qualified_name: format!("{module_name}.{fn_name}"),
            kind: "function".to_string(),
            start_line,
            end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".to_string(),
            docstring: None,
        }.into(),
    );
    ck
}

fn add_edge(
    ir: &mut GraphIr,
    src_ck: &str,
    dst_ck: &str,
    relation: RelationKind,
    confidence: Confidence,
    source_line: u32,
) {
    let prov_kind = match (relation, confidence) {
        (RelationKind::Calls, Confidence::Extracted) => EdgeProvenanceKind::LexicalDirectCall,
        (RelationKind::Calls, Confidence::Inferred) => EdgeProvenanceKind::LocalCallableAlias,
        (_, Confidence::Extracted) => EdgeProvenanceKind::LexicalSymbolReference,
        (_, Confidence::Inferred) => EdgeProvenanceKind::ReExportChainImport,
    };
    let site_file = src_ck.split_once("::").map(|(f, _)| f).unwrap_or("src/a.py");
    ir.edges.insert(IrEdge::new(
        src_ck,
        dst_ck,
        relation,
        prov_kind,
        site_file,
        source_line,
        Vec::new(),
    ).into());
}

fn csr_meta(generation_id: u64) -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0u8; 16],
        built_at_unix: 1_796_000_000,
    }
}

fn compile_owned(ir: &GraphIr, generation_id: u64) -> OwnedCsrView {
    let snap = compile_graph_ir_to_csr(ir, csr_meta(generation_id)).expect("compile");
    let (bytes, _) = serialize_framed_snapshot(&snap).expect("serialize");
    OwnedCsrView::from_bytes(&bytes).expect("owned view")
}

struct MmapTemp {
    _tmp: TempDir,
    view: MmapCsrView,
}

fn compile_mmap(ir: &GraphIr, generation_id: u64) -> MmapTemp {
    let snap = compile_graph_ir_to_csr(ir, csr_meta(generation_id)).expect("compile");
    let (bytes, hdr) = serialize_framed_snapshot(&snap).expect("serialize");
    let tmp = TempDir::new().expect("tempdir");
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt_l4_adj").expect("layout");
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
        git_head_oid_hex: String::new(),
        dirty_sig_hex: hex::encode(hdr.dirty_sig),
        built_at_unix: hdr.built_at_unix,
        file_count: snap.files.len() as u32,
        node_count: snap.nodes.len() as u32,
        edge_count: snap.out_edges.len() as u32,
        ast_coverage_bps: hdr.ast_coverage_bps,
    };
    let view = unsafe { MmapCsrView::open_for_manifest(&layout, &manifest) }.expect("mmap view");
    MmapTemp { _tmp: tmp, view }
}

#[test]
fn l4_adj_01_clean_1hop_dedup_multi_site_and_order() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "src.a", 0, "ok");
    add_file(&mut ir, "src/b.py", "src.b", 0, "ok");
    add_file(&mut ir, "src/c.py", "src.c", 0, "ok");

    let alpha = add_fn_node(&mut ir, "src/a.py", "src.a", "alpha", 1, 12);
    let beta = add_fn_node(&mut ir, "src/b.py", "src.b", "beta", 1, 8);
    let gamma = add_fn_node(&mut ir, "src/c.py", "src.c", "gamma", 1, 9);
    let zeta = add_fn_node(&mut ir, "src/c.py", "src.c", "zeta", 11, 15);

    add_edge(&mut ir, &alpha, &beta, RelationKind::Calls, Confidence::Extracted, 4);
    add_edge(&mut ir, &alpha, &beta, RelationKind::Calls, Confidence::Extracted, 9);
    add_edge(&mut ir, &alpha, &zeta, RelationKind::References, Confidence::Inferred, 10);
    add_edge(&mut ir, &gamma, &alpha, RelationKind::Calls, Confidence::Inferred, 5);

    let view = compile_owned(&ir, 10);
    let seed = view.lookup_symbol(&alpha).unwrap();
    let mut agg = AggregateImpactBudgetState::new(64);
    let budgets = BoundedEdgeQueryBudgets {
        max_edges_returned: 32,
        max_raw_edge_records_inspected: 512,
    };

    let out = view.edges_bounded(seed.id, EdgeDirection::Outgoing, &budgets, &mut agg);
    assert_eq!(out.capability_support, CapabilitySupport::Supported);
    assert_eq!(out.raw_records_inspected, 3);
    assert_eq!(out.unique_edges_observed_before_limit, 2);
    assert!(!out.truncated_by_raw_budget);
    assert!(!out.truncated_by_edge_limit);
    assert_eq!(out.ordering_scope, OrderingScope::CompleteObservedOrder);
    assert_eq!(
        out.completeness_status,
        ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView
    );
    assert_eq!(out.edges.len(), 2);
    assert_eq!(
        view.node_by_id(out.edges[0].dst).unwrap().canonical_key,
        beta
    );
    assert_eq!(out.edges[0].relation, RelationKind::Calls);
    assert_eq!(out.edges[0].confidence, Confidence::Extracted);
    assert_eq!(out.edges[0].source_line, 4);
    assert_eq!(out.edges[0].site_count, 2);
    assert_eq!(
        view.node_by_id(out.edges[1].dst).unwrap().canonical_key,
        zeta
    );
    assert_eq!(out.edges[1].relation, RelationKind::References);
    assert_eq!(out.edges[1].confidence, Confidence::Inferred);

    let inc = view.edges_bounded(seed.id, EdgeDirection::Incoming, &budgets, &mut agg);
    assert_eq!(inc.raw_records_inspected, 1);
    assert_eq!(inc.edges.len(), 1);
    assert_eq!(
        view.node_by_id(inc.edges[0].src).unwrap().canonical_key,
        gamma
    );
    assert_eq!(agg.total_raw_edge_records_inspected, 4);
}

#[test]
fn l4_adj_02_raw_inspection_budget_counts_filtered_and_duplicates() {
    let mut base_ir = GraphIr::default();
    add_file(&mut base_ir, "src/hub.py", "src.hub", 0, "ok");
    add_file(&mut base_ir, "src/sh.py", "src.sh", 0, "ok");
    add_file(&mut base_ir, "src/ok.py", "src.ok", 0, "ok");
    let hub = add_fn_node(&mut base_ir, "src/hub.py", "src.hub", "hub_fn", 1, 20);
    let sh1 = add_fn_node(&mut base_ir, "src/sh.py", "src.sh", "sh_fn", 1, 5);
    let ok1 = add_fn_node(&mut base_ir, "src/ok.py", "src.ok", "ok_fn", 1, 5);

    // 4 shadowed edges + 3 duplicate ok edges + 1 more shadowed edge = 8 raw records
    for line in 1..=4 {
        add_edge(&mut base_ir, &hub, &sh1, RelationKind::Calls, Confidence::Extracted, line);
    }
    for line in 5..=7 {
        add_edge(&mut base_ir, &hub, &ok1, RelationKind::Calls, Confidence::Extracted, line);
    }
    add_edge(&mut base_ir, &hub, &sh1, RelationKind::References, Confidence::Inferred, 8);

    let base_view = compile_owned(&base_ir, 1);
    let mut delta_ir = GraphIr::default();
    add_file(&mut delta_ir, "src/sh.py", "src.sh", 0, "ok");
    let _ = add_fn_node(&mut delta_ir, "src/sh.py", "src.sh", "replacement", 1, 3);
    let delta_view = compile_owned(&delta_ir, 0);

    let mut shadowed = BTreeSet::new();
    shadowed.insert("src/sh.py".to_string());
    let composed = BasePlusDeltaView::from_owned_base(
        base_view,
        delta_view,
        shadowed,
        BTreeSet::new(),
        "deadbeef".to_string(),
        1,
        1,
    )
    .unwrap();

    let hub_id = composed.lookup_symbol(&hub).unwrap().id;
    let mut agg = AggregateImpactBudgetState::new(64);
    let res = composed.edges_bounded(
        hub_id,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets {
            max_edges_returned: 32,
            max_raw_edge_records_inspected: 6,
        },
        &mut agg,
    );
    // Counted 6 raw records including shadowed records AND duplicates!
    // Target node order in CSR places `src/ok.py` (3 records) before `src/sh.py` (remaining 3 inspected of 5).
    assert_eq!(res.raw_records_inspected, 6);
    assert_eq!(agg.total_raw_edge_records_inspected, 6);
    assert_eq!(res.shadowed_records_filtered, 3);
    assert!(res.truncated_by_raw_budget);
    assert_eq!(res.ordering_scope, OrderingScope::BoundedObservedSubsetOnly);
    assert_eq!(
        res.completeness_status,
        ImpactCompletenessStatus::PartialDirtyAndBudgetLimited
    );
    assert_eq!(res.edges.len(), 1);
    assert_eq!(res.edges[0].site_count, 3);
}

struct UnsupportedMinimalView;

impl GraphIndexView for UnsupportedMinimalView {
    fn generation_id(&self) -> &str {
        "ext-1"
    }
    fn source_revision(&self) -> Option<&str> {
        None
    }
    fn node_count(&self) -> usize {
        0
    }
    fn edge_count(&self) -> usize {
        0
    }
    fn lookup_symbol(&self, _canonical_key: &str) -> Option<GraphNodeRef> {
        None
    }
    fn symbols_in_file(&self, _rel_path: &str) -> Vec<GraphNodeRef> {
        Vec::new()
    }
    fn incoming_edges(&self, _node: NodeId) -> Vec<GraphEdgeRef> {
        Vec::new()
    }
    fn outgoing_edges(&self, _node: NodeId) -> Vec<GraphEdgeRef> {
        Vec::new()
    }
    fn search_terms(&self, _terms: &[String], _limit: usize) -> Vec<SearchHit> {
        Vec::new()
    }
    fn file_capability(&self, _rel_path: &str) -> Option<FileCapability> {
        None
    }
    fn capabilities(&self) -> GraphViewCapabilities {
        GraphViewCapabilities {
            node_by_id: CapabilitySupport::Unsupported,
            file_enumeration: CapabilitySupport::Unsupported,
            short_name_lookup: CapabilitySupport::Unsupported,
            prefix_lookup: CapabilitySupport::Unsupported,
            ast_fp_prefilter: CapabilitySupport::Unsupported,
            unresolved_items: CapabilitySupport::Unsupported,
            communities: CapabilitySupport::Unsupported,
            source_revision: CapabilitySupport::Unsupported,
        }
    }
    fn file_count(&self) -> usize {
        0
    }
    fn file_path(&self, _file_id: FileId) -> Option<String> {
        None
    }
    fn files(&self) -> Vec<String> {
        Vec::new()
    }
    fn files_with_prefix(&self, _prefix: &str, _limit: usize) -> Vec<String> {
        Vec::new()
    }
    fn node_by_id(&self, _node: NodeId) -> Option<GraphNodeRef> {
        None
    }
    fn lookup_symbols_by_name(&self, _name: &str, _limit: usize) -> Vec<GraphNodeRef> {
        Vec::new()
    }
    fn lookup_symbols_by_prefix(&self, _prefix: &str, _limit: usize) -> Vec<GraphNodeRef> {
        Vec::new()
    }
}

#[test]
fn l4_adj_03_zero_budget_and_unsupported_external_default_fail_closed() {
    let mut agg = AggregateImpactBudgetState::new(64);
    let ext: &dyn GraphIndexView = &UnsupportedMinimalView;
    assert_eq!(ext.bounded_adjacency_capability(), CapabilitySupport::Unsupported);
    let ext_edges = ext.edges_bounded(
        NodeId(0),
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets::default(),
        &mut agg,
    );
    assert_eq!(ext_edges.capability_support, CapabilitySupport::Unsupported);
    assert_eq!(ext_edges.completeness_status, ImpactCompletenessStatus::UnsupportedByView);
    let ext_syms = ext.symbols_in_file_bounded("src/a.py", 10);
    assert_eq!(ext_syms.capability_support, CapabilitySupport::Unsupported);

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "src.a", 0, "ok");
    let f1 = add_fn_node(&mut ir, "src/a.py", "src.a", "f1", 1, 5);
    let f2 = add_fn_node(&mut ir, "src/a.py", "src.a", "f2", 6, 10);
    add_edge(&mut ir, &f1, &f2, RelationKind::Calls, Confidence::Extracted, 2);
    let view = compile_owned(&ir, 1);
    let id1 = view.lookup_symbol(&f1).unwrap().id;

    let zero_edges = view.edges_bounded(
        id1,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets {
            max_edges_returned: 0,
            max_raw_edge_records_inspected: 16,
        },
        &mut agg,
    );
    assert!(zero_edges.edges.is_empty());
    assert!(zero_edges.truncated_by_edge_limit);
    assert_eq!(zero_edges.completeness_status, ImpactCompletenessStatus::BudgetLimitedEnumeration);

    let zero_raw = view.edges_bounded(
        id1,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets {
            max_edges_returned: 10,
            max_raw_edge_records_inspected: 0,
        },
        &mut agg,
    );
    assert!(zero_raw.edges.is_empty());
    assert!(zero_raw.truncated_by_raw_budget);
    assert_eq!(zero_raw.completeness_status, ImpactCompletenessStatus::BudgetLimitedEnumeration);
}

#[test]
fn l4_adj_04_dirty_overlay_shadow_tombstone_isolation_and_partial_flag() {
    let mut base_ir = GraphIr::default();
    add_file(&mut base_ir, "src/stale.py", "src.stale", 0, "ok");
    add_file(&mut base_ir, "src/helper.py", "src.helper", 0, "ok");
    add_file(&mut base_ir, "src/live.py", "src.live", 0, "ok");
    add_file(&mut base_ir, "src/dead.py", "src.dead", 0, "ok");

    let old_fn = add_fn_node(&mut base_ir, "src/stale.py", "src.stale", "old_fn", 1, 5);
    let h = add_fn_node(&mut base_ir, "src/helper.py", "src.helper", "h", 1, 5);
    let entry = add_fn_node(&mut base_ir, "src/live.py", "src.live", "entry", 1, 5);
    let dead_fn = add_fn_node(&mut base_ir, "src/dead.py", "src.dead", "deleted_fn", 1, 5);
    add_edge(&mut base_ir, &old_fn, &h, RelationKind::Calls, Confidence::Extracted, 3);
    add_edge(&mut base_ir, &entry, &dead_fn, RelationKind::Calls, Confidence::Extracted, 4);

    let base_view = compile_owned(&base_ir, 10);
    let mut delta_ir = GraphIr::default();
    add_file(&mut delta_ir, "src/stale.py", "src.stale", 0, "ok");
    let new_fn = add_fn_node(&mut delta_ir, "src/stale.py", "src.stale", "new_fn", 1, 3);
    let delta_view = compile_owned(&delta_ir, 0);

    let shadowed: BTreeSet<String> = ["src/stale.py".to_string(), "src/dead.py".to_string()]
        .into_iter()
        .collect();
    let composed = BasePlusDeltaView::from_owned_base(
        base_view,
        delta_view,
        shadowed,
        BTreeSet::new(),
        "digest".to_string(),
        1,
        1,
    )
    .unwrap();

    assert!(composed.lookup_symbol(&old_fn).is_none());
    assert!(composed.lookup_symbol(&dead_fn).is_none());
    let entry_node = composed.lookup_symbol(&entry).unwrap();
    let new_node = composed.lookup_symbol(&new_fn).unwrap();

    let mut agg = AggregateImpactBudgetState::new(64);
    let e_res = composed.edges_bounded(
        entry_node.id,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets::default(),
        &mut agg,
    );
    assert!(e_res.edges.is_empty());
    assert_eq!(e_res.shadowed_records_filtered, 1);
    assert_eq!(e_res.completeness_status, ImpactCompletenessStatus::PartialDirtyTopology);

    let n_res = composed.edges_bounded(
        new_node.id,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets::default(),
        &mut agg,
    );
    assert!(n_res.edges.is_empty());
    assert_eq!(n_res.completeness_status, ImpactCompletenessStatus::PartialDirtyTopology);
}

#[test]
fn l4_adj_05_historical_base_separation_generation_bound_no_community() {
    let mut base_ir = GraphIr::default();
    add_file(&mut base_ir, "src/stale.py", "src.stale", 0, "ok");
    add_file(&mut base_ir, "src/helper.py", "src.helper", 0, "ok");
    let old_fn = add_fn_node(&mut base_ir, "src/stale.py", "src.stale", "old_fn", 1, 5);
    let h = add_fn_node(&mut base_ir, "src/helper.py", "src.helper", "h", 1, 5);
    add_edge(&mut base_ir, &old_fn, &h, RelationKind::Calls, Confidence::Extracted, 3);

    let mut file_communities = BTreeMap::new();
    file_communities.insert("src/stale.py".to_string(), 1);
    file_communities.insert("src/helper.py".to_string(), 1);
    let mut node_communities = BTreeMap::new();
    let mut canonical_node_keys = Vec::new();
    let mut node_communities_vec = Vec::new();
    for ck in base_ir.nodes.keys() {
        node_communities.insert(ck.clone(), 1);
        canonical_node_keys.push(ck.clone());
        node_communities_vec.push(1);
    }
    let comm = CommunityAssignment {
        community_count: 1,
        community_names: vec!["core".to_string()],
        node_communities,
        file_communities,
        node_communities_vec,
        canonical_node_keys,
    };
    let snap = compile_graph_ir_to_csr_with_communities(&base_ir, csr_meta(10), Some(&comm)).unwrap();
    let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    let base_view = OwnedCsrView::from_bytes(&bytes).unwrap();

    let mut delta_ir = GraphIr::default();
    add_file(&mut delta_ir, "src/stale.py", "src.stale", 0, "ok");
    let new_fn = add_fn_node(&mut delta_ir, "src/stale.py", "src.stale", "new_fn", 1, 3);
    let delta_view = compile_owned(&delta_ir, 0);

    let shadowed: BTreeSet<String> = ["src/stale.py".to_string()].into_iter().collect();
    let composed = BasePlusDeltaView::from_owned_base(
        base_view,
        delta_view,
        shadowed,
        BTreeSet::new(),
        "digest2".to_string(),
        1,
        1,
    )
    .unwrap();

    // Masked communities on dirty overlay
    assert!(composed.community_names().is_empty());
    assert_eq!(composed.capabilities().communities, CapabilitySupport::Unsupported);
    assert!(composed.lookup_symbol(&old_fn).is_none());

    // Isolated base_view retains historical old_fn separately from composed new_fn
    let base = composed.base_view();
    assert_eq!(base.generation_id(), "gen-000010");
    assert!(base.lookup_symbol(&new_fn).is_none());
    let old_node = base.lookup_symbol(&old_fn).unwrap();
    let mut agg = AggregateImpactBudgetState::new(64);
    let hist = base.edges_bounded(
        old_node.id,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets::default(),
        &mut agg,
    );
    assert_eq!(hist.edges.len(), 1);
    assert_eq!(base.node_by_id(hist.edges[0].dst).unwrap().canonical_key, h);
}

#[test]
fn l4_adj_06_symbols_in_file_bounded_deterministic_truncation() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/many.py", "src.many", 0, "ok");
    for i in (0..10).rev() {
        add_fn_node(&mut ir, "src/many.py", "src.many", &format!("fn_{i:02}"), i + 2, i + 3);
    }
    let view = compile_owned(&ir, 1);
    let r1 = view.symbols_in_file_bounded("src/many.py", 4);
    let r2 = view.symbols_in_file_bounded("src/many.py", 4);
    assert_eq!(r1, r2);
    assert_eq!(r1.capability_support, CapabilitySupport::Supported);
    assert!(r1.truncated);
    assert_eq!(r1.total_symbols_in_file, Some(11)); // <module> + 10 functions
    assert_eq!(r1.symbols.len(), 4);
}

#[test]
fn l4_adj_07_c1_unresolved_known_zero_vs_nonzero_vs_unavailable() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/clean.py", "src.clean", 0, "ok");
    add_file(&mut ir, "src/partial.py", "src.partial", 3, "partial_error");
    let view = compile_owned(&ir, 1);

    assert_eq!(
        view.unresolved_items_in_file("src/clean.py"),
        FileUnresolvedItems::Unavailable {
            known_count: Some(0),
            reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat { format_version: 2 },
        }
    );
    assert_eq!(
        view.unresolved_items_in_file("src/partial.py"),
        FileUnresolvedItems::Unavailable {
            known_count: Some(3),
            reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat { format_version: 2 },
        }
    );
    assert_eq!(
        view.unresolved_items_in_file("src/missing.py"),
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::FileNotIndexed,
        }
    );
}

#[test]
fn l4_adj_08_c1_incoming_external_unresolved_caveat_without_full_scan() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/clean_target.py", "src.clean_target", 0, "ok");
    add_file(&mut ir, "src/dynamic_caller.py", "src.dynamic_caller", 2, "ok");
    let target = add_fn_node(&mut ir, "src/clean_target.py", "src.clean_target", "target", 1, 5);
    let view = compile_owned(&ir, 1);
    let tnode = view.lookup_symbol(&target).unwrap();

    let mut agg = AggregateImpactBudgetState::new(64);
    let inc = view.edges_bounded(
        tnode.id,
        EdgeDirection::Incoming,
        &BoundedEdgeQueryBudgets::default(),
        &mut agg,
    );
    assert!(inc.edges.is_empty());
    assert_eq!(
        view.unresolved_items_in_file("src/clean_target.py"),
        FileUnresolvedItems::Unavailable {
            known_count: Some(0),
            reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat { format_version: 2 },
        }
    );
    // Notice incoming edges query inspected 0 records and never had to scan all corpus files for unresolved callers.
    assert_eq!(inc.raw_records_inspected, 0);
}

#[test]
fn l4_adj_09_mmap_vs_owned_vs_overlay_bounded_parity() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "src.a", 0, "ok");
    add_file(&mut ir, "src/b.py", "src.b", 0, "ok");
    let a = add_fn_node(&mut ir, "src/a.py", "src.a", "a_fn", 1, 10);
    let b = add_fn_node(&mut ir, "src/b.py", "src.b", "b_fn", 1, 10);
    add_edge(&mut ir, &a, &b, RelationKind::Calls, Confidence::Extracted, 3);
    add_edge(&mut ir, &a, &b, RelationKind::Calls, Confidence::Extracted, 7);

    let owned = compile_owned(&ir, 5);
    let mmap_t = compile_mmap(&ir, 5);
    let delta = compile_owned(&GraphIr::default(), 0);
    let mmap_for_overlay = compile_mmap(&ir, 5);
    let overlay = BasePlusDeltaView::from_mmap_base(
        mmap_for_overlay.view,
        delta,
        BTreeSet::new(),
        BTreeSet::new(),
        String::new(),
        1,
        1,
    )
    .unwrap();

    let a_owned = owned.lookup_symbol(&a).unwrap().id;
    let a_mmap = mmap_t.view.lookup_symbol(&a).unwrap().id;
    let a_ov = overlay.lookup_symbol(&a).unwrap().id;

    let mut agg1 = AggregateImpactBudgetState::new(64);
    let mut agg2 = AggregateImpactBudgetState::new(64);
    let mut agg3 = AggregateImpactBudgetState::new(64);
    let r_owned = owned.edges_bounded(a_owned, EdgeDirection::Outgoing, &BoundedEdgeQueryBudgets::default(), &mut agg1);
    let r_mmap = mmap_t.view.edges_bounded(a_mmap, EdgeDirection::Outgoing, &BoundedEdgeQueryBudgets::default(), &mut agg2);
    let r_ov = overlay.edges_bounded(a_ov, EdgeDirection::Outgoing, &BoundedEdgeQueryBudgets::default(), &mut agg3);

    assert_eq!(r_owned.edges.len(), 1);
    assert_eq!(r_mmap.edges.len(), 1);
    assert_eq!(r_ov.edges.len(), 1);
    assert_eq!(r_owned.raw_records_inspected, r_mmap.raw_records_inspected);
    assert_eq!(r_owned.raw_records_inspected, r_ov.raw_records_inspected);
    assert_eq!(r_owned.completeness_status, r_mmap.completeness_status);
    assert_eq!(r_owned.completeness_status, r_ov.completeness_status);
    assert_eq!(
        overlay.node_by_id(r_ov.edges[0].dst).unwrap().canonical_key,
        b
    );
}

#[test]
fn l4_adj_10_completeness_precedence_simultaneous_partial_and_truncated() {
    let mut base_ir = GraphIr::default();
    add_file(&mut base_ir, "src/hub.py", "src.hub", 0, "ok");
    add_file(&mut base_ir, "src/dirty.py", "src.dirty", 0, "ok");
    let hub = add_fn_node(&mut base_ir, "src/hub.py", "src.hub", "hub", 1, 20);
    for i in 0..5 {
        let tgt = add_fn_node(&mut base_ir, "src/dirty.py", "src.dirty", &format!("t_{i}"), i * 2 + 1, i * 2 + 2);
        let _ = tgt;
    }
    for i in 0..4 {
        let tgt = add_fn_node(&mut base_ir, "src/hub.py", "src.hub", &format!("h_{i}"), i * 2 + 21, i * 2 + 22);
        add_edge(&mut base_ir, &hub, &tgt, RelationKind::Calls, Confidence::Extracted, i + 2);
    }

    let base = compile_owned(&base_ir, 1);
    let mut delta_ir = GraphIr::default();
    add_file(&mut delta_ir, "src/dirty.py", "src.dirty", 0, "ok");
    let delta = compile_owned(&delta_ir, 0);
    let shadowed: BTreeSet<String> = ["src/dirty.py".to_string()].into_iter().collect();
    let composed = BasePlusDeltaView::from_owned_base(
        base,
        delta,
        shadowed,
        BTreeSet::new(),
        "dig".to_string(),
        1,
        1,
    )
    .unwrap();

    let hub_id = composed.lookup_symbol(&hub).unwrap().id;
    let mut agg = AggregateImpactBudgetState::new(64);
    let res = composed.edges_bounded(
        hub_id,
        EdgeDirection::Outgoing,
        &BoundedEdgeQueryBudgets {
            max_edges_returned: 2,
            max_raw_edge_records_inspected: 64,
        },
        &mut agg,
    );
    assert!(res.truncated_by_edge_limit);
    assert_eq!(res.edges.len(), 2);
    assert_eq!(
        res.completeness_status,
        ImpactCompletenessStatus::PartialDirtyAndBudgetLimited
    );
}
