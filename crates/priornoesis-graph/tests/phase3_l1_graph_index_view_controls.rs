//! Phase 3-L1 independent GraphIndexView verification controls (Option C1).
//!
//! Exercises both `OwnedCsrView` (`from_bytes` + `open_latest`) and `MmapCsrView`
//! (`open_latest`), plus dynamic `&dyn GraphIndexView` dispatch, across all frozen
//! feature configurations (`--no-default-features` through `--all-features`).

use priornoesis_graph::{
    compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CapabilitySupport,
    CommunityAssignment, Confidence, CsrHeaderMetadata, EdgeProvenanceKind, FileCapability,
    FileId, FileIrSummary, FileUnresolvedItems, GraphEdgeRef, GraphIndexView, GraphIr,
    GraphNodeRef, GraphViewCapabilities, IrEdge, IrIdentityStability, IrNode,
    IrResolutionCompleteness, MmapCsrView, NodeAstFp, NodeIdentityKind, OwnedCsrView,
    RelationKind, SearchHit, UnresolvedItemsUnavailableReason, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference, CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER,
    JEVIDX_FORMAT_VERSION,
};
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
use priornoesis_symbol::NodeId;
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

struct MaterializedViews {
    _tmp: TempDir,
    owned_bytes: OwnedCsrView,
    owned_disk: OwnedCsrView,
    mmap: MmapCsrView,
}

fn materialize_views(
    ir: &GraphIr,
    meta: CsrHeaderMetadata,
    communities: Option<&CommunityAssignment>,
    git_head_oid_hex: &str,
    worktree_tag: &str,
) -> MaterializedViews {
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
        format_version: JEVIDX_FORMAT_VERSION,
        abi_flags: CURRENT_ABI_FLAGS,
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

    let owned_bytes = OwnedCsrView::from_bytes(&bytes).expect("OwnedCsrView::from_bytes");
    let owned_disk = OwnedCsrView::open_latest(&layout).expect("OwnedCsrView::open_latest");
    // SAFETY: The temporary snapshot file is chmod 0o400 and remains immutable for `mmap`'s lifetime.
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.expect("MmapCsrView::open_latest");

    MaterializedViews {
        _tmp: tmp,
        owned_bytes,
        owned_disk,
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

fn cap_rust() -> FileCapability {
    FileCapability {
        language: "rust".to_string(),
        analysis_tier: 1,
        parse_status: "ok".to_string(),
        symbol_resolution: "ast_v2_local".to_string(),
        call_graph: "rust_ast_v2_cross_file".to_string(),
        unresolved_references: 0,
    }
}

fn cap_ts() -> FileCapability {
    FileCapability {
        language: "typescript".to_string(),
        analysis_tier: 1,
        parse_status: "ok".to_string(),
        symbol_resolution: "ast_v2_local".to_string(),
        call_graph: "typescript_ast_v2_cross_file".to_string(),
        unresolved_references: 0,
    }
}

fn cap_unknown() -> FileCapability {
    FileCapability {
        language: "unknown".to_string(),
        analysis_tier: 3,
        parse_status: "ok".to_string(),
        symbol_resolution: "unavailable".to_string(),
        call_graph: "unavailable".to_string(),
        unresolved_references: 0,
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

fn fx_l1_main_specs() -> (Vec<FileIrSummary>, Vec<IrNode>, Vec<UnresolvedReference>, Vec<IrEdge>) {
    let files = vec![
        make_summary("a.py", "a", 0, cap_py("ok", 0)),
        make_summary("a/b.py", "a.b", 0, cap_py("ok", 0)),
        make_summary("café/lib.rs", "café.lib", 0, cap_rust()),
        make_summary("notes.txt", "notes", 0, cap_unknown()),
        make_summary("src/err.py", "src.err", 1, cap_py("partial_error", 2)),
        make_summary("src/sub/z.ts", "src.sub.z", 0, cap_ts()),
    ];

    let nodes = vec![
        // File 0: a.py -> NodeId(0..3)
        make_ir_node("a.py::<module>#module", "a.py", "a", None, "<module>", "module", 1, 30, NodeIdentityKind::Module, false, None),
        make_ir_node("a.py::Box.parse_zebra#method", "a.py", "a", Some("Box"), "parse_zebra", "method", 12, 20, NodeIdentityKind::Symbol, false, Some("ast-v2:python:1:1:0123456789abcdef1122334455667788")),
        make_ir_node("a.py::run#function", "a.py", "a", None, "run", "function", 2, 10, NodeIdentityKind::Symbol, false, Some("ast-v2:python:1:1:fedcba98765432100011223344556677")),
        // File 1: a/b.py -> NodeId(3..8)
        make_ir_node("a/b.py::<module>#module", "a/b.py", "a.b", None, "<module>", "module", 1, 25, NodeIdentityKind::Module, false, None),
        make_ir_node("a/b.py::Run#class", "a/b.py", "a.b", None, "Run", "class", 2, 8, NodeIdentityKind::Symbol, false, None),
        make_ir_node("a/b.py::parse_mid#function", "a/b.py", "a.b", None, "parse_mid", "function", 10, 14, NodeIdentityKind::Symbol, false, Some("ast-v2:python:1:1:2233445566778899aabbccddeeff0011")),
        make_ir_node("a/b.py::run#function#1111aaaa", "a/b.py", "a.b", None, "run", "function", 16, 19, NodeIdentityKind::Symbol, false, None),
        make_ir_node("a/b.py::run#function#2222bbbb", "a/b.py", "a.b", None, "run", "function", 20, 24, NodeIdentityKind::Symbol, false, None),
        // File 2: café/lib.rs -> NodeId(8..13)
        make_ir_node("café/lib.rs::<module>#module", "café/lib.rs", "café.lib", None, "<module>", "module", 1, 20, NodeIdentityKind::Module, false, None),
        make_ir_node("café/lib.rs::Café#struct", "café/lib.rs", "café.lib", None, "Café", "struct", 2, 5, NodeIdentityKind::Symbol, false, None),
        make_ir_node("café/lib.rs::café#function", "café/lib.rs", "café.lib", None, "café", "function", 6, 9, NodeIdentityKind::Symbol, false, Some("ast-v2:rust:1:1:33445566778899aabbccddeeff001122")),
        make_ir_node("café/lib.rs::café_api#function", "café/lib.rs", "café.lib", None, "café_api", "function", 10, 14, NodeIdentityKind::Symbol, false, None),
        make_ir_node("café/lib.rs::parse#function", "café/lib.rs", "café.lib", None, "parse", "function", 15, 19, NodeIdentityKind::Symbol, false, None),
        // File 3: notes.txt -> 0 nodes
        // File 4: src/err.py -> NodeId(13..19)
        make_ir_node("src/err.py::<module>#module", "src/err.py", "src.err", None, "<module>", "module", 1, 40, NodeIdentityKind::Module, false, None),
        make_ir_node("src/err.py::broken_with_fp#function", "src/err.py", "src.err", None, "broken_with_fp", "function", 2, 6, NodeIdentityKind::Symbol, true, Some("ast-v2:python:1:1:aaaaaaaaaaaaaaaa1111111111111111")),
        make_ir_node("src/err.py::malformed_fp#function", "src/err.py", "src.err", None, "malformed_fp", "function", 8, 12, NodeIdentityKind::Symbol, false, Some("sha1:deadbeef00112233")),
        make_ir_node("src/err.py::none_fp#function", "src/err.py", "src.err", None, "none_fp", "function", 14, 18, NodeIdentityKind::Symbol, false, None),
        make_ir_node("src/err.py::parse_beta#function", "src/err.py", "src.err", None, "parse_beta", "function", 20, 25, NodeIdentityKind::Symbol, false, Some("ast-v2:python:1:1:112233445566778899aabbccddeeff00")),
        make_ir_node("src/err.py::zero_prefix_fp#function", "src/err.py", "src.err", None, "zero_prefix_fp", "function", 27, 32, NodeIdentityKind::Symbol, false, Some("ast-v2:python:1:1:0000000000000000123456789abcdef0")),
        // File 5: src/sub/z.ts -> NodeId(19..23)
        make_ir_node("src/sub/z.ts::<module>#module", "src/sub/z.ts", "src.sub.z", None, "<module>", "module", 1, 20, NodeIdentityKind::Module, false, None),
        make_ir_node("src/sub/z.ts::parse#function", "src/sub/z.ts", "src.sub.z", None, "parse", "function", 2, 6, NodeIdentityKind::Symbol, false, None),
        make_ir_node("src/sub/z.ts::parse_alpha#function", "src/sub/z.ts", "src.sub.z", None, "parse_alpha", "function", 8, 12, NodeIdentityKind::Symbol, false, None),
        make_ir_node("src/sub/z.ts::run#function", "src/sub/z.ts", "src.sub.z", None, "run", "function", 14, 19, NodeIdentityKind::Symbol, false, None),
    ];

    let unres = vec![
        UnresolvedReference {
            file: "src/err.py".to_string(),
            enclosing_symbol: None,
            line: 3,
            kind: UnresolvedRefKind::Import,
            raw_target: "missing_ext".to_string(),
            reason: UnresolvedRefReason::ExternalOrMissingModule,
        },
        UnresolvedReference {
            file: "src/err.py".to_string(),
            enclosing_symbol: Some("src/err.py::broken_with_fp#function".to_string()),
            line: 5,
            kind: UnresolvedRefKind::Call,
            raw_target: "dyn_fn()".to_string(),
            reason: UnresolvedRefReason::DynamicCallee,
        },
    ];

    let edges = vec![
        IrEdge::new(
            "a.py::run#function",
            "a/b.py::parse_mid#function",
            RelationKind::Calls,
            EdgeProvenanceKind::LexicalDirectCall,
            "a.py",
            4,
            vec!["parse_mid()".to_string()],
        ),
        IrEdge::new(
            "a.py::run#function",
            "a/b.py::parse_mid#function",
            RelationKind::Calls,
            EdgeProvenanceKind::LexicalDirectCall,
            "a.py",
            7,
            vec!["parse_mid()".to_string()],
        ),
        IrEdge::new(
            "a.py::<module>#module",
            "a/b.py::<module>#module",
            RelationKind::ImportsFrom,
            EdgeProvenanceKind::ExplicitImportModule,
            "a.py",
            1,
            vec!["import a.b".to_string()],
        ),
    ];

    (files, nodes, unres, edges)
}

fn fx_l1_main_ir(reversed: bool) -> GraphIr {
    let (mut files, mut nodes, mut unres, mut edges) = fx_l1_main_specs();
    if reversed {
        files.reverse();
        nodes.reverse();
        unres.reverse();
        edges.reverse();
    }
    let mut ir = GraphIr::default();
    for f in files {
        ir.files.insert(f.rel_path.clone(), f);
    }
    for n in nodes {
        ir.nodes.insert(n.canonical_key.clone(), n.into());
    }
    for u in unres {
        ir.unresolved_references.insert(u.into());
    }
    for e in edges {
        ir.edges.insert(e.into());
    }
    ir.dependencies
        .forward_deps
        .entry("a.py".to_string())
        .or_default()
        .insert("a/b.py".to_string());
    ir.dependencies.rebuild_from_forward();
    ir
}

fn fx_l1_main_meta() -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0x11u8; 16],
        built_at_unix: 1_764_096_000,
    }
}

fn fx_l1_comm_ir_and_ca() -> (GraphIr, CommunityAssignment, CsrHeaderMetadata, String) {
    let mut ir = GraphIr::default();
    for (rel, m, sym) in [
        ("mod_a.py", "mod_a", "alpha"),
        ("mod_b.py", "mod_b", "beta"),
    ] {
        ir.files
            .insert(rel.to_string(), make_summary(rel, m, 0, cap_py("ok", 0)));
        let mk = format!("{rel}::<module>#module");
        ir.nodes.insert(
            mk.clone(),
            make_ir_node(
                &mk,
                rel,
                m,
                None,
                "<module>",
                "module",
                1,
                10,
                NodeIdentityKind::Module,
                false,
                None,
            ).into(),
        );
        let sk = format!("{rel}::{sym}#function");
        ir.nodes.insert(
            sk.clone(),
            make_ir_node(
                &sk,
                rel,
                m,
                None,
                sym,
                "function",
                2,
                8,
                NodeIdentityKind::Symbol,
                false,
                Some("ast-v2:python:1:1:102030405060708090a0b0c0d0e0f000"),
            ).into(),
        );
    }

    let mut node_communities = BTreeMap::new();
    node_communities.insert("mod_a.py::<module>#module".to_string(), 1);
    node_communities.insert("mod_a.py::alpha#function".to_string(), 1);
    node_communities.insert("mod_b.py::<module>#module".to_string(), 2);
    node_communities.insert("mod_b.py::beta#function".to_string(), 2);

    let mut file_communities = BTreeMap::new();
    file_communities.insert("mod_a.py".to_string(), 1);
    file_communities.insert("mod_b.py".to_string(), 2);

    let ca = CommunityAssignment {
        community_count: 2,
        community_names: vec!["comm_alpha".to_string(), "comm_beta".to_string()],
        node_communities,
        file_communities,
        node_communities_vec: vec![1, 1, 2, 2],
        canonical_node_keys: vec![
            "mod_a.py::<module>#module".to_string(),
            "mod_a.py::alpha#function".to_string(),
            "mod_b.py::<module>#module".to_string(),
            "mod_b.py::beta#function".to_string(),
        ],
    };

    let mut head = [0u8; 32];
    head[..20].copy_from_slice(&[0xabu8; 20]);
    let meta = CsrHeaderMetadata {
        generation_id: 2,
        git_oid_len: 20,
        git_head_oid: head,
        dirty_sig: [0x22u8; 16],
        built_at_unix: 1_764_096_100,
    };
    let head_hex = "ab".repeat(20);
    (ir, ca, meta, head_hex)
}

fn as_views(mv: &MaterializedViews) -> [&dyn GraphIndexView; 3] {
    [&mv.owned_bytes, &mv.owned_disk, &mv.mmap]
}

fn expected_node(
    id: u32,
    file_id: u32,
    ck: &str,
    name: &str,
    kind: &str,
    start_line: u32,
    end_line: u32,
) -> GraphNodeRef {
    GraphNodeRef {
        id: NodeId(id),
        file_id: FileId(file_id),
        canonical_key: ck.to_string(),
        name: name.to_string(),
        kind: kind.to_string(),
        start_line,
        end_line,
    }
}

fn assert_all_23_methods_equal(a: &dyn GraphIndexView, b: &dyn GraphIndexView) {
    assert_eq!(a.generation_id(), b.generation_id());
    assert_eq!(a.source_revision(), b.source_revision());
    assert_eq!(a.capabilities(), b.capabilities());
    assert_eq!(a.file_count(), b.file_count());
    assert_eq!(a.node_count(), b.node_count());
    assert_eq!(a.edge_count(), b.edge_count());
    assert_eq!(a.community_names(), b.community_names());

    let files = a.files();
    assert_eq!(files, b.files());
    for (fid, fpath) in files.iter().enumerate() {
        assert_eq!(a.file_path(FileId(fid as u32)), b.file_path(FileId(fid as u32)));
        assert_eq!(a.symbols_in_file(fpath), b.symbols_in_file(fpath));
        assert_eq!(a.file_capability(fpath), b.file_capability(fpath));
        assert_eq!(a.file_community_id(fpath), b.file_community_id(fpath));
        assert_eq!(
            a.unresolved_items_in_file(fpath),
            b.unresolved_items_in_file(fpath)
        );
    }
    assert_eq!(a.file_path(FileId(files.len() as u32)), b.file_path(FileId(files.len() as u32)));
    assert_eq!(a.file_capability("missing.py"), b.file_capability("missing.py"));
    assert_eq!(a.file_community_id("missing.py"), b.file_community_id("missing.py"));
    assert_eq!(
        a.unresolved_items_in_file("missing.py"),
        b.unresolved_items_in_file("missing.py")
    );

    for pfx in ["", "a", "src/", "./src/", "café/", "zzz"] {
        assert_eq!(a.files_with_prefix(pfx, 2), b.files_with_prefix(pfx, 2));
        assert_eq!(
            a.files_with_prefix(pfx, usize::MAX),
            b.files_with_prefix(pfx, usize::MAX)
        );
        assert_eq!(a.files_with_prefix(pfx, 0), b.files_with_prefix(pfx, 0));
    }

    for nid in 0..=(a.node_count() as u32) {
        let node_id = NodeId(nid);
        let na = a.node_by_id(node_id);
        let nb = b.node_by_id(node_id);
        assert_eq!(na, nb);
        if let Some(ref nr) = na {
            assert_eq!(a.lookup_symbol(&nr.canonical_key), b.lookup_symbol(&nr.canonical_key));
        }
        assert_eq!(a.incoming_edges(node_id), b.incoming_edges(node_id));
        assert_eq!(a.outgoing_edges(node_id), b.outgoing_edges(node_id));
        assert_eq!(a.node_community_id(node_id), b.node_community_id(node_id));
        assert_eq!(a.node_ast_fp(node_id), b.node_ast_fp(node_id));
    }

    for name in ["", "<module>", "run", "Run", "café", "missing"] {
        assert_eq!(
            a.lookup_symbols_by_name(name, 0),
            b.lookup_symbols_by_name(name, 0)
        );
        assert_eq!(
            a.lookup_symbols_by_name(name, 2),
            b.lookup_symbols_by_name(name, 2)
        );
        assert_eq!(
            a.lookup_symbols_by_name(name, usize::MAX),
            b.lookup_symbols_by_name(name, usize::MAX)
        );
    }

    for pfx in ["", "<", "parse", "café", "Café", "zz"] {
        assert_eq!(
            a.lookup_symbols_by_prefix(pfx, 0),
            b.lookup_symbols_by_prefix(pfx, 0)
        );
        assert_eq!(
            a.lookup_symbols_by_prefix(pfx, 3),
            b.lookup_symbols_by_prefix(pfx, 3)
        );
        assert_eq!(
            a.lookup_symbols_by_prefix(pfx, usize::MAX),
            b.lookup_symbols_by_prefix(pfx, usize::MAX)
        );
    }

    for term in ["zebra", "parse", "run", "nonexistent"] {
        let ha = a.search_terms(&[term.to_string()], 10);
        let hb = b.search_terms(&[term.to_string()], 10);
        assert_eq!(ha.len(), hb.len());
        for (xa, xb) in ha.iter().zip(hb.iter()) {
            assert_eq!(xa.node_id, xb.node_id);
            assert_eq!(xa.score.to_bits(), xb.score.to_bits());
        }
    }
}

#[test]
fn l1_c01_file_enumeration_and_prefix_controls() {
    let mv = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c01");
    let expected_files = vec![
        "a.py".to_string(),
        "a/b.py".to_string(),
        "café/lib.rs".to_string(),
        "notes.txt".to_string(),
        "src/err.py".to_string(),
        "src/sub/z.ts".to_string(),
    ];

    for view in as_views(&mv) {
        assert_eq!(view.file_count(), 6);
        assert_eq!(view.files(), expected_files);
        for (idx, exp) in expected_files.iter().enumerate() {
            assert_eq!(view.file_path(FileId(idx as u32)).as_deref(), Some(exp.as_str()));
        }
        assert_eq!(view.file_path(FileId(6)), None);
        assert_eq!(view.file_path(FileId(u32::MAX)), None);

        // Literal prefix matching (exact bytewise, no path rewriting)
        assert_eq!(
            view.files_with_prefix("src/", 10),
            vec!["src/err.py".to_string(), "src/sub/z.ts".to_string()]
        );
        assert_eq!(view.files_with_prefix("src/", 1), vec!["src/err.py".to_string()]);
        assert_eq!(view.files_with_prefix("src/", 0), Vec::<String>::new());
        assert_eq!(view.files_with_prefix("./src/", 10), Vec::<String>::new());
        assert_eq!(view.files_with_prefix("SRC/", 10), Vec::<String>::new());
        assert_eq!(view.files_with_prefix("café/", 10), vec!["café/lib.rs".to_string()]);
        assert_eq!(view.files_with_prefix("a.py", 10), vec!["a.py".to_string()]);
        assert_eq!(
            view.files_with_prefix("", 2),
            vec!["a.py".to_string(), "a/b.py".to_string()]
        );
        assert_eq!(view.files_with_prefix("", usize::MAX), expected_files);
        assert_eq!(view.files_with_prefix("zzz/", 10), Vec::<String>::new());

        // File-scoped symbol retrieval preserved (including empty symbols file vs missing path)
        assert_eq!(view.symbols_in_file("notes.txt"), Vec::new());
        assert_eq!(view.symbols_in_file("missing.py"), Vec::new());
        assert_eq!(
            view.symbols_in_file("a.py"),
            vec![
                expected_node(0, 0, "a.py::<module>#module", "<module>", "module", 1, 30),
                expected_node(1, 0, "a.py::Box.parse_zebra#method", "parse_zebra", "method", 12, 20),
                expected_node(2, 0, "a.py::run#function", "run", "function", 2, 10),
            ]
        );
    }
}

#[test]
fn l1_c02_node_id_lookup_and_existing_query_controls() {
    let mv = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c02");
    for view in as_views(&mv) {
        assert_eq!(view.generation_id(), "gen-000001");
        assert_eq!(view.source_revision(), None);
        assert_eq!(view.node_count(), 23);
        assert_eq!(view.edge_count(), 3);

        // Literal NodeId -> GraphNodeRef & FileId -> file_path checks
        let n1 = expected_node(1, 0, "a.py::Box.parse_zebra#method", "parse_zebra", "method", 12, 20);
        let n5 = expected_node(5, 1, "a/b.py::parse_mid#function", "parse_mid", "function", 10, 14);
        let n10 = expected_node(10, 2, "café/lib.rs::café#function", "café", "function", 6, 9);
        let n19 = expected_node(19, 5, "src/sub/z.ts::<module>#module", "<module>", "module", 1, 20);
        assert_eq!(view.node_by_id(NodeId(1)), Some(n1.clone()));
        assert_eq!(view.node_by_id(NodeId(5)), Some(n5.clone()));
        assert_eq!(view.node_by_id(NodeId(10)), Some(n10.clone()));
        assert_eq!(view.node_by_id(NodeId(19)), Some(n19.clone()));
        assert_eq!(view.file_path(n10.file_id).as_deref(), Some("café/lib.rs"));
        assert_eq!(view.node_by_id(NodeId(23)), None);
        assert_eq!(view.node_by_id(NodeId(u32::MAX)), None);

        // Preserved lookup_symbol, file_capability, incoming/outgoing edges
        assert_eq!(view.lookup_symbol("a.py::Box.parse_zebra#method"), Some(n1));
        assert_eq!(view.lookup_symbol("absent.py::x#function"), None);
        assert_eq!(view.file_capability("src/err.py"), Some(cap_py("partial_error", 2)));
        assert_eq!(view.file_capability("notes.txt"), Some(cap_unknown()));
        assert_eq!(view.file_capability("absent.py"), None);

        assert_eq!(
            view.outgoing_edges(NodeId(2)),
            vec![
                GraphEdgeRef {
                    src: NodeId(2),
                    dst: NodeId(5),
                    relation: RelationKind::Calls,
                    confidence: Confidence::Extracted,
                },
                GraphEdgeRef {
                    src: NodeId(2),
                    dst: NodeId(5),
                    relation: RelationKind::Calls,
                    confidence: Confidence::Extracted,
                },
            ]
        );
        assert_eq!(
            view.incoming_edges(NodeId(5)),
            vec![
                GraphEdgeRef {
                    src: NodeId(2),
                    dst: NodeId(5),
                    relation: RelationKind::Calls,
                    confidence: Confidence::Extracted,
                },
                GraphEdgeRef {
                    src: NodeId(2),
                    dst: NodeId(5),
                    relation: RelationKind::Calls,
                    confidence: Confidence::Extracted,
                },
            ]
        );
        assert_eq!(
            view.outgoing_edges(NodeId(0)),
            vec![GraphEdgeRef {
                src: NodeId(0),
                dst: NodeId(3),
                relation: RelationKind::ImportsFrom,
                confidence: Confidence::Extracted,
            }]
        );
        assert!(view.incoming_edges(NodeId(u32::MAX)).is_empty());

        // Independent BM25/IDF search_terms checks with exact IEEE-754 to_bits()
        let zebra_hits = view.search_terms(&["zebra".to_string()], 5);
        assert_eq!(zebra_hits.len(), 1);
        assert_eq!(zebra_hits[0].node_id, NodeId(0));
        assert_eq!(zebra_hits[0].score.to_bits(), 0x3fd32863);
        assert_eq!(
            view.node_by_id(zebra_hits[0].node_id).unwrap().canonical_key,
            "a.py::<module>#module"
        );

        let parse_hits = view.search_terms(&["parse".to_string()], 5);
        let expected_parse: [(u32, u32); 5] = [
            (19, 0x3dff82c8),
            (0, 0x3dd40a7c),
            (3, 0x3dc8296b),
            (8, 0x3db3f8b8),
            (13, 0x3d851067),
        ];
        assert_eq!(parse_hits.len(), expected_parse.len());
        for (hit, &(exp_nid, exp_bits)) in parse_hits.iter().zip(expected_parse.iter()) {
            assert_eq!(hit.node_id, NodeId(exp_nid));
            assert_eq!(hit.score.to_bits(), exp_bits);
        }
    }

    // Also confirm compact edge source_line preservation on both inherent methods (E03 / OD-L1-EDGE-LINE)
    for out_edges in [
        mv.owned_bytes.outgoing_compact_edges(NodeId(2)),
        mv.owned_disk.outgoing_compact_edges(NodeId(2)),
        mv.mmap.outgoing_compact_edges(NodeId(2)),
    ] {
        assert_eq!(out_edges.len(), 2);
        assert_eq!(out_edges[0].target_node, 5);
        assert_eq!(out_edges[0].source_line, 4);
        assert_eq!(out_edges[1].target_node, 5);
        assert_eq!(out_edges[1].source_line, 7);
    }
}

#[test]
fn l1_c03_short_name_duplicates_overloads_case_utf8_controls() {
    let mv = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c03");
    let exp_all_run = vec![
        expected_node(2, 0, "a.py::run#function", "run", "function", 2, 10),
        expected_node(6, 1, "a/b.py::run#function#1111aaaa", "run", "function", 16, 19),
        expected_node(7, 1, "a/b.py::run#function#2222bbbb", "run", "function", 20, 24),
        expected_node(22, 5, "src/sub/z.ts::run#function", "run", "function", 14, 19),
    ];

    for view in as_views(&mv) {
        assert_eq!(view.lookup_symbols_by_name("run", 10), exp_all_run);
        assert_eq!(view.lookup_symbols_by_name("run", usize::MAX), exp_all_run);
        assert_eq!(view.lookup_symbols_by_name("run", 2), exp_all_run[..2].to_vec());
        assert_eq!(
            view.lookup_symbols_by_name("Run", 10),
            vec![expected_node(4, 1, "a/b.py::Run#class", "Run", "class", 2, 8)]
        );
        assert_eq!(
            view.lookup_symbols_by_name("café", 10),
            vec![expected_node(10, 2, "café/lib.rs::café#function", "café", "function", 6, 9)]
        );
        assert_eq!(
            view.lookup_symbols_by_name("Café", 10),
            vec![expected_node(9, 2, "café/lib.rs::Café#struct", "Café", "struct", 2, 5)]
        );
        assert_eq!(view.lookup_symbols_by_name("<module>", 10), Vec::new());
        assert_eq!(view.lookup_symbols_by_name("", 10), Vec::new());
        assert_eq!(view.lookup_symbols_by_name("run", 0), Vec::new());
        assert_eq!(view.lookup_symbols_by_name("no_such_symbol", 10), Vec::new());
    }
}

#[test]
fn l1_c04_prefix_order_late_better_matches_and_bounds_controls() {
    let mv = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c04");
    // Exact order differs strictly from NodeId order [1, 5, 12, 17, 20, 21]:
    // sorted by (name ASC, file_rel_path ASC, canonical_key ASC) => [12, 20, 21, 17, 5, 1].
    // With limit=3, late-scanned NodeId(20) "parse" and NodeId(21) "parse_alpha" must displace
    // earlier-scanned NodeId(1) "parse_zebra", NodeId(5) "parse_mid", and NodeId(17) "parse_beta".
    let exp_parse_all = vec![
        expected_node(12, 2, "café/lib.rs::parse#function", "parse", "function", 15, 19),
        expected_node(20, 5, "src/sub/z.ts::parse#function", "parse", "function", 2, 6),
        expected_node(21, 5, "src/sub/z.ts::parse_alpha#function", "parse_alpha", "function", 8, 12),
        expected_node(17, 4, "src/err.py::parse_beta#function", "parse_beta", "function", 20, 25),
        expected_node(5, 1, "a/b.py::parse_mid#function", "parse_mid", "function", 10, 14),
        expected_node(1, 0, "a.py::Box.parse_zebra#method", "parse_zebra", "method", 12, 20),
    ];

    for view in as_views(&mv) {
        assert_eq!(view.lookup_symbols_by_prefix("parse", 10), exp_parse_all);
        assert_eq!(view.lookup_symbols_by_prefix("parse", usize::MAX), exp_parse_all);
        assert_eq!(
            view.lookup_symbols_by_prefix("parse", 3),
            exp_parse_all[..3].to_vec()
        );
        assert_eq!(
            view.lookup_symbols_by_prefix("parse", 1),
            exp_parse_all[..1].to_vec()
        );
        assert_eq!(
            view.lookup_symbols_by_prefix("café", 10),
            vec![
                expected_node(10, 2, "café/lib.rs::café#function", "café", "function", 6, 9),
                expected_node(11, 2, "café/lib.rs::café_api#function", "café_api", "function", 10, 14),
            ]
        );
        assert_eq!(
            view.lookup_symbols_by_prefix("Café", 10),
            vec![expected_node(9, 2, "café/lib.rs::Café#struct", "Café", "struct", 2, 5)]
        );
        assert_eq!(view.lookup_symbols_by_prefix("<", 10), Vec::new());
        assert_eq!(view.lookup_symbols_by_prefix("", 10), Vec::new());
        assert_eq!(view.lookup_symbols_by_prefix("parse", 0), Vec::new());
        assert_eq!(view.lookup_symbols_by_prefix("PARSE", 10), Vec::new());
        assert_eq!(view.lookup_symbols_by_prefix("zz", 10), Vec::new());
    }
}

#[test]
fn l1_c05_ast_fp_provenance_and_suppression_controls() {
    let mv = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c05");
    for view in as_views(&mv) {
        assert_eq!(view.node_ast_fp(NodeId(0)), NodeAstFp::NotApplicableModuleNode);
        assert_eq!(view.node_ast_fp(NodeId(3)), NodeAstFp::NotApplicableModuleNode);
        assert_eq!(view.node_ast_fp(NodeId(13)), NodeAstFp::NotApplicableModuleNode);
        assert_eq!(
            view.node_ast_fp(NodeId(1)),
            NodeAstFp::Prefix64PreFilterOnly {
                prefix: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
            }
        );
        assert_eq!(
            view.node_ast_fp(NodeId(2)),
            NodeAstFp::Prefix64PreFilterOnly {
                prefix: [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]
            }
        );
        assert_eq!(
            view.node_ast_fp(NodeId(5)),
            NodeAstFp::Prefix64PreFilterOnly {
                prefix: [0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]
            }
        );
        assert_eq!(
            view.node_ast_fp(NodeId(10)),
            NodeAstFp::Prefix64PreFilterOnly {
                prefix: [0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa]
            }
        );
        assert_eq!(
            view.node_ast_fp(NodeId(17)),
            NodeAstFp::Prefix64PreFilterOnly {
                prefix: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
            }
        );
        // parse error with valid ast_v2_fp string MUST be suppressed
        assert_eq!(view.node_ast_fp(NodeId(14)), NodeAstFp::AbsentOrSuppressed);
        // malformed non-ast-v2 fingerprint string suppressed
        assert_eq!(view.node_ast_fp(NodeId(15)), NodeAstFp::AbsentOrSuppressed);
        // None fingerprint
        assert_eq!(view.node_ast_fp(NodeId(16)), NodeAstFp::AbsentOrSuppressed);
        // Zero-prefix 64 bits yields AbsentOrSuppressed in JEVIDX v2 (all-zero sentinel)
        assert_eq!(view.node_ast_fp(NodeId(18)), NodeAstFp::AbsentOrSuppressed);
        // Out of bounds
        assert_eq!(view.node_ast_fp(NodeId(23)), NodeAstFp::NodeNotFound);
        assert_eq!(view.node_ast_fp(NodeId(u32::MAX)), NodeAstFp::NodeNotFound);
    }
}

#[test]
fn l1_c06_unresolved_items_capability_honesty_controls() {
    let mv = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c06");
    for view in as_views(&mv) {
        // Count == 0 MUST NOT return Available { items: [] } on JEVIDX v2 (E05).
        assert_eq!(
            view.unresolved_items_in_file("a.py"),
            FileUnresolvedItems::Unavailable {
                known_count: Some(0),
                reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat {
                    format_version: 2,
                },
            }
        );
        assert_eq!(
            view.unresolved_items_in_file("notes.txt"),
            FileUnresolvedItems::Unavailable {
                known_count: Some(0),
                reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat {
                    format_version: 2,
                },
            }
        );
        assert_eq!(
            view.unresolved_items_in_file("src/err.py"),
            FileUnresolvedItems::Unavailable {
                known_count: Some(2),
                reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat {
                    format_version: 2,
                },
            }
        );
        assert_eq!(
            view.unresolved_items_in_file("missing.py"),
            FileUnresolvedItems::Unavailable {
                known_count: None,
                reason: UnresolvedItemsUnavailableReason::FileNotIndexed,
            }
        );
    }
}

#[test]
fn l1_c07_capabilities_and_legacy_community_semantics_controls() {
    // 1. Snapshot without communities or source_revision
    let mv_no_comm = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c07_nocomm");
    let exp_caps_no_comm = GraphViewCapabilities {
        node_by_id: CapabilitySupport::Supported,
        file_enumeration: CapabilitySupport::Supported,
        short_name_lookup: CapabilitySupport::Supported,
        prefix_lookup: CapabilitySupport::Supported,
        ast_fp_prefilter: CapabilitySupport::Supported,
        unresolved_items: CapabilitySupport::Unsupported,
        communities: CapabilitySupport::Unsupported,
        source_revision: CapabilitySupport::Unsupported,
    };
    for view in as_views(&mv_no_comm) {
        assert_eq!(view.capabilities(), exp_caps_no_comm);
        assert_eq!(view.community_names(), Vec::<String>::new());
        // Legacy CSR behavior preserved (Some(0) for valid node/file, None for missing) without contradicting Unsupported capability (E06).
        assert_eq!(view.node_community_id(NodeId(0)), Some(0));
        assert_eq!(view.node_community_id(NodeId(23)), None);
        assert_eq!(view.file_community_id("a.py"), Some(0));
        assert_eq!(view.file_community_id("missing.py"), None);
        assert_eq!(view.source_revision(), None);
    }

    // 2. Snapshot with explicit communities and 20-byte git HEAD OID
    let (comm_ir, ca, comm_meta, head_hex) = fx_l1_comm_ir_and_ca();
    let mv_comm = materialize_views(&comm_ir, comm_meta, Some(&ca), &head_hex, "c07_comm");
    let exp_caps_comm = GraphViewCapabilities {
        node_by_id: CapabilitySupport::Supported,
        file_enumeration: CapabilitySupport::Supported,
        short_name_lookup: CapabilitySupport::Supported,
        prefix_lookup: CapabilitySupport::Supported,
        ast_fp_prefilter: CapabilitySupport::Supported,
        unresolved_items: CapabilitySupport::Unsupported,
        communities: CapabilitySupport::Supported,
        source_revision: CapabilitySupport::Supported,
    };
    for view in as_views(&mv_comm) {
        assert_eq!(view.capabilities(), exp_caps_comm);
        assert_eq!(view.source_revision(), Some(head_hex.as_str()));
        assert_eq!(
            view.community_names(),
            vec!["comm_alpha".to_string(), "comm_beta".to_string()]
        );
        assert_eq!(view.node_community_id(NodeId(0)), Some(1));
        assert_eq!(view.node_community_id(NodeId(1)), Some(1));
        assert_eq!(view.node_community_id(NodeId(2)), Some(2));
        assert_eq!(view.node_community_id(NodeId(3)), Some(2));
        assert_eq!(view.file_community_id("mod_a.py"), Some(1));
        assert_eq!(view.file_community_id("mod_b.py"), Some(2));
        assert_eq!(view.node_ast_fp(NodeId(1)), NodeAstFp::Prefix64PreFilterOnly { prefix: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80] });
    }
}

#[test]
fn l1_c08_input_order_determinism_controls() {
    let mv_fwd = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c08_fwd");
    let mv_rev = materialize_views(&fx_l1_main_ir(true), fx_l1_main_meta(), None, "", "c08_rev");
    assert_all_23_methods_equal(&mv_fwd.owned_bytes, &mv_rev.owned_bytes);
    assert_all_23_methods_equal(&mv_fwd.mmap, &mv_rev.mmap);
}

#[test]
fn l1_c09_owned_mmap_and_dyn_dispatch_23_method_parity_controls() {
    let mv_main = materialize_views(&fx_l1_main_ir(false), fx_l1_main_meta(), None, "", "c09_main");
    let d_bytes: &dyn GraphIndexView = &mv_main.owned_bytes;
    let d_disk: &dyn GraphIndexView = &mv_main.owned_disk;
    let d_mmap: &dyn GraphIndexView = &mv_main.mmap;
    assert_all_23_methods_equal(d_bytes, d_disk);
    assert_all_23_methods_equal(d_disk, d_mmap);

    let (comm_ir, ca, comm_meta, head_hex) = fx_l1_comm_ir_and_ca();
    let mv_comm = materialize_views(&comm_ir, comm_meta, Some(&ca), &head_hex, "c09_comm");
    assert_all_23_methods_equal(&mv_comm.owned_bytes, &mv_comm.owned_disk);
    assert_all_23_methods_equal(&mv_comm.owned_disk, &mv_comm.mmap);
}

struct StubMinimalView;

impl GraphIndexView for StubMinimalView {
    fn generation_id(&self) -> &str {
        "stub-0"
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
fn l1_c10_type_safety_defaults_and_empty_snapshot_controls() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OwnedCsrView>();
    assert_send_sync::<MmapCsrView>();

    // Default trait methods on StubMinimalView return honest UnsupportedByView states
    let stub: &dyn GraphIndexView = &StubMinimalView;
    assert_eq!(stub.community_names(), Vec::<String>::new());
    assert_eq!(stub.node_community_id(NodeId(0)), None);
    assert_eq!(stub.file_community_id("a.py"), None);
    assert_eq!(stub.node_ast_fp(NodeId(0)), NodeAstFp::UnsupportedByView);
    assert_eq!(
        stub.unresolved_items_in_file("a.py"),
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::UnsupportedByView,
        }
    );

    // Serde JSON round-trip of all 5 new public DTOs
    let caps = GraphViewCapabilities {
        node_by_id: CapabilitySupport::Supported,
        file_enumeration: CapabilitySupport::Supported,
        short_name_lookup: CapabilitySupport::Supported,
        prefix_lookup: CapabilitySupport::Supported,
        ast_fp_prefilter: CapabilitySupport::Supported,
        unresolved_items: CapabilitySupport::Unsupported,
        communities: CapabilitySupport::Unsupported,
        source_revision: CapabilitySupport::Supported,
    };
    let caps_rt: GraphViewCapabilities =
        serde_json::from_str(&serde_json::to_string(&caps).unwrap()).unwrap();
    assert_eq!(caps_rt, caps);

    let fp_rt: NodeAstFp = serde_json::from_str(
        &serde_json::to_string(&NodeAstFp::Prefix64PreFilterOnly { prefix: [1; 8] }).unwrap(),
    )
    .unwrap();
    assert_eq!(fp_rt, NodeAstFp::Prefix64PreFilterOnly { prefix: [1; 8] });

    let unres_dto = FileUnresolvedItems::Unavailable {
        known_count: Some(2),
        reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat { format_version: 2 },
    };
    let unres_rt: FileUnresolvedItems =
        serde_json::from_str(&serde_json::to_string(&unres_dto).unwrap()).unwrap();
    assert_eq!(unres_rt, unres_dto);

    // Empty snapshot (FX-L1-EMPTY) exercised across Owned + Mmap
    let empty_meta = CsrHeaderMetadata {
        generation_id: 3,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0x33u8; 16],
        built_at_unix: 1_764_096_200,
    };
    let mv_empty = materialize_views(&GraphIr::default(), empty_meta, None, "", "c10_empty");
    for view in as_views(&mv_empty) {
        assert_eq!(view.file_count(), 0);
        assert_eq!(view.node_count(), 0);
        assert_eq!(view.edge_count(), 0);
        assert!(view.files().is_empty());
        assert!(view.files_with_prefix("", usize::MAX).is_empty());
        assert_eq!(view.file_path(FileId(0)), None);
        assert_eq!(view.node_by_id(NodeId(0)), None);
        assert!(view.lookup_symbols_by_name("run", 10).is_empty());
        assert!(view.lookup_symbols_by_prefix("r", 10).is_empty());
        assert_eq!(view.node_ast_fp(NodeId(0)), NodeAstFp::NodeNotFound);
        assert_eq!(
            view.unresolved_items_in_file("a.py"),
            FileUnresolvedItems::Unavailable {
                known_count: None,
                reason: UnresolvedItemsUnavailableReason::FileNotIndexed,
            }
        );
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l1_adapter_python_published_view_controls() {
    use priornoesis_graph::{GraphPublisher, PublishOptions, PublishOutcome};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(ws.join("pkg")).unwrap();
    fs::write(
        ws.join("pkg/alpha.py"),
        "def helper():\n    return 1\n\ndef helper_ext():\n    return helper()\n",
    )
    .unwrap();
    fs::write(
        ws.join("pkg/beta.py"),
        "from pkg.alpha import helper\n\ndef entry():\n    return helper()\n",
    )
    .unwrap();

    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(res.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let owned = OwnedCsrView::open_latest(&layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_all_23_methods_equal(&owned, &mmap);

    assert_eq!(
        owned.files(),
        vec!["pkg/alpha.py".to_string(), "pkg/beta.py".to_string()]
    );
    let helper_hits = owned.lookup_symbols_by_prefix("helper", 10);
    let helper_keys: Vec<String> = helper_hits.into_iter().map(|n| n.canonical_key).collect();
    assert_eq!(
        helper_keys,
        vec![
            "pkg/alpha.py::helper#function".to_string(),
            "pkg/alpha.py::helper_ext#function".to_string(),
        ]
    );
    let helper_node = owned
        .lookup_symbol("pkg/alpha.py::helper#function")
        .expect("helper symbol");
    assert!(matches!(
        owned.node_ast_fp(helper_node.id),
        NodeAstFp::Prefix64PreFilterOnly { .. }
    ));
    assert_eq!(
        owned.unresolved_items_in_file("pkg/alpha.py"),
        FileUnresolvedItems::Unavailable {
            known_count: Some(0),
            reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat {
                format_version: JEVIDX_FORMAT_VERSION,
            },
        }
    );
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn l1_adapter_tier1a_published_view_controls() {
    use priornoesis_graph::{GraphPublisher, PublishOptions};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("app.py"), "def run():\n    return 1\n").unwrap();
    fs::write(ws.join("web.ts"), "export function run(): number { return 2; }\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn run() -> i32 { 3 }\n").unwrap();

    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let owned = OwnedCsrView::open_latest(&layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_all_23_methods_equal(&owned, &mmap);

    assert_eq!(
        owned.files(),
        vec![
            "app.py".to_string(),
            "src/lib.rs".to_string(),
            "web.ts".to_string(),
        ]
    );
    let runs = owned.lookup_symbols_by_name("run", 10);
    assert_eq!(runs.len(), 3);
    assert_eq!(
        owned.file_path(runs[0].file_id).as_deref(),
        Some("app.py")
    );
    assert_eq!(
        owned.file_path(runs[1].file_id).as_deref(),
        Some("src/lib.rs")
    );
    assert_eq!(
        owned.file_path(runs[2].file_id).as_deref(),
        Some("web.ts")
    );
}

#[cfg(all(
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
#[test]
fn l1_adapter_all_langs_published_view_controls() {
    use priornoesis_graph::{GraphPublisher, PublishOptions};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(ws.join("pkg")).unwrap();
    fs::write(ws.join("mod.py"), "def ping():\n    return 1\n").unwrap();
    fs::write(ws.join("pkg/go_mod.go"), "package pkg\nfunc PingGo() int { return 1 }\n").unwrap();
    fs::write(ws.join("pkg/KFile.kt"), "package pkg\nfun pingKt() {}\n").unwrap();
    fs::write(ws.join("pkg/SFile.swift"), "func pingSwift() -> Int { return 1 }\n").unwrap();

    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let owned = OwnedCsrView::open_latest(&layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_all_23_methods_equal(&owned, &mmap);

    assert_eq!(owned.file_count(), 4);
    assert_eq!(
        owned.files_with_prefix("pkg/", 10),
        vec![
            "pkg/KFile.kt".to_string(),
            "pkg/SFile.swift".to_string(),
            "pkg/go_mod.go".to_string(),
        ]
    );
    assert_eq!(owned.lookup_symbols_by_prefix("ping", 10).len(), 3);
}
