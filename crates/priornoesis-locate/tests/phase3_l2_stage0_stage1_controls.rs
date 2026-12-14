//! Phase 3-L2 Stage 0 Freshness & Stage 1 Deterministic Candidate Harvest Controls.
//!
//! Covers all 14 frozen verification controls across `--no-default-features` (V05),
//! default `lang-python` (V06), `tier1a-langs` (V07), and `--all-features` (V08).

use priornoesis_graph::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, BasePlusDeltaView, CapabilitySupport,
    CsrHeaderMetadata, FileCapability, FileId, FileIrSummary, FileUnresolvedItems, GraphEdgeRef,
    GraphIndexView, GraphIr, GraphNodeRef, GraphViewCapabilities, IrEdge, IrIdentityStability,
    IrNode, IrResolutionCompleteness, MmapCsrView, NodeAstFp, NodeId, NodeIdentityKind,
    OwnedCsrView, SearchHit, TopologyCompleteness, UnresolvedItemsUnavailableReason,
};
#[cfg(feature = "lang-python")]
use priornoesis_locate::{evaluate_freshness_and_open_with_hook, harvest_from_session, FreshnessStateKind};
use priornoesis_locate::{
    evaluate_freshness_and_open, harvest_with_handle, CandidateSource, FreshnessPolicy,
    GraphFreshnessState, HarvestBudgets, HarvestChannel, HarvestError, HarvestProvenanceAuthority,
    HarvestRequest, HarvestViewHandle, ScoreComparability, SearchTermMode, UnavailableReason,
    HARD_MAX_INTERMEDIATE_RETAINED_BYTES, HARD_MAX_OBSERVED_SOURCE_BYTES,
    HARD_MAX_OBSERVED_WORKTREE_FILES, HARD_MAX_REVALIDATION_RETRIES, HARD_MAX_RESULT_DTO_BYTES,
    HARD_MAX_SCOPE_PREFIX_BYTES, HARD_MAX_TOTAL_INPUT_BYTES, HARD_MAX_WIDE_LIMIT,
};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_locate::OpenViewMode;
#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
use priornoesis_locate::UnsupportedReason;
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
mod repo_harness {
    use priornoesis_core::git::{derive_worktree_id, read_git_head_oid_bytes, GitHeadOidResult};
    use priornoesis_graph::scanner::{
        enabled_implemented_langs_mask, scan_workspace_worktree_with_options, ScanHooks, ScanOptions,
        RESOLUTION_PROFILE_ID_V1,
    };
    use priornoesis_graph::{
        compile_graph_ir_to_csr, serialize_framed_snapshot, WorkspaceGraphBuilder,
        CURRENT_BUILDER_SEMANTICS_VER,
    };
    use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    pub fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    pub fn git(root: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    pub fn init_git_repo(root: &Path) {
        git(root, &["init", "-b", "main"]);
        git(root, &["config", "user.email", "l2-test@example.invalid"]);
        git(root, &["config", "user.name", "L2 Test"]);
        git(root, &["config", "commit.gpgsign", "false"]);
    }

    pub fn write_repo_files(root: &Path, files: &[(&str, &[u8])]) {
        for (rel, bytes) in files {
            let p = root.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("mkdir parent");
            }
            fs::write(p, bytes).expect("write file");
        }
    }

    pub fn commit_all(root: &Path, msg: &str) {
        git(root, &["add", "-A"]);
        git(root, &["commit", "-m", msg]);
    }

    pub fn set_mode_0600(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
    }

    pub fn set_mode_0400(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
        }
    }

    pub fn publish_live_snapshot(
        root: &Path,
        graphs_root: &Path,
        generation_id: u64,
    ) -> GraphWorktreeLayout {
        publish_snapshot_with_sig_mask(
            root,
            graphs_root,
            generation_id,
            enabled_implemented_langs_mask(),
        )
    }

    pub fn publish_snapshot_with_sig_mask(
        root: &Path,
        graphs_root: &Path,
        generation_id: u64,
        sig_langs_mask: u32,
    ) -> GraphWorktreeLayout {
        let wt_id = derive_worktree_id(root).expect("derive_worktree_id");
        let layout = GraphWorktreeLayout::new(graphs_root, &wt_id).expect("layout");
        layout.ensure_dirs().expect("ensure_dirs");

        let snap_ws = scan_workspace_worktree_with_options(
            root,
            &ScanHooks::default(),
            ScanOptions {
                enabled_langs_mask: sig_langs_mask,
                resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
            },
        )
        .expect("scan_workspace_worktree_with_options");

        let builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
            &snap_ws.sources,
            &snap_ws.manifests,
        )
        .expect("WorkspaceGraphBuilder::build_full_from_map_with_manifests");

        let git_oid = read_git_head_oid_bytes(root).expect("read_git_head_oid_bytes");
        let (git_oid_len, git_head_oid) = git_oid.to_header_fields();
        let git_head_oid_hex = match git_oid {
            GitHeadOidResult::NotGitRepo | GitHeadOidResult::UnbornHead => String::new(),
            _ => hex_encode(&git_head_oid[..git_oid_len as usize]),
        };

        let csr = compile_graph_ir_to_csr(
            &builder.into_graph(),
            priornoesis_graph::CsrHeaderMetadata {
                generation_id,
                git_oid_len,
                git_head_oid,
                dirty_sig: snap_ws.digest.dirty_sig,
                built_at_unix: 1_700_000_000,
            },
        )
        .expect("compile_graph_ir_to_csr");
        let (bytes, hdr) = serialize_framed_snapshot(&csr).expect("serialize_framed_snapshot");

        let snap_path = layout.snapshot_path(hdr.generation_id);
        fs::write(&snap_path, &bytes).expect("write snapshot");
        set_mode_0400(&snap_path);

        let manifest = GraphManifest {
            schema_version: 1,
            generation_id: hdr.generation_id,
            snapshot_file: format!("snapshots/gen-{:06}.jev", hdr.generation_id),
            format_version: hdr.format_version,
            abi_flags: hdr.abi_flags,
            builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
            payload_blake3: hex_encode(&hdr.payload_blake3),
            git_oid_len: hdr.git_oid_len,
            git_head_oid_hex,
            dirty_sig_hex: hex_encode(&hdr.dirty_sig),
            built_at_unix: hdr.built_at_unix,
            file_count: csr.files.len() as u32,
            node_count: csr.nodes.len() as u32,
            edge_count: csr.out_edges.len() as u32,
            ast_coverage_bps: hdr.ast_coverage_bps,
        };
        fs::write(
            &layout.manifest_file,
            manifest.to_bounded_json_bytes().expect("manifest json"),
        )
        .expect("write manifest");
        set_mode_0600(&layout.manifest_file);
        layout
    }

    pub fn dir_tree_digest(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
        let mut out = std::collections::BTreeMap::new();
        fn walk(base: &Path, cur: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(cur).expect("read_dir").flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for ent in entries {
                let p = ent.path();
                let rel = p.strip_prefix(base).expect("strip").to_string_lossy().to_string();
                let md = fs::symlink_metadata(&p).expect("md");
                if md.is_dir() {
                    out.insert(format!("DIR:{rel}"), Vec::new());
                    walk(base, &p, out);
                } else {
                    out.insert(format!("FILE:{rel}"), fs::read(&p).expect("read"));
                }
            }
        }
        if root.exists() {
            walk(root, root, &mut out);
        }
        out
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

fn make_summary(rel_path: &str, module_name: &str) -> FileIrSummary {
    FileIrSummary {
        rel_path: rel_path.to_string(),
        module_name: module_name.to_string(),
        content_blake3: "0".repeat(64),
        body_fp: "body_fp".to_string(),
        resolution_fp: "res_fp".to_string(),
        resolution_completeness: IrResolutionCompleteness::Complete,
        has_wildcard_import: false,
        parse_error_count: 0,
        capability: cap_py("ok", 0),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_ir_node(
    canonical_key: &str,
    file_path: &str,
    module_name: &str,
    name: &str,
    kind: &str,
    start_line: u32,
    end_line: u32,
    identity_kind: NodeIdentityKind,
) -> IrNode {
    IrNode {
        canonical_key: canonical_key.to_string(),
        file_path: file_path.to_string(),
        module_name: module_name.to_string(),
        container: None,
        name: name.to_string(),
        qualified_name: if identity_kind == NodeIdentityKind::Module {
            module_name.to_string()
        } else {
            name.to_string()
        },
        kind: kind.to_string(),
        start_line,
        end_line,
        identity_kind,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: false,
        ast_v2_fp: None,
        resolution_fp: "res_fp".to_string(),
        docstring: None,
    }
}

fn compile_owned_from_ir(
    files: Vec<FileIrSummary>,
    nodes: Vec<IrNode>,
    edges: Vec<IrEdge>,
    generation_id: u64,
    payload_seed: u8,
) -> OwnedCsrView {
    let mut oid = [0u8; 32];
    oid.fill(payload_seed);
    let ir = GraphIr {
        files: files.into_iter().map(|f| (f.rel_path.clone(), f)).collect(),
        nodes: nodes.into_iter().map(|n| (n.canonical_key.clone(), std::sync::Arc::new(n))).collect(),
        edges: edges.into_iter().map(std::sync::Arc::new).collect(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    };
    let snap = compile_graph_ir_to_csr(
        &ir,
        CsrHeaderMetadata {
            generation_id,
            git_oid_len: if payload_seed == 0 { 0 } else { 32 },
            git_head_oid: oid,
            dirty_sig: [payload_seed; 16],
            built_at_unix: 1_700_000_000,
        },
    )
    .expect("compile_graph_ir_to_csr");
    let (bytes, _) = serialize_framed_snapshot(&snap).expect("serialize");
    OwnedCsrView::from_bytes(&bytes).expect("OwnedCsrView::from_bytes")
}

struct MinimalExternalView {
    gen_id: String,
    files: Vec<String>,
    nodes: Vec<GraphNodeRef>,
}

impl GraphIndexView for MinimalExternalView {
    fn generation_id(&self) -> &str {
        &self.gen_id
    }
    fn source_revision(&self) -> Option<&str> {
        None
    }
    fn node_count(&self) -> usize {
        self.nodes.len()
    }
    fn edge_count(&self) -> usize {
        0
    }
    fn lookup_symbol(&self, canonical_key: &str) -> Option<GraphNodeRef> {
        self.nodes.iter().find(|n| n.canonical_key == canonical_key).cloned()
    }
    fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef> {
        let Some(fid) = self.files.iter().position(|f| f == rel_path) else {
            return Vec::new();
        };
        self.nodes.iter().filter(|n| n.file_id.0 as usize == fid).cloned().collect()
    }
    fn incoming_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> {
        Vec::new()
    }
    fn outgoing_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> {
        Vec::new()
    }
    fn search_terms(&self, _: &[String], _: usize) -> Vec<SearchHit> {
        Vec::new()
    }
    fn file_capability(&self, rel_path: &str) -> Option<FileCapability> {
        if self.files.iter().any(|f| f == rel_path) {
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
            source_revision: CapabilitySupport::Unsupported,
        }
    }
    fn file_count(&self) -> usize {
        self.files.len()
    }
    fn file_path(&self, file_id: FileId) -> Option<String> {
        self.files.get(file_id.0 as usize).cloned()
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
    fn node_by_id(&self, node: NodeId) -> Option<GraphNodeRef> {
        self.nodes.get(node.0 as usize).cloned()
    }
    fn lookup_symbols_by_name(&self, name: &str, limit: usize) -> Vec<GraphNodeRef> {
        self.nodes
            .iter()
            .filter(|n| n.name == name)
            .take(limit)
            .cloned()
            .collect()
    }
    fn lookup_symbols_by_prefix(&self, prefix: &str, limit: usize) -> Vec<GraphNodeRef> {
        self.nodes
            .iter()
            .filter(|n| n.name.starts_with(prefix))
            .take(limit)
            .cloned()
            .collect()
    }
}

#[test]
fn l2_nc08a_no_enabled_adapters_reports_unsupported() {
    let tmp_repo = TempDir::new().expect("repo tempdir");
    let tmp_graphs = TempDir::new().expect("graphs tempdir");

    #[cfg(not(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    )))]
    {
        std::fs::create_dir_all(tmp_repo.path().join(".git")).expect("mkdir .git");
        // Corrupt .git/HEAD as in FS-15
        std::fs::write(tmp_repo.path().join(".git/HEAD"), b"not-a-valid-head\n").expect("write HEAD");
        let sess = evaluate_freshness_and_open(
            tmp_repo.path(),
            tmp_graphs.path(),
            &FreshnessPolicy::default(),
        );
        assert_eq!(priornoesis_graph::scanner::enabled_implemented_langs_mask(), 0);
        assert_eq!(
            sess.state,
            GraphFreshnessState::Unsupported(UnsupportedReason::NoEnabledLanguageAdapters)
        );
        assert!(sess.active_view().is_none());
        assert!(sess.provenance_summary().is_none());
    }

    #[cfg(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    ))]
    {
        repo_harness::init_git_repo(tmp_repo.path());
        std::fs::write(tmp_repo.path().join(".git/HEAD"), b"not-a-valid-head\n").expect("write HEAD");
        let sess = evaluate_freshness_and_open(
            tmp_repo.path(),
            tmp_graphs.path(),
            &FreshnessPolicy::default(),
        );
        assert_ne!(priornoesis_graph::scanner::enabled_implemented_langs_mask(), 0);
        assert!(matches!(
            sess.state,
            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitHeadLookupFailed(_))
        ));
        assert!(sess.active_view().is_none());
    }
}

#[test]
fn l2_pc08_nc16_external_view_harvest_capability_honesty_and_bad_ref_rejection() {
    let ext = MinimalExternalView {
        gen_id: "ext-minimal-1".into(),
        files: vec!["src/a.py".into()],
        nodes: vec![
            GraphNodeRef {
                id: NodeId(0),
                file_id: FileId(0),
                canonical_key: "src/a.py::<module>#module".into(),
                name: "<module>".into(),
                kind: "module".into(),
                start_line: 1,
                end_line: 5,
            },
            GraphNodeRef {
                id: NodeId(1),
                file_id: FileId(0),
                canonical_key: "src/a.py::run#function".into(),
                name: "run".into(),
                kind: "function".into(),
                start_line: 1,
                end_line: 3,
            },
        ],
    };
    let handle = HarvestViewHandle::for_unverified_external_view(&ext).expect("external handle");
    let res = harvest_with_handle(
        &handle,
        &HarvestRequest {
            short_names: vec!["run".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("harvest on minimal external view");
    assert_eq!(res.provenance.authority, HarvestProvenanceAuthority::UnverifiedExternalView);
    assert_eq!(res.diagnostics.provenance_authority, HarvestProvenanceAuthority::UnverifiedExternalView);
    assert_eq!(res.diagnostics.freshness_state_kind, None);
    assert_eq!(
        res.provenance.topology_completeness,
        priornoesis_graph::TopologyCompleteness::UnverifiedExternalView
    );
    assert_eq!(res.candidates.len(), 1);
    let cand = &res.candidates[0];
    assert_eq!(cand.rel_path, "src/a.py");
    assert_eq!(cand.source, CandidateSource::UnverifiedExternal);
    assert!(cand.community.is_none());
    assert_eq!(
        cand.unresolved_items,
        FileUnresolvedItems::Unavailable {
            known_count: None,
            reason: UnresolvedItemsUnavailableReason::UnsupportedByView,
        }
    );
    assert_eq!(cand.matched_symbols.len(), 1);
    assert_eq!(cand.matched_symbols[0].ast_fp, NodeAstFp::UnsupportedByView);
    assert_eq!(res.diagnostics.capabilities.communities, CapabilitySupport::Unsupported);
    assert_eq!(res.diagnostics.capabilities.ast_fp_prefilter, CapabilitySupport::Unsupported);

    // NC-L2-16 (MC-04): External view returning FileId(99) where file_path(99)==None fails closed!
    struct BadFileIdExternalView;
    impl GraphIndexView for BadFileIdExternalView {
        fn generation_id(&self) -> &str { "bad-ref-1" }
        fn source_revision(&self) -> Option<&str> { None }
        fn node_count(&self) -> usize { 1 }
        fn edge_count(&self) -> usize { 0 }
        fn lookup_symbol(&self, ck: &str) -> Option<GraphNodeRef> {
            if ck == "broken::sym#function" {
                Some(GraphNodeRef {
                    id: NodeId(0),
                    file_id: FileId(99),
                    canonical_key: "broken::sym#function".into(),
                    name: "sym".into(),
                    kind: "function".into(),
                    start_line: 1,
                    end_line: 2,
                })
            } else {
                None
            }
        }
        fn symbols_in_file(&self, _: &str) -> Vec<GraphNodeRef> { Vec::new() }
        fn incoming_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { Vec::new() }
        fn outgoing_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { Vec::new() }
        fn search_terms(&self, _: &[String], _: usize) -> Vec<SearchHit> {
            vec![SearchHit { node_id: NodeId(0), score: 1.0 }]
        }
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
        fn file_count(&self) -> usize { 0 }
        fn file_path(&self, _: FileId) -> Option<String> { None }
        fn files(&self) -> Vec<String> { Vec::new() }
        fn files_with_prefix(&self, _: &str, _: usize) -> Vec<String> { Vec::new() }
        fn node_by_id(&self, id: NodeId) -> Option<GraphNodeRef> {
            if id == NodeId(0) {
                self.lookup_symbol("broken::sym#function")
            } else {
                None
            }
        }
        fn lookup_symbols_by_name(&self, name: &str, _: usize) -> Vec<GraphNodeRef> {
            if name == "sym" {
                vec![self.lookup_symbol("broken::sym#function").expect("node")]
            } else {
                Vec::new()
            }
        }
        fn lookup_symbols_by_prefix(&self, _: &str, _: usize) -> Vec<GraphNodeRef> { Vec::new() }
    }

    let bad = BadFileIdExternalView;
    let bad_handle =
        HarvestViewHandle::for_unverified_external_view(&bad).expect("bad external handle");
    let err_ck = harvest_with_handle(
        &bad_handle,
        &HarvestRequest {
            canonical_keys: vec!["broken::sym#function".into()],
            ..HarvestRequest::default()
        },
    )
    .expect_err("bad ck file_id must fail");
    assert!(matches!(err_ck, HarvestError::InconsistentViewReference(_)));

    let err_lex = harvest_with_handle(
        &bad_handle,
        &HarvestRequest {
            query: "sym".into(),
            ..HarvestRequest::default()
        },
    )
    .expect_err("bad search_terms file_id must fail");
    assert!(matches!(err_lex, HarvestError::InconsistentViewReference(_)));
}

#[test]
fn l2_nc04_nc07_nc15_dedup_before_limit_multi_symbol_and_channel_overlap() {
    let base = compile_owned_from_ir(
        vec![
            make_summary("src/auth.py", "src.auth"),
            make_summary("src/billing.py", "src.billing"),
            make_summary("src/dead.py", "src.dead"),
        ],
        vec![
            make_ir_node("src/auth.py::<module>#module", "src/auth.py", "src.auth", "<module>", "module", 1, 20, NodeIdentityKind::Module),
            make_ir_node("src/auth.py::verify_token#function", "src/auth.py", "src.auth", "verify_token", "function", 2, 6, NodeIdentityKind::Symbol),
            make_ir_node("src/auth.py::verify_session#function", "src/auth.py", "src.auth", "verify_session", "function", 8, 12, NodeIdentityKind::Symbol),
            make_ir_node("src/billing.py::<module>#module", "src/billing.py", "src.billing", "<module>", "module", 1, 10, NodeIdentityKind::Module),
            make_ir_node("src/billing.py::charge_card#function", "src/billing.py", "src.billing", "charge_card", "function", 2, 6, NodeIdentityKind::Symbol),
            make_ir_node("src/dead.py::<module>#module", "src/dead.py", "src.dead", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("src/dead.py::verify_token#function", "src/dead.py", "src.dead", "verify_token", "function", 1, 4, NodeIdentityKind::Symbol),
        ],
        vec![],
        1,
        1,
    );
    let delta = compile_owned_from_ir(
        vec![make_summary("src/extra_delta.py", "src.extra_delta")],
        vec![
            make_ir_node("src/extra_delta.py::<module>#module", "src/extra_delta.py", "src.extra_delta", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("src/extra_delta.py::verify_delta#function", "src/extra_delta.py", "src.extra_delta", "verify_delta", "function", 1, 4, NodeIdentityKind::Symbol),
        ],
        vec![],
        0,
        0,
    );
    // Shadow src/dead.py (deleted) + src/extra_delta.py (added)
    let view = BasePlusDeltaView::from_owned_base(
        base,
        delta,
        BTreeSet::from(["src/dead.py".to_string(), "src/extra_delta.py".to_string()]),
        BTreeSet::new(),
        "12".repeat(16),
        1,
        1,
    )
    .expect("composed view");
    let handle = HarvestViewHandle::for_composed_view(&view);

    // MC-01: deduplicate across CanonicalKey + ShortNameExact + LexicalSearch BEFORE wide_limit=2 truncation
    let res = harvest_with_handle(
        &handle,
        &HarvestRequest {
            canonical_keys: vec!["src/auth.py::verify_token#function".into()],
            short_names: vec!["verify_token".into()],
            search_terms: vec!["auth".into(), "billing".into()],
            search_term_mode: SearchTermMode::OverrideQuery,
            budgets: HarvestBudgets {
                wide_limit: 2,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect("MC-01 harvest");
    assert_eq!(res.diagnostics.total_raw_matches, 4);
    assert_eq!(res.diagnostics.deduplicated_count, 2);
    assert_eq!(res.diagnostics.truncated_count, 0);
    let files: Vec<&str> = res.candidates.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(files, vec!["src/auth.py", "src/billing.py"]);
    assert_eq!(res.candidates[0].best_channel, HarvestChannel::CanonicalKey);
    assert!(res.candidates[0].channels.contains(&HarvestChannel::CanonicalKey));
    assert!(res.candidates[0].channels.contains(&HarvestChannel::ShortNameExact));
    assert!(res.candidates[0].channels.contains(&HarvestChannel::LexicalSearchBase));

    // Multi-symbol within one file via prefix `verify_` (deduplicates to 2 files, keeping both symbols on auth.py)
    let multi = harvest_with_handle(
        &handle,
        &HarvestRequest {
            symbol_prefixes: vec!["verify_".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("multi-symbol harvest");
    assert_eq!(multi.candidates.len(), 2);
    let auth_cand = multi
        .candidates
        .iter()
        .find(|c| c.rel_path == "src/auth.py")
        .expect("auth candidate");
    let sym_keys: BTreeSet<&str> = auth_cand
        .matched_symbols
        .iter()
        .map(|s| s.canonical_key.as_str())
        .collect();
    assert!(sym_keys.contains("src/auth.py::verify_token#function"));
    assert!(sym_keys.contains("src/auth.py::verify_session#function"));
    // Shadowed dead.py must NEVER appear
    assert!(!multi.candidates.iter().any(|c| c.rel_path == "src/dead.py"));
}

#[test]
fn l2_nc14_er03_provenance_seal_payload_reuse_and_mismatch_rejected() {
    let base_a = compile_owned_from_ir(
        vec![make_summary("a.py", "a")],
        vec![
            make_ir_node("a.py::<module>#module", "a.py", "a", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("a.py::fn_a#function", "a.py", "a", "fn_a", "function", 1, 3, NodeIdentityKind::Symbol),
        ],
        vec![],
        1,
        0x11,
    );
    // Same logical generation_id=1 and same files/nodes, DIFFERENT payload_seed => different payload_blake3!
    let base_b = compile_owned_from_ir(
        vec![make_summary("a.py", "a")],
        vec![
            make_ir_node("a.py::<module>#module", "a.py", "a", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("a.py::fn_a#function", "a.py", "a", "fn_a", "function", 1, 3, NodeIdentityKind::Symbol),
        ],
        vec![],
        1,
        0x22,
    );
    let delta_a = compile_owned_from_ir(
        vec![make_summary("b.py", "b")],
        vec![
            make_ir_node("b.py::<module>#module", "b.py", "b", "<module>", "module", 1, 3, NodeIdentityKind::Module),
        ],
        vec![],
        0,
        0,
    );
    let delta_b = compile_owned_from_ir(
        vec![make_summary("b.py", "b")],
        vec![
            make_ir_node("b.py::<module>#module", "b.py", "b", "<module>", "module", 1, 3, NodeIdentityKind::Module),
        ],
        vec![],
        0,
        0,
    );
    let view_a = BasePlusDeltaView::from_owned_base(
        base_a,
        delta_a,
        BTreeSet::from(["b.py".to_string()]),
        BTreeSet::new(),
        "aa".repeat(16),
        1,
        1,
    )
    .expect("view_a");
    let view_b = BasePlusDeltaView::from_owned_base(
        base_b,
        delta_b,
        BTreeSet::from(["b.py".to_string()]),
        BTreeSet::new(),
        "aa".repeat(16),
        1,
        1,
    )
    .expect("view_b");

    // PT-02: Same gen-000001 label + different payload_blake3 => distinct effective generation_id
    assert_ne!(view_a.generation_id(), view_b.generation_id());
    let handle_a = HarvestViewHandle::for_composed_view(&view_a);
    let handle_b = HarvestViewHandle::for_composed_view(&view_b);
    assert_ne!(handle_a.summary(), handle_b.summary());
    assert_eq!(
        handle_a.summary().authority,
        HarvestProvenanceAuthority::ValidatedImmutableSnapshot
    );
    assert_eq!(handle_a.summary().freshness_state_kind, None);

    // PT-03 / S02: Passing +delta: composed view into clean external handle fails fail-closed!
    let ext_rej = HarvestViewHandle::for_unverified_external_view(&view_a)
        .err()
        .expect("+delta: view must be rejected as clean external view");
    assert!(matches!(
        ext_rej,
        HarvestError::ComposedDirtyViewRejectedAsClean { .. }
    ));

    // Validated composed handle produces Serialize-only provenance matching summary without trusting external context.
    let res_a = harvest_with_handle(&handle_a, &HarvestRequest::default()).expect("harvest_a");
    assert_eq!(&res_a.provenance, handle_a.summary());
    let prov_json = serde_json::to_value(&res_a.provenance).expect("serialize summary");
    assert_eq!(
        prov_json["authority"],
        serde_json::json!("validated_immutable_snapshot")
    );
    assert!(prov_json["freshness_state_kind"].is_null());
}

#[test]
fn l2_rc06_request_normalization_search_modes_and_budget_exhaustion() {
    let view = compile_owned_from_ir(
        vec![
            make_summary("src/fresh.py", "src.fresh"),
            make_summary("src/shared.py", "src.shared"),
        ],
        vec![
            make_ir_node("src/fresh.py::<module>#module", "src/fresh.py", "src.fresh", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("src/shared.py::<module>#module", "src/shared.py", "src.shared", "<module>", "module", 1, 5, NodeIdentityKind::Module),
        ],
        vec![],
        1,
        1,
    );
    let handle = HarvestViewHandle::for_immutable_owned(&view);

    // MC-03: OverrideQuery with empty search_terms skips lexical search cleanly
    let skip_lex = harvest_with_handle(
        &handle,
        &HarvestRequest {
            query: "fresh shared".into(),
            search_terms: Vec::new(),
            search_term_mode: SearchTermMode::OverrideQuery,
            ..HarvestRequest::default()
        },
    )
    .expect("override empty skips");
    assert!(skip_lex.candidates.is_empty());

    // MergeWithQuery merges tokenized query + normalized paths (`./src/fresh.py` + scope_prefix)
    let merged = harvest_with_handle(
        &handle,
        &HarvestRequest {
            query: "fresh".into(),
            file_paths: vec!["./src/shared.py".into()],
            search_terms: vec!["shared".into()],
            search_term_mode: SearchTermMode::MergeWithQuery,
            scope_prefix: Some("./src/".into()),
            ..HarvestRequest::default()
        },
    )
    .expect("merge with query");
    assert_eq!(merged.candidates.len(), 2);

    // Query bytes budget exceeded
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                query: "a".repeat(32),
                budgets: HarvestBudgets {
                    max_query_bytes: 16,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_query_bytes",
            ..
        })
    ));

    // MC-05: Input items per field budget exceeded
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                short_names: vec!["a".into(), "b".into(), "c".into()],
                budgets: HarvestBudgets {
                    max_input_items_per_field: 2,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_input_items_per_field(short_names)",
            actual: 3,
            limit: 2,
        })
    ));

    // Query tokens budget exceeded
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                query: "alpha beta gamma".into(),
                budgets: HarvestBudgets {
                    max_query_tokens: 2,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_query_tokens",
            actual: 3,
            limit: 2,
        })
    ));

    // Result DTO estimated bytes exceeded
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                query: "fresh shared".into(),
                budgets: HarvestBudgets {
                    max_result_dto_estimated_bytes: 16,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_result_dto_estimated_bytes",
            ..
        })
    ));

    // Saturation honesty when wide_limit truncates
    let sat = harvest_with_handle(
        &handle,
        &HarvestRequest {
            query: "fresh shared".into(),
            budgets: HarvestBudgets {
                wide_limit: 1,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect("truncated harvest");
    assert_eq!(sat.diagnostics.truncated_count, 1);
    assert!(!sat.diagnostics.exhaustive_global_top_k_guaranteed);
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_pc01_stage0_usable_fresh_git_and_nongit_controls() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    // FS-01: Git repo UsableFresh in Mmap and Owned modes
    let repo_git = TempDir::new().expect("git repo");
    let graphs_git = TempDir::new().expect("git graphs");
    init_git_repo(repo_git.path());
    write_repo_files(repo_git.path(), &[("a.py", b"def ok():\n    return 1\n")]);
    commit_all(repo_git.path(), "init");
    publish_live_snapshot(repo_git.path(), graphs_git.path(), 1);

    for mode in [OpenViewMode::Mmap, OpenViewMode::Owned] {
        let sess = evaluate_freshness_and_open(
            repo_git.path(),
            graphs_git.path(),
            &FreshnessPolicy {
                open_mode: mode,
                ..FreshnessPolicy::default()
            },
        );
        assert_eq!(
            sess.state,
            GraphFreshnessState::UsableFresh {
                exact_live_state_match: true,
                git_worktree_clean: Some(true),
            }
        );
        let res = harvest_from_session(
            &sess,
            &HarvestRequest {
                short_names: vec!["ok".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("harvest fresh git");
        assert_eq!(res.candidates.len(), 1);
        assert_eq!(res.candidates[0].source, CandidateSource::BaseSnapshot);
        assert_eq!(
            res.provenance.authority,
            HarvestProvenanceAuthority::VerifiedStage0Session
        );
        assert_eq!(
            res.diagnostics.freshness_state_kind,
            Some(FreshnessStateKind::UsableFresh)
        );
    }

    // FS-02: Non-Git dir UsableFresh
    let repo_ng = TempDir::new().expect("nongit repo");
    let graphs_ng = TempDir::new().expect("nongit graphs");
    write_repo_files(repo_ng.path(), &[("a.py", b"def ok():\n    return 1\n")]);
    publish_live_snapshot(repo_ng.path(), graphs_ng.path(), 1);

    let sess_ng = evaluate_freshness_and_open(
        repo_ng.path(),
        graphs_ng.path(),
        &FreshnessPolicy::default(),
    );
    assert_eq!(
        sess_ng.state,
        GraphFreshnessState::UsableFresh {
            exact_live_state_match: true,
            git_worktree_clean: None,
        }
    );
    let res_ng = harvest_from_session(
        &sess_ng,
        &HarvestRequest {
            short_names: vec!["ok".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("harvest fresh nongit");
    assert_eq!(res_ng.candidates.len(), 1);
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_pc02_stage0_dirty_overlay_recreation_ignored_and_head_proof() {
    use repo_harness::{commit_all, git, init_git_repo, publish_live_snapshot, write_repo_files};

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());
    write_repo_files(
        repo.path(),
        &[
            (".gitignore", b"scratch_ignored.txt\n"),
            ("pkg/alpha.py", b"def alpha_entry():\n    return 1\n"),
            ("pkg/beta.py", b"def obsolete_token():\n    return 2\n"),
            ("pkg/gamma.py", b"def gamma_target():\n    return 3\n"),
            ("pkg/recreate.py", b"def before_rm():\n    return 4\n"),
            ("pkg/disabled.c", b"int untouched_c(void) { return 0; }\n"),
            ("pkg/shared.py", b"def shared_core():\n    return 5\n"),
        ],
    );
    commit_all(repo.path(), "base");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    // Apply dirty edits: modify beta, rm gamma, add delta_new, mv alpha -> alpha_renamed,
    // git rm recreate.py + write new recreate.py (D + ?? overlap, FS-05), add ignored non-source artifact
    git(repo.path(), &["rm", "pkg/gamma.py"]);
    git(repo.path(), &["rm", "pkg/recreate.py"]);
    git(repo.path(), &["mv", "pkg/alpha.py", "pkg/alpha_renamed.py"]);
    write_repo_files(
        repo.path(),
        &[
            ("pkg/beta.py", b"def fresh_delta_token():\n    return 99\n"),
            ("pkg/delta_new.py", b"def new_handler():\n    return 100\n"),
            ("pkg/recreate.py", b"def after_recreate():\n    return 44\n"),
            ("scratch_ignored.txt", b"ignored artifact note\n"),
        ],
    );

    let sess = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    match &sess.state {
        GraphFreshnessState::UsableWithDirtyOverlay {
            admitted_delta_paths,
            shadowed_base_paths,
            ..
        } => {
            assert!(admitted_delta_paths.contains("pkg/beta.py"));
            assert!(admitted_delta_paths.contains("pkg/delta_new.py"));
            assert!(admitted_delta_paths.contains("pkg/alpha_renamed.py"));
            assert!(admitted_delta_paths.contains("pkg/recreate.py"));
            assert!(!admitted_delta_paths.contains("pkg/gamma.py"));
            assert!(shadowed_base_paths.contains("pkg/gamma.py"));
            assert!(shadowed_base_paths.contains("pkg/alpha.py"));
        }
        other => panic!("expected UsableWithDirtyOverlay, got {other:?}"),
    }

    let view = sess.active_view().expect("overlay view");
    assert_eq!(sess.live_git_head, view.source_revision().map(str::to_string));

    let res = harvest_from_session(
        &sess,
        &HarvestRequest {
            query: "fresh_delta_token shared_core obsolete_token gamma_target after_recreate".into(),
            short_names: vec![
                "fresh_delta_token".into(),
                "shared_core".into(),
                "obsolete_token".into(),
                "gamma_target".into(),
                "after_recreate".into(),
            ],
            ..HarvestRequest::default()
        },
    )
    .expect("harvest dirty overlay");

    let by_path: BTreeMap<_, _> = res
        .candidates
        .iter()
        .map(|c| (c.rel_path.as_str(), c))
        .collect();
    assert!(!by_path.contains_key("pkg/gamma.py"));
    assert!(!by_path.contains_key("pkg/alpha.py"));
    assert_eq!(by_path["pkg/beta.py"].source, CandidateSource::DirtyDelta);
    assert_eq!(by_path["pkg/recreate.py"].source, CandidateSource::DirtyDelta);
    assert_eq!(by_path["pkg/shared.py"].source, CandidateSource::BaseSnapshot);

    // Check ScoreComparability separation
    let lex_only = harvest_from_session(
        &sess,
        &HarvestRequest {
            query: "fresh shared".into(),
            search_term_mode: SearchTermMode::MergeWithQuery,
            ..HarvestRequest::default()
        },
    )
    .expect("lex comparability");
    for c in &lex_only.candidates {
        if let Some(ref sc) = c.lexical_score {
            if c.rel_path == "pkg/beta.py" {
                assert_eq!(sc.comparability, ScoreComparability::DeltaOverlayBm25Local);
            } else if c.rel_path == "pkg/shared.py" {
                assert_eq!(sc.comparability, ScoreComparability::BaseSnapshotBm25);
            }
        }
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_nc08b_stage0_precedence_18_literal_freshness_scenarios() {
    use priornoesis_locate::StaleReason;
    use repo_harness::{
        commit_all, git, init_git_repo, publish_live_snapshot, set_mode_0600, write_repo_files,
    };

    let policy = FreshnessPolicy::default();

    // FS-03: Staged v2 + unstaged v3 -> overlay gets unstaged v3
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), &[("a.py", b"def ok():\n    return 1\n")]);
        commit_all(r.path(), "v1");
        publish_live_snapshot(r.path(), g.path(), 1);
        write_repo_files(r.path(), &[("a.py", b"def staged_v2():\n    return 2\n")]);
        git(r.path(), &["add", "a.py"]);
        write_repo_files(r.path(), &[("a.py", b"def unstaged_v3():\n    return 3\n")]);
        let s = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert!(matches!(s.state, GraphFreshnessState::UsableWithDirtyOverlay { .. }));
        let v = s.active_view().expect("fs03 view");
        assert!(v.lookup_symbol("a.py::unstaged_v3#function").is_some());
        assert!(v.lookup_symbol("a.py::staged_v2#function").is_none());
    }

    // FS-04: Ignored file captured at publish then modified -> BaseNotCleanHeadOrConfigMismatch
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(
            r.path(),
            &[
                (".gitignore", b"ignored_mod.py\n"),
                ("a.py", b"x = 1\n"),
                ("ignored_mod.py", b"y = 1\n"),
            ],
        );
        commit_all(r.path(), "init");
        publish_live_snapshot(r.path(), g.path(), 1);
        write_repo_files(r.path(), &[("ignored_mod.py", b"y = 2\n")]);
        let s = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert_eq!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::BaseNotCleanHeadOrConfigMismatch)
        );
    }

    // FS-08a: Git add untracked symlink link.py -> a.py => TypeChangeRequiresFullSync
    #[cfg(unix)]
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), &[("a.py", b"x = 1\n")]);
        commit_all(r.path(), "init");
        publish_live_snapshot(r.path(), g.path(), 1);
        std::os::unix::fs::symlink(r.path().join("a.py"), r.path().join("link.py")).expect("symlink");
        git(r.path(), &["add", "link.py"]);
        let s = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::TypeChangeRequiresFullSync { .. })
        ));
    }

    // FS-08b: Replace tracked regular a.py with symlink a.py -> b.py => TypeChangeRequiresFullSync
    #[cfg(unix)]
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), &[("a.py", b"x = 1\n"), ("b.py", b"y = 2\n")]);
        commit_all(r.path(), "init");
        publish_live_snapshot(r.path(), g.path(), 1);
        std::fs::remove_file(r.path().join("a.py")).expect("rm");
        std::os::unix::fs::symlink(r.path().join("b.py"), r.path().join("a.py")).expect("symlink");
        let s = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::TypeChangeRequiresFullSync { .. })
        ));
    }

    // FS-09: Add gitlink 160000 submodule entry => SubmoduleBoundaryChanged
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), &[("a.py", b"x = 1\n")]);
        commit_all(r.path(), "init");
        publish_live_snapshot(r.path(), g.path(), 1);
        let oid = git(r.path(), &["rev-parse", "HEAD"]).trim().to_string();
        std::fs::create_dir_all(r.path().join("submod")).expect("mkdir submod");
        git(r.path(), &["update-index", "--add", "--cacheinfo", &format!("160000,{oid},submod")]);
        let s = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::SubmoduleBoundaryChanged { .. })
        ));
    }

    // FS-10a, FS-10b, FS-10c: Dirty base published at v2
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), &[("a.py", b"x = 1\n")]);
        commit_all(r.path(), "v1");
        write_repo_files(r.path(), &[("a.py", b"x = 2\n")]);
        publish_live_snapshot(r.path(), g.path(), 1);

        // FS-10c: zero subsequent changes => UsableFresh (git_worktree_clean: Some(false))
        let s10c = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert_eq!(
            s10c.state,
            GraphFreshnessState::UsableFresh {
                exact_live_state_match: true,
                git_worktree_clean: Some(false),
            }
        );

        // FS-10a: subsequent edit => BaseNotCleanHeadOrConfigMismatch
        write_repo_files(r.path(), &[("a.py", b"x = 3\n")]);
        let s10a = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert_eq!(
            s10a.state,
            GraphFreshnessState::Stale(StaleReason::BaseNotCleanHeadOrConfigMismatch)
        );

        // FS-10b: revert to clean HEAD => BaseNotCleanHeadOrConfigMismatch
        git(r.path(), &["checkout", "--", "a.py"]);
        let s10b = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert_eq!(
            s10b.state,
            GraphFreshnessState::Stale(StaleReason::BaseNotCleanHeadOrConfigMismatch)
        );
    }

    // FS-12 & FS-13 & OverlayPolicyDisabled: HEAD changed, corrupt .git/HEAD beats incompatible manifest
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), &[("a.py", b"x = 1\n")]);
        commit_all(r.path(), "h1");
        let layout = publish_live_snapshot(r.path(), g.path(), 1);

        write_repo_files(r.path(), &[("a.py", b"x = 2\n")]);
        let s_dis = evaluate_freshness_and_open(
            r.path(),
            g.path(),
            &FreshnessPolicy {
                allow_dirty_overlay: false,
                ..policy.clone()
            },
        );
        assert_eq!(
            s_dis.state,
            GraphFreshnessState::Stale(StaleReason::OverlayPolicyDisabled)
        );

        commit_all(r.path(), "h2");
        let s12 = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert!(matches!(
            s12.state,
            GraphFreshnessState::Stale(StaleReason::RevisionChanged { .. })
        ));

        // FS-13: Tamper manifest format_version=1 AND corrupt .git/HEAD => GitHeadLookupFailed
        let m_bytes = std::fs::read_to_string(&layout.manifest_file).expect("read manifest");
        let mut mv: serde_json::Value = serde_json::from_str(&m_bytes).expect("json");
        mv["format_version"] = serde_json::json!(1);
        std::fs::write(&layout.manifest_file, serde_json::to_vec(&mv).expect("vec")).expect("write");
        set_mode_0600(&layout.manifest_file);
        std::fs::write(r.path().join(".git/HEAD"), b"not-a-valid-head\n").expect("corrupt HEAD");

        let s13 = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert!(matches!(
            s13.state,
            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::GitHeadLookupFailed(_))
        ));
    }

    // FS-14 + non-git modified: ManifestAbsent and NonGitWorktreeModified
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        write_repo_files(r.path(), &[("a.py", b"x = 1\n")]);
        let s14 = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert_eq!(
            s14.state,
            GraphFreshnessState::Missing(priornoesis_locate::MissingReason::ManifestAbsent)
        );

        publish_live_snapshot(r.path(), g.path(), 1);
        write_repo_files(r.path(), &[("a.py", b"x = 2\n")]);
        let s_ng_mod = evaluate_freshness_and_open(r.path(), g.path(), &policy);
        assert_eq!(
            s_ng_mod.state,
            GraphFreshnessState::Stale(StaleReason::NonGitWorktreeModified)
        );
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_pc06_stage0_to_stage1_coherent_handoff_and_bench_b_s_semantic_oracle() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());

    for idx in 0..100usize {
        let rel = format!("mod_{idx:05}.py");
        let body = format!(
            "def handle_{idx:05}(x):\n    return x + {idx}\n\nclass Worker{idx:05}:\n    def run(self):\n        return handle_{idx:05}(1)\n"
        );
        write_repo_files(repo.path(), &[(&rel, body.as_bytes())]);
    }
    commit_all(repo.path(), "b-s clean base 100 files");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    // 2 dirty files: mod_00000.py primary + aux_secondary.py secondary (matches B-S top-2 oracle)
    write_repo_files(
        repo.path(),
        &[
            ("mod_00000.py", b"def dirty_handle_primary(x):\n    return x + 999\n"),
            ("aux_secondary.py", b"def aux_helper(x):\n    return x + 1\n"),
        ],
    );

    for mode in [OpenViewMode::Mmap, OpenViewMode::Owned] {
        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode: mode,
                ..FreshnessPolicy::default()
            },
        );
        assert!(matches!(
            sess.state,
            GraphFreshnessState::UsableWithDirtyOverlay { .. }
        ));
        let res = harvest_from_session(
            &sess,
            &HarvestRequest {
                query: "dirty_handle_primary mod_00099".into(),
                short_names: vec!["dirty_handle_primary".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("B-S harvest");
        assert!(res.candidates.len() >= 2);
        assert_eq!(res.candidates[0].rel_path, "mod_00000.py");
        assert_eq!(res.candidates[0].source, CandidateSource::DirtyDelta);
        assert_eq!(res.candidates[1].rel_path, "mod_00099.py");
        assert_eq!(res.candidates[1].source, CandidateSource::BaseSnapshot);
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_pc07_partial_parse_ast_fp_and_option_c1_honesty() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());
    write_repo_files(
        repo.path(),
        &[
            ("src/broken.py", b"def placeholder():\n    return 0\n"),
            ("pkg/was_valid.py", b"def secret_old():\n    return 1\n"),
        ],
    );
    commit_all(repo.path(), "base");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    // Partial python parse error + unsupported ruby + invalid UTF-8 in pkg/was_valid.py
    let bad_utf8: &[u8] = std::hint::black_box(&[0xff, 0xfe, 0x00, 0xba]);
    write_repo_files(
        repo.path(),
        &[
            (
                "src/broken.py",
                b"import missing_ext_mod\n\ndef recovered_before_err():\n    return 1\n\ndef broken_body(:\n",
            ),
            ("scripts/helper.rb", b"def ruby_fn; 1; end\n"),
            ("pkg/was_valid.py", bad_utf8),
        ],
    );

    let sess = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    match &sess.state {
        GraphFreshnessState::UsableWithDirtyOverlay {
            admitted_delta_paths,
            unsupported_or_rejected_dirty_paths,
            ..
        } => {
            assert!(admitted_delta_paths.contains("src/broken.py"));
            assert!(!admitted_delta_paths.contains("scripts/helper.rb"));
            assert!(unsupported_or_rejected_dirty_paths.contains("pkg/was_valid.py"));
        }
        other => panic!("expected UsableWithDirtyOverlay, got {other:?}"),
    }

    let res = harvest_from_session(
        &sess,
        &HarvestRequest {
            short_names: vec![
                "recovered_before_err".into(),
                "ruby_fn".into(),
                "secret_old".into(),
            ],
            ..HarvestRequest::default()
        },
    )
    .expect("harvest partial");
    assert_eq!(res.candidates.len(), 1);
    let c = &res.candidates[0];
    assert_eq!(c.rel_path, "src/broken.py");
    assert_eq!(c.file_capability.as_ref().expect("cap").parse_status, "partial_error");
    assert_eq!(c.matched_symbols.len(), 1);
    assert!(matches!(
        c.matched_symbols[0].ast_fp,
        NodeAstFp::Prefix64PreFilterOnly { .. }
    ));
    assert_eq!(
        c.unresolved_items,
        FileUnresolvedItems::Unavailable {
            known_count: Some(1),
            reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat {
                format_version: 2,
            },
        }
    );
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_pc09_persistence_isolation_zero_manifest_cache_writes() {
    use priornoesis_core::git::derive_worktree_id;
    use priornoesis_storage::GraphWorktreeLayout;
    use repo_harness::{
        commit_all, dir_tree_digest, init_git_repo, publish_live_snapshot, write_repo_files,
    };

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());
    write_repo_files(repo.path(), &[("a.py", b"def keep():\n    return 1\n")]);
    commit_all(repo.path(), "init");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    let wt_id = derive_worktree_id(repo.path()).expect("wt");
    let layout = GraphWorktreeLayout::new(graphs.path(), &wt_id).expect("layout");
    std::fs::write(&layout.ir_cache_file, b"sentinel-ir-cache-v2").expect("write ir cache");
    let before = dir_tree_digest(graphs.path());

    // 1. UsableFresh
    let s1 = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    let _ = harvest_from_session(&s1, &HarvestRequest::default()).expect("harvest");
    assert_eq!(dir_tree_digest(graphs.path()), before);

    // 2. UsableWithDirtyOverlay
    write_repo_files(repo.path(), &[("a.py", b"def keep_dirty():\n    return 2\n")]);
    let s2 = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    let _ = harvest_from_session(&s2, &HarvestRequest::default()).expect("harvest");
    assert_eq!(dir_tree_digest(graphs.path()), before);

    // 3. Stale (RevisionChanged)
    commit_all(repo.path(), "commit2");
    let s3 = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    assert!(s3.active_view().is_none());
    assert_eq!(dir_tree_digest(graphs.path()), before);
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_rc01_concurrent_mutation_revalidation_and_symlink_typechange() {
    use priornoesis_locate::StaleReason;
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());
    write_repo_files(repo.path(), &[("a.py", b"def ok():\n    return 1\n")]);
    commit_all(repo.path(), "init");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    // Observation budget limit -> FreshnessUnavailable::ObservationBudgetExceeded
    write_repo_files(repo.path(), &[("a.py", b"def ok():\n    return 2\n")]);
    let s_obs = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            max_observed_worktree_files: 0,
            ..FreshnessPolicy::default()
        },
    );
    assert!(matches!(
        s_obs.state,
        GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ObservationBudgetExceeded { .. })
    ));

    // Overlay file count limit -> Stale::DirtyDeltaExceedsOverlayBound
    write_repo_files(repo.path(), &[("b.py", b"def b():\n    return 3\n")]);
    let s_bound = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            overlay_budgets: priornoesis_graph::OverlayBudgets {
                max_overlay_files: 1,
                ..priornoesis_graph::OverlayBudgets::default()
            },
            ..FreshnessPolicy::default()
        },
    );
    assert!(matches!(
        s_bound.state,
        GraphFreshnessState::Stale(StaleReason::DirtyDeltaExceedsOverlayBound { .. })
    ));

    // Zero-retry revalidation succeeds when tree stays stable after mutation
    let s_ok = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            max_revalidation_retries: 0,
            ..FreshnessPolicy::default()
        },
    );
    assert!(matches!(s_ok.state, GraphFreshnessState::UsableWithDirtyOverlay { .. }));

    // Symlink typechange fails closed without indexing target
    #[cfg(unix)]
    {
        write_repo_files(repo.path(), &[("secret_target.txt", b"def do_not_read(): pass\n")]);
        std::fs::remove_file(repo.path().join("a.py")).expect("rm a.py");
        std::os::unix::fs::symlink(
            repo.path().join("secret_target.txt"),
            repo.path().join("a.py"),
        )
        .expect("symlink");
        let s_sym = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
        assert!(matches!(
            s_sym.state,
            GraphFreshnessState::Stale(StaleReason::TypeChangeRequiresFullSync { .. })
        ));
    }
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn l2_pc10_tier1a_stage0_stage1_runtime_controls() {
    use priornoesis_locate::StaleReason;
    use repo_harness::{
        commit_all, init_git_repo, publish_live_snapshot, publish_snapshot_with_sig_mask,
        write_repo_files,
    };

    // FS-07: Cargo.toml manifest change under Rust-enabled tier1a-langs
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(
            r.path(),
            &[
                ("Cargo.toml", b"[package]\nname=\"demo\"\nversion=\"0.1.0\"\n"),
                ("src/lib.rs", b"pub fn r() -> i32 { 1 }\n"),
            ],
        );
        commit_all(r.path(), "rust init");
        publish_live_snapshot(r.path(), g.path(), 1);
        write_repo_files(
            r.path(),
            &[("Cargo.toml", b"[package]\nname=\"demo\"\nversion=\"0.2.0\"\n")],
        );
        let s = evaluate_freshness_and_open(r.path(), g.path(), &FreshnessPolicy::default());
        assert_eq!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::ManifestFileChanged {
                rel_path: "Cargo.toml".into(),
            })
        );
    }

    // FS-11: Cross-feature mismatch (valid snapshot sealed under lang-python mask=1 evaluated under tier1a mask=15)
    {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(
            r.path(),
            &[
                ("a.py", b"x = 1\n"),
                ("b.ts", b"export const x = 1;\n"),
            ],
        );
        commit_all(r.path(), "py+ts init");
        publish_snapshot_with_sig_mask(r.path(), g.path(), 1, 1);
        let s11 = evaluate_freshness_and_open(r.path(), g.path(), &FreshnessPolicy::default());
        assert_eq!(
            s11.state,
            GraphFreshnessState::Stale(StaleReason::BaseNotCleanHeadOrConfigMismatch)
        );
    }

    // End-to-end Stage 0 -> Stage 1 across Python, TS, JS, Rust
    let r = TempDir::new().expect("r");
    let g = TempDir::new().expect("g");
    init_git_repo(r.path());
    write_repo_files(
        r.path(),
        &[
            ("py/a.py", b"def py_base():\n    return 1\n"),
            ("ts/b.ts", b"export function tsBase(): number { return 2; }\n"),
        ],
    );
    commit_all(r.path(), "tier1a init");
    publish_live_snapshot(r.path(), g.path(), 1);

    write_repo_files(
        r.path(),
        &[
            ("js/c.js", b"export function jsDirty() { return 3; }\n"),
            ("rs/lib.rs", b"pub fn rs_dirty() -> i32 { 4 }\n"),
        ],
    );
    let sess = evaluate_freshness_and_open(r.path(), g.path(), &FreshnessPolicy::default());
    let res = harvest_from_session(
        &sess,
        &HarvestRequest {
            short_names: vec![
                "py_base".into(),
                "tsBase".into(),
                "jsDirty".into(),
                "rs_dirty".into(),
            ],
            ..HarvestRequest::default()
        },
    )
    .expect("tier1a harvest");
    assert_eq!(res.candidates.len(), 4);
}

#[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
#[test]
fn l2_pc10_all_features_stage0_stage1_controls() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    let r = TempDir::new().expect("r");
    let g = TempDir::new().expect("g");
    init_git_repo(r.path());
    write_repo_files(
        r.path(),
        &[
            ("src/base.py", b"def base_py():\n    return 1\n"),
            ("src/App.java", b"public class App { public void oldJava() {} }\n"),
        ],
    );
    commit_all(r.path(), "all-features base");
    publish_live_snapshot(r.path(), g.path(), 1);

    write_repo_files(
        r.path(),
        &[
            ("src/App.java", b"public class App { public void dirtyJava() {} }\n"),
            ("src/Svc.cs", b"public class Svc { public void DirtyCs() {} }\n"),
            ("src/mod.c", b"int dirty_c_fn(void) { return 1; }\n"),
            ("src/mod_cpp.cpp", b"int dirty_cpp_fn() { return 2; }\n"),
            ("scripts/job.sh", b"#!/usr/bin/env bash\ndirty_bash_fn() {\n  echo ok\n}\n"),
            ("src/Main.kt", b"fun dirtyKt(): Int = 3\n"),
            ("src/Main.swift", b"func dirtySwift() -> Int { return 4 }\n"),
        ],
    );
    let sess = evaluate_freshness_and_open(r.path(), g.path(), &FreshnessPolicy::default());
    let res = harvest_from_session(
        &sess,
        &HarvestRequest {
            short_names: vec![
                "base_py".into(),
                "dirtyJava".into(),
                "DirtyCs".into(),
                "dirty_c_fn".into(),
                "dirty_cpp_fn".into(),
                "dirty_bash_fn".into(),
                "dirtyKt".into(),
                "dirtySwift".into(),
            ],
            ..HarvestRequest::default()
        },
    )
    .expect("all-features harvest");
    assert_eq!(res.candidates.len(), 8);
}

#[test]
fn l2_succ_adj02_s02_provenance_authority_separation_and_external_rejection() {
    use priornoesis_storage::GraphWorktreeLayout;

    let base_owned = compile_owned_from_ir(
        vec![make_summary("src/a.py", "src.a")],
        vec![
            make_ir_node("src/a.py::<module>#module", "src/a.py", "src.a", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("src/a.py::fn_a#function", "src/a.py", "src.a", "fn_a", "function", 1, 3, NodeIdentityKind::Symbol),
        ],
        vec![],
        1,
        0x11,
    );

    // 1. ValidatedImmutableSnapshot from OwnedCsrView
    let owned_handle = HarvestViewHandle::for_immutable_owned(&base_owned);
    let owned_res = harvest_with_handle(
        &owned_handle,
        &HarvestRequest {
            short_names: vec!["fn_a".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("owned harvest");
    assert_eq!(
        owned_res.provenance.authority,
        HarvestProvenanceAuthority::ValidatedImmutableSnapshot
    );
    assert_eq!(owned_res.provenance.freshness_state_kind, None);
    assert_eq!(owned_res.diagnostics.freshness_state_kind, None);
    assert_eq!(
        owned_res.provenance.topology_completeness,
        TopologyCompleteness::CompleteCleanSnapshot
    );

    // 2. ValidatedImmutableSnapshot from MmapCsrView
    let tmp = TempDir::new().expect("tmp mmap");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod tmp");
    }
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt-s02").expect("layout");
    std::fs::create_dir_all(&layout.snapshots_dir).expect("mkdir snapshots");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&layout.worktree_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod wt");
        std::fs::set_permissions(&layout.snapshots_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod snaps");
    }
    let ir_mmap = GraphIr {
        files: [("src/a.py".to_string(), make_summary("src/a.py", "src.a"))].into_iter().collect(),
        nodes: [
            (
                "src/a.py::<module>#module".to_string(),
                std::sync::Arc::new(make_ir_node("src/a.py::<module>#module", "src/a.py", "src.a", "<module>", "module", 1, 5, NodeIdentityKind::Module)),
            ),
            (
                "src/a.py::fn_a#function".to_string(),
                std::sync::Arc::new(make_ir_node("src/a.py::fn_a#function", "src/a.py", "src.a", "fn_a", "function", 1, 3, NodeIdentityKind::Symbol)),
            ),
        ]
        .into_iter()
        .collect(),
        edges: BTreeSet::new(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    };
    let snap = compile_graph_ir_to_csr(
        &ir_mmap,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
    )
    .expect("compile mmap");
    let (bytes, hdr) = serialize_framed_snapshot(&snap).expect("serialize");
    let snap_path = layout.snapshot_path(1);
    std::fs::write(&snap_path, &bytes).expect("write snap");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snap_path, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    }
    let manifest = priornoesis_storage::GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: hdr.format_version,
        abi_flags: hdr.abi_flags,
        builder_semantics_ver: priornoesis_graph::CURRENT_BUILDER_SEMANTICS_VER,
        payload_blake3: priornoesis_graph::compute_external_view_content_binding(&base_owned)[..0].to_string() + &{
            hdr.payload_blake3.iter().map(|b| format!("{b:02x}")).collect::<String>()
        },
        git_oid_len: 0,
        git_head_oid_hex: String::new(),
        dirty_sig_hex: "00".repeat(16),
        built_at_unix: 1_700_000_000,
        file_count: snap.files.len() as u32,
        node_count: snap.nodes.len() as u32,
        edge_count: snap.out_edges.len() as u32,
        ast_coverage_bps: hdr.ast_coverage_bps,
    };
    std::fs::write(
        &layout.manifest_file,
        manifest.to_bounded_json_bytes().expect("manifest"),
    )
    .expect("write manifest");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&layout.manifest_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod manifest");
    }
    // SAFETY: 0400 immutable snapshot for unit test.
    let mmap_view = unsafe { MmapCsrView::open_latest(&layout) }.expect("mmap view");
    let mmap_handle = HarvestViewHandle::for_immutable_mmap(&mmap_view);
    assert_eq!(
        mmap_handle.summary().authority,
        HarvestProvenanceAuthority::ValidatedImmutableSnapshot
    );
    assert_eq!(mmap_handle.summary().freshness_state_kind, None);
    let mmap_res = harvest_with_handle(
        &mmap_handle,
        &HarvestRequest {
            short_names: vec!["fn_a".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("mmap harvest");
    assert_eq!(mmap_res.candidates.len(), 1);

    // 3. External MinimalExternalView composed vs clean vs +delta: rejection
    let ext_clean = MinimalExternalView {
        gen_id: "ext-clean-1".into(),
        files: vec!["src/a.py".into()],
        nodes: vec![GraphNodeRef {
            id: NodeId(0),
            file_id: FileId(0),
            canonical_key: "src/a.py::fn_a#function".into(),
            name: "fn_a".into(),
            kind: "function".into(),
            start_line: 1,
            end_line: 3,
        }],
    };
    let ext_delta = MinimalExternalView {
        gen_id: "ext-delta-1".into(),
        files: vec!["src/b.py".into()],
        nodes: vec![GraphNodeRef {
            id: NodeId(0),
            file_id: FileId(0),
            canonical_key: "src/b.py::fn_b#function".into(),
            name: "fn_b".into(),
            kind: "function".into(),
            start_line: 1,
            end_line: 3,
        }],
    };
    let ext_clean_handle = HarvestViewHandle::for_unverified_external_view(&ext_clean).expect("ext");
    assert_eq!(
        ext_clean_handle.summary().authority,
        HarvestProvenanceAuthority::UnverifiedExternalView
    );
    assert_eq!(ext_clean_handle.summary().freshness_state_kind, None);

    let ext_composed = BasePlusDeltaView::from_views(
        ext_clean,
        ext_delta,
        BTreeSet::from(["src/b.py".to_string()]),
        BTreeSet::new(),
        "aa".repeat(16),
        1,
        1,
    )
    .expect("ext composed");
    assert!(!ext_composed.is_native_csr_backed());

    // Passing +delta: view to for_unverified_external_view fails closed
    assert!(matches!(
        HarvestViewHandle::for_unverified_external_view(&ext_composed).err(),
        Some(HarvestError::ComposedDirtyViewRejectedAsClean { .. })
    ));

    // Passing external BasePlusDeltaView to for_composed_view preserves UnverifiedExternalView + clears paths
    let ext_comp_handle = HarvestViewHandle::for_composed_view(&ext_composed);
    assert_eq!(
        ext_comp_handle.summary().authority,
        HarvestProvenanceAuthority::UnverifiedExternalView
    );
    assert_eq!(ext_comp_handle.summary().freshness_state_kind, None);
    assert_eq!(
        ext_comp_handle.summary().topology_completeness,
        TopologyCompleteness::UnverifiedExternalView
    );
    assert!(ext_comp_handle.summary().admitted_delta_paths.is_empty());
    assert!(ext_comp_handle.summary().shadowed_base_paths.is_empty());

    // Native BasePlusDeltaView with for_composed_view yields ValidatedImmutableSnapshot + freshness_state_kind=None
    let delta_owned = compile_owned_from_ir(
        vec![make_summary("src/b.py", "src.b")],
        vec![
            make_ir_node("src/b.py::<module>#module", "src/b.py", "src.b", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("src/b.py::fn_b#function", "src/b.py", "src.b", "fn_b", "function", 1, 3, NodeIdentityKind::Symbol),
        ],
        vec![],
        0,
        0,
    );
    let native_comp = BasePlusDeltaView::from_owned_base(
        base_owned,
        delta_owned,
        BTreeSet::from(["src/b.py".to_string()]),
        BTreeSet::new(),
        "bb".repeat(16),
        1,
        1,
    )
    .expect("native comp");
    let native_comp_handle = HarvestViewHandle::for_composed_view(&native_comp);
    assert_eq!(
        native_comp_handle.summary().authority,
        HarvestProvenanceAuthority::ValidatedImmutableSnapshot
    );
    assert_eq!(native_comp_handle.summary().freshness_state_kind, None);
}

#[test]
fn l2_succ_adj03_hard_budget_ceilings_and_input_byte_caps() {
    // 1. FreshnessPolicy hard upper ceilings
    assert!(matches!(
        FreshnessPolicy {
            max_observed_worktree_files: HARD_MAX_OBSERVED_WORKTREE_FILES + 1,
            ..FreshnessPolicy::default()
        }
        .validate(),
        Err(UnavailableReason::ObservationBudgetExceeded { .. })
    ));
    assert!(matches!(
        FreshnessPolicy {
            max_observed_source_bytes: HARD_MAX_OBSERVED_SOURCE_BYTES + 1,
            ..FreshnessPolicy::default()
        }
        .validate(),
        Err(UnavailableReason::ObservationBudgetExceeded { .. })
    ));
    assert!(matches!(
        FreshnessPolicy {
            max_revalidation_retries: HARD_MAX_REVALIDATION_RETRIES + 1,
            ..FreshnessPolicy::default()
        }
        .validate(),
        Err(UnavailableReason::ObservationBudgetExceeded { .. })
    ));

    // When adapters are enabled, evaluate_freshness_and_open enforces policy.validate() upfront
    #[cfg(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    ))]
    {
        let tmp = TempDir::new().expect("tmp");
        let sess = evaluate_freshness_and_open(
            tmp.path(),
            tmp.path(),
            &FreshnessPolicy {
                max_observed_worktree_files: HARD_MAX_OBSERVED_WORKTREE_FILES + 1,
                ..FreshnessPolicy::default()
            },
        );
        assert!(matches!(
            sess.state,
            GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ObservationBudgetExceeded { .. })
        ));
    }

    // 2. HarvestBudgets hard upper ceilings & request pre-normalization caps
    let view = compile_owned_from_ir(
        vec![make_summary("src/a.py", "src.a")],
        vec![
            make_ir_node("src/a.py::<module>#module", "src/a.py", "src.a", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("src/a.py::fn_a#function", "src/a.py", "src.a", "fn_a", "function", 1, 3, NodeIdentityKind::Symbol),
        ],
        vec![],
        1,
        1,
    );
    let handle = HarvestViewHandle::for_immutable_owned(&view);

    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                budgets: HarvestBudgets {
                    wide_limit: HARD_MAX_WIDE_LIMIT + 1,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "wide_limit",
            ..
        })
    ));
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                budgets: HarvestBudgets {
                    max_result_dto_estimated_bytes: HARD_MAX_RESULT_DTO_BYTES + 1,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_result_dto_estimated_bytes",
            ..
        })
    ));

    // max_scope_prefix_bytes cap
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                scope_prefix: Some("a".repeat(HARD_MAX_SCOPE_PREFIX_BYTES + 1)),
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_scope_prefix_bytes",
            ..
        })
    ));

    // max_total_input_bytes pre-normalization cap
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                short_names: vec!["x".repeat(HARD_MAX_TOTAL_INPUT_BYTES / 2 + 1), "y".repeat(HARD_MAX_TOTAL_INPUT_BYTES / 2 + 1)],
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_total_input_bytes",
            ..
        })
    ));

    // Duplicate items rejected BEFORE BTreeSet deduplication!
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                short_names: vec!["dup".into(), "dup".into(), "dup".into()],
                budgets: HarvestBudgets {
                    max_input_items_per_field: 2,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_input_items_per_field(short_names)",
            actual: 3,
            limit: 2,
        })
    ));
}

#[test]
fn l2_succ_adj03_s03_returned_string_bytes_dto_budget_enforced() {
    let view = compile_owned_from_ir(
        vec![make_summary("pkg/very_long_module_path_segment_for_budget_accounting.py", "pkg.long")],
        vec![
            make_ir_node(
                "pkg/very_long_module_path_segment_for_budget_accounting.py::<module>#module",
                "pkg/very_long_module_path_segment_for_budget_accounting.py",
                "pkg.long",
                "<module>",
                "module",
                1,
                5,
                NodeIdentityKind::Module,
            ),
            make_ir_node(
                "pkg/very_long_module_path_segment_for_budget_accounting.py::alpha_fn#function",
                "pkg/very_long_module_path_segment_for_budget_accounting.py",
                "pkg.long",
                "alpha_fn",
                "function",
                1,
                5,
                NodeIdentityKind::Symbol,
            ),
        ],
        vec![],
        1,
        1,
    );
    let handle = HarvestViewHandle::for_immutable_owned(&view);

    // Tight ceiling that exceeds only because fixed result + provenance + candidate strings are counted.
    let err = harvest_with_handle(
        &handle,
        &HarvestRequest {
            short_names: vec!["alpha_fn".into()],
            budgets: HarvestBudgets {
                max_result_dto_estimated_bytes: 280,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect_err("tight DTO byte budget must fail");
    assert!(matches!(
        err,
        HarvestError::BudgetExceeded {
            resource: "max_result_dto_estimated_bytes",
            ..
        }
    ));

    // Succeeds once above measured returned string + struct overhead.
    let ok = harvest_with_handle(
        &handle,
        &HarvestRequest {
            short_names: vec!["alpha_fn".into()],
            budgets: HarvestBudgets {
                max_result_dto_estimated_bytes: 4096,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect("generous DTO byte budget passes");
    assert_eq!(ok.candidates.len(), 1);
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_succ_adj02_owned_and_mmap_session_harvest_and_non_usable_rejection() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());
    write_repo_files(repo.path(), &[("a.py", b"def entry_py():\n    return 1\n")]);
    commit_all(repo.path(), "base");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    for mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let sess_fresh = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode: mode,
                ..FreshnessPolicy::default()
            },
        );
        let res_fresh = harvest_from_session(
            &sess_fresh,
            &HarvestRequest {
                short_names: vec!["entry_py".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("fresh session harvest");
        assert_eq!(
            res_fresh.provenance.authority,
            HarvestProvenanceAuthority::VerifiedStage0Session
        );
        assert_eq!(
            res_fresh.diagnostics.freshness_state_kind,
            Some(FreshnessStateKind::UsableFresh)
        );
    }

    write_repo_files(repo.path(), &[("a.py", b"def entry_dirty():\n    return 2\n")]);
    for mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let sess_dirty = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode: mode,
                ..FreshnessPolicy::default()
            },
        );
        let res_dirty = harvest_from_session(
            &sess_dirty,
            &HarvestRequest {
                short_names: vec!["entry_dirty".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("dirty session harvest");
        assert_eq!(
            res_dirty.provenance.authority,
            HarvestProvenanceAuthority::VerifiedStage0Session
        );
        assert_eq!(
            res_dirty.diagnostics.freshness_state_kind,
            Some(FreshnessStateKind::UsableWithDirtyOverlay)
        );
    }

    // Stale session rejects harvest_from_session cleanly.
    commit_all(repo.path(), "commit2");
    let sess_stale = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    let err = harvest_from_session(&sess_stale, &HarvestRequest::default())
        .expect_err("stale session must fail");
    assert_eq!(err, HarvestError::SessionNotUsable(FreshnessStateKind::Stale));
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_succ_adj04_usable_fresh_and_overlay_concurrent_mutation_hooks() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};

    // 1. UsableFresh concurrent mutation hook: 0 retries -> ConcurrentWorktreeChange
    let repo1 = TempDir::new().expect("repo1");
    let graphs1 = TempDir::new().expect("graphs1");
    init_git_repo(repo1.path());
    write_repo_files(repo1.path(), &[("a.py", b"def v1():\n    return 1\n")]);
    commit_all(repo1.path(), "v1");
    publish_live_snapshot(repo1.path(), graphs1.path(), 1);

    let mut mutated_once = false;
    let sess1 = evaluate_freshness_and_open_with_hook(
        repo1.path(),
        graphs1.path(),
        &FreshnessPolicy {
            max_revalidation_retries: 0,
            ..FreshnessPolicy::default()
        },
        |_attempt| {
            if !mutated_once {
                mutated_once = true;
                write_repo_files(repo1.path(), &[("a.py", b"def v2_race():\n    return 2\n")]);
            }
        },
    );
    assert!(matches!(
        sess1.state,
        GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ConcurrentWorktreeChange(_))
    ));

    // Same setup with 1 retry recovers cleanly into UsableWithDirtyOverlay on retry
    let repo1b = TempDir::new().expect("repo1b");
    let graphs1b = TempDir::new().expect("graphs1b");
    init_git_repo(repo1b.path());
    write_repo_files(repo1b.path(), &[("a.py", b"def v1():\n    return 1\n")]);
    commit_all(repo1b.path(), "v1");
    publish_live_snapshot(repo1b.path(), graphs1b.path(), 1);

    let mut race_once = false;
    let sess1b = evaluate_freshness_and_open_with_hook(
        repo1b.path(),
        graphs1b.path(),
        &FreshnessPolicy {
            max_revalidation_retries: 1,
            ..FreshnessPolicy::default()
        },
        |attempt| {
            if attempt == 0 && !race_once {
                race_once = true;
                write_repo_files(repo1b.path(), &[("a.py", b"def v2_race():\n    return 2\n")]);
            }
        },
    );
    assert!(matches!(sess1b.state, GraphFreshnessState::UsableWithDirtyOverlay { .. }));

    // 2. UsableWithDirtyOverlay concurrent mutation hook
    let repo2 = TempDir::new().expect("repo2");
    let graphs2 = TempDir::new().expect("graphs2");
    init_git_repo(repo2.path());
    write_repo_files(repo2.path(), &[("a.py", b"def base_fn():\n    return 1\n")]);
    commit_all(repo2.path(), "base");
    publish_live_snapshot(repo2.path(), graphs2.path(), 1);
    write_repo_files(repo2.path(), &[("a.py", b"def dirty_1():\n    return 2\n")]);

    let sess2 = evaluate_freshness_and_open_with_hook(
        repo2.path(),
        graphs2.path(),
        &FreshnessPolicy {
            max_revalidation_retries: 0,
            ..FreshnessPolicy::default()
        },
        |_attempt| {
            write_repo_files(repo2.path(), &[("a.py", b"def dirty_race():\n    return 3\n")]);
        },
    );
    assert!(matches!(
        sess2.state,
        GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ConcurrentWorktreeChange(_))
    ));
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_succ_adj04_same_generation_id_payload_replacement_rejected() {
    use priornoesis_core::git::derive_worktree_id;
    use priornoesis_graph::scanner::{
        scan_workspace_worktree_with_options, ScanHooks, ScanOptions, RESOLUTION_PROFILE_ID_V1,
    };
    use priornoesis_graph::{WorkspaceGraphBuilder, CURRENT_BUILDER_SEMANTICS_VER};
    use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
    use repo_harness::{
        commit_all, init_git_repo, publish_live_snapshot, set_mode_0400, set_mode_0600,
        write_repo_files,
    };

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());
    write_repo_files(repo.path(), &[("a.py", b"def one():\n    return 1\n")]);
    commit_all(repo.path(), "one");
    let layout = publish_live_snapshot(repo.path(), graphs.path(), 1);

    // Prepare a different valid CSR snapshot with the SAME generation_id=1.
    let mut alt_dir = TempDir::new().expect("alt");
    init_git_repo(alt_dir.path());
    write_repo_files(alt_dir.path(), &[("a.py", b"def two_different_payload():\n    return 2\n")]);
    commit_all(alt_dir.path(), "two");
    let alt_snap = scan_workspace_worktree_with_options(
        alt_dir.path(),
        &ScanHooks::default(),
        ScanOptions::default(),
    )
    .expect("alt scan");
    let alt_builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &alt_snap.sources,
        &alt_snap.manifests,
    )
    .expect("alt ir");
    let alt_csr = compile_graph_ir_to_csr(
        &alt_builder.into_graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: alt_snap.digest.git_oid_len,
            git_head_oid: alt_snap.digest.git_head_oid,
            dirty_sig: alt_snap.digest.dirty_sig,
            built_at_unix: 1_700_000_000,
        },
    )
    .expect("alt csr");
    let (alt_bytes, alt_hdr) = serialize_framed_snapshot(&alt_csr).expect("alt ser");
    let alt_payload_hex: String = alt_hdr.payload_blake3.iter().map(|b| format!("{b:02x}")).collect();
    let alt_manifest = GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: alt_hdr.format_version,
        abi_flags: alt_hdr.abi_flags,
        builder_semantics_ver: CURRENT_BUILDER_SEMANTICS_VER,
        payload_blake3: alt_payload_hex,
        git_oid_len: alt_hdr.git_oid_len,
        git_head_oid_hex: String::new(),
        dirty_sig_hex: "00".repeat(16),
        built_at_unix: alt_hdr.built_at_unix,
        file_count: alt_csr.files.len() as u32,
        node_count: alt_csr.nodes.len() as u32,
        edge_count: alt_csr.out_edges.len() as u32,
        ast_coverage_bps: alt_hdr.ast_coverage_bps,
    };
    let _ = (&mut alt_dir, RESOLUTION_PROFILE_ID_V1, derive_worktree_id(repo.path()).expect("wt"));

    // Hook replaces BOTH snapshot bytes (same generation_id=1!) AND manifest payload_blake3 before revalidation.
    let snap_path = layout.snapshot_path(1);
    let manifest_path = layout.manifest_file.clone();
    let sess = evaluate_freshness_and_open_with_hook(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Mmap,
            max_revalidation_retries: 0,
            ..FreshnessPolicy::default()
        },
        |_attempt| {
            set_mode_0600(&snap_path);
            std::fs::remove_file(&snap_path).expect("unlink old gen-000001");
            std::fs::write(&snap_path, &alt_bytes).expect("write replacement gen-000001");
            set_mode_0400(&snap_path);
            set_mode_0600(&manifest_path);
            std::fs::write(
                &manifest_path,
                alt_manifest.to_bounded_json_bytes().expect("alt manifest json"),
            )
            .expect("overwrite manifest");
        },
    );
    assert!(matches!(
        sess.state,
        GraphFreshnessState::FreshnessUnavailable(UnavailableReason::ConcurrentWorktreeChange(_))
    ));
    assert!(sess.active_view().is_none());
    let _ = GraphWorktreeLayout::new(graphs.path(), "dummy");
}

#[test]
fn l2_final_rc01_bounded_file_navigation_harvest_owned_mmap_and_no_full_scan() {
    use priornoesis_storage::GraphWorktreeLayout;

    let mut base_files = vec![make_summary("pkg/alpha_many.py", "pkg.alpha_many")];
    base_files.push(make_summary("pkg/beta_small.py", "pkg.beta_small"));
    base_files.push(make_summary("pkg/deleted.py", "pkg.deleted"));

    let mut base_nodes = vec![make_ir_node(
        "pkg/alpha_many.py::<module>#module",
        "pkg/alpha_many.py",
        "pkg.alpha_many",
        "<module>",
        "module",
        1,
        2500,
        NodeIdentityKind::Module,
    )];
    for i in 0..2000u32 {
        let name = format!("sym_{i:04}");
        let ck = format!("pkg/alpha_many.py::{name}#function");
        base_nodes.push(make_ir_node(
            &ck,
            "pkg/alpha_many.py",
            "pkg.alpha_many",
            &name,
            "function",
            i + 2,
            i + 3,
            NodeIdentityKind::Symbol,
        ));
    }
    base_nodes.push(make_ir_node(
        "pkg/beta_small.py::<module>#module",
        "pkg/beta_small.py",
        "pkg.beta_small",
        "<module>",
        "module",
        1,
        5,
        NodeIdentityKind::Module,
    ));
    base_nodes.push(make_ir_node(
        "pkg/beta_small.py::beta_old#function",
        "pkg/beta_small.py",
        "pkg.beta_small",
        "beta_old",
        "function",
        2,
        4,
        NodeIdentityKind::Symbol,
    ));
    base_nodes.push(make_ir_node(
        "pkg/deleted.py::<module>#module",
        "pkg/deleted.py",
        "pkg.deleted",
        "<module>",
        "module",
        1,
        5,
        NodeIdentityKind::Module,
    ));
    base_nodes.push(make_ir_node(
        "pkg/deleted.py::dead_fn#function",
        "pkg/deleted.py",
        "pkg.deleted",
        "dead_fn",
        "function",
        2,
        4,
        NodeIdentityKind::Symbol,
    ));

    let ir = GraphIr {
        files: base_files.into_iter().map(|f| (f.rel_path.clone(), f)).collect(),
        nodes: base_nodes.into_iter().map(|n| (n.canonical_key.clone(), std::sync::Arc::new(n))).collect(),
        edges: BTreeSet::new(),
        unresolved_references: BTreeSet::new(),
        dependencies: Default::default(),
        go_file_ownership_meta: BTreeMap::new(),
    };
    let snap = compile_graph_ir_to_csr(
        &ir,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_700_000_000,
        },
    )
    .expect("compile 2k snap");
    let (snap_bytes, hdr) = serialize_framed_snapshot(&snap).expect("serialize");

    let owned_base = OwnedCsrView::from_bytes(&snap_bytes).expect("owned_base");
    let tmp = TempDir::new().expect("tmp mmap");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod tmp");
    }
    let layout = GraphWorktreeLayout::new(tmp.path(), "wt-final-rc01").expect("layout");
    std::fs::create_dir_all(&layout.snapshots_dir).expect("mkdir snaps");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&layout.worktree_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod wt");
        std::fs::set_permissions(&layout.snapshots_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod snaps");
    }
    let snap_path = layout.snapshot_path(1);
    std::fs::write(&snap_path, &snap_bytes).expect("write snap");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snap_path, std::fs::Permissions::from_mode(0o400)).expect("chmod snap");
    }
    let payload_hex: String = hdr.payload_blake3.iter().map(|b| format!("{b:02x}")).collect();
    let manifest = priornoesis_storage::GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: hdr.format_version,
        abi_flags: hdr.abi_flags,
        builder_semantics_ver: priornoesis_graph::CURRENT_BUILDER_SEMANTICS_VER,
        payload_blake3: payload_hex,
        git_oid_len: 0,
        git_head_oid_hex: String::new(),
        dirty_sig_hex: "00".repeat(16),
        built_at_unix: 1_700_000_000,
        file_count: snap.files.len() as u32,
        node_count: snap.nodes.len() as u32,
        edge_count: snap.out_edges.len() as u32,
        ast_coverage_bps: hdr.ast_coverage_bps,
    };
    std::fs::write(
        &layout.manifest_file,
        manifest.to_bounded_json_bytes().expect("manifest"),
    )
    .expect("write manifest");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&layout.manifest_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod manifest");
    }
    // SAFETY: 0400 immutable snapshot in isolated test dir.
    let mmap_base = unsafe { MmapCsrView::open_latest(&layout) }.expect("mmap_base");

    // 1. Spy view wrapping OwnedCsrView verifying harvest_with_handle calls symbols_in_file ZERO times!
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CountingSpyView<'a> {
        inner: &'a OwnedCsrView,
        symbols_in_file_calls: AtomicUsize,
    }
    impl<'a> GraphIndexView for CountingSpyView<'a> {
        fn generation_id(&self) -> &str { self.inner.generation_id() }
        fn source_revision(&self) -> Option<&str> { self.inner.source_revision() }
        fn node_count(&self) -> usize { self.inner.node_count() }
        fn edge_count(&self) -> usize { self.inner.edge_count() }
        fn lookup_symbol(&self, ck: &str) -> Option<GraphNodeRef> { self.inner.lookup_symbol(ck) }
        fn symbols_in_file(&self, rel: &str) -> Vec<GraphNodeRef> {
            self.symbols_in_file_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.symbols_in_file(rel)
        }
        fn file_id(&self, rel: &str) -> Option<FileId> { self.inner.file_id(rel) }
        fn representative_symbol_in_file(&self, rel: &str) -> Option<GraphNodeRef> {
            self.inner.representative_symbol_in_file(rel)
        }
        fn incoming_edges(&self, n: NodeId) -> Vec<GraphEdgeRef> { self.inner.incoming_edges(n) }
        fn outgoing_edges(&self, n: NodeId) -> Vec<GraphEdgeRef> { self.inner.outgoing_edges(n) }
        fn search_terms(&self, t: &[String], l: usize) -> Vec<SearchHit> { self.inner.search_terms(t, l) }
        fn file_capability(&self, r: &str) -> Option<FileCapability> { self.inner.file_capability(r) }
        fn capabilities(&self) -> GraphViewCapabilities { self.inner.capabilities() }
        fn file_count(&self) -> usize { self.inner.file_count() }
        fn file_path(&self, fid: FileId) -> Option<String> { self.inner.file_path(fid) }
        fn files(&self) -> Vec<String> { self.inner.files() }
        fn files_with_prefix(&self, p: &str, l: usize) -> Vec<String> { self.inner.files_with_prefix(p, l) }
        fn node_by_id(&self, n: NodeId) -> Option<GraphNodeRef> { self.inner.node_by_id(n) }
        fn lookup_symbols_by_name(&self, name: &str, l: usize) -> Vec<GraphNodeRef> {
            self.inner.lookup_symbols_by_name(name, l)
        }
        fn lookup_symbols_by_prefix(&self, p: &str, l: usize) -> Vec<GraphNodeRef> {
            self.inner.lookup_symbols_by_prefix(p, l)
        }
    }

    let spy = CountingSpyView {
        inner: &owned_base,
        symbols_in_file_calls: AtomicUsize::new(0),
    };
    let spy_handle = HarvestViewHandle::for_unverified_external_view(&spy).expect("spy handle");
    // Reset counter after external handle content binding; harvest_with_handle must make ZERO calls.
    spy.symbols_in_file_calls.store(0, Ordering::SeqCst);
    let spy_res = harvest_with_handle(
        &spy_handle,
        &HarvestRequest {
            file_paths: vec!["pkg/alpha_many.py".into()],
            path_prefixes: vec!["pkg/beta".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("spy bounded harvest must succeed without symbols_in_file");
    assert_eq!(spy.symbols_in_file_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy_res.candidates.len(), 2);
    assert_eq!(spy_res.candidates[0].file_id, Some(FileId(0)));
    assert_eq!(spy_res.candidates[0].matched_symbols.len(), 1);
    assert_eq!(
        spy_res.candidates[0].matched_symbols[0].canonical_key,
        "pkg/alpha_many.py::sym_0000#function"
    );

    // 2. Composed Owned & Mmap views on 2k-symbol base + delta overlay via ValidatedImmutableSnapshot handle
    let make_delta = || {
        compile_owned_from_ir(
            vec![make_summary("pkg/beta_small.py", "pkg.beta_small")],
            vec![
                make_ir_node("pkg/beta_small.py::<module>#module", "pkg/beta_small.py", "pkg.beta_small", "<module>", "module", 1, 5, NodeIdentityKind::Module),
                make_ir_node("pkg/beta_small.py::beta_fresh#function", "pkg/beta_small.py", "pkg.beta_small", "beta_fresh", "function", 2, 4, NodeIdentityKind::Symbol),
            ],
            vec![],
            0,
            0,
        )
    };
    let shadowed = BTreeSet::from(["pkg/beta_small.py".to_string(), "pkg/deleted.py".to_string()]);
    let comp_owned = BasePlusDeltaView::from_owned_base(
        owned_base,
        make_delta(),
        shadowed.clone(),
        BTreeSet::new(),
        "77".repeat(16),
        1,
        1,
    )
    .expect("comp_owned");
    let comp_mmap = BasePlusDeltaView::from_mmap_base(
        mmap_base,
        make_delta(),
        shadowed,
        BTreeSet::new(),
        "77".repeat(16),
        1,
        1,
    )
    .expect("comp_mmap");

    let owned_res = harvest_with_handle(
        &HarvestViewHandle::for_composed_view(&comp_owned),
        &HarvestRequest {
            file_paths: vec!["pkg/alpha_many.py".into(), "pkg/deleted.py".into()],
            path_prefixes: vec!["pkg/".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("comp owned harvest");
    let mmap_res = harvest_with_handle(
        &HarvestViewHandle::for_composed_view(&comp_mmap),
        &HarvestRequest {
            file_paths: vec!["pkg/alpha_many.py".into(), "pkg/deleted.py".into()],
            path_prefixes: vec!["pkg/".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("comp mmap harvest");

    assert_eq!(owned_res.candidates, mmap_res.candidates);
    assert_eq!(owned_res.candidates.len(), 2);
    assert_eq!(owned_res.candidates[0].rel_path, "pkg/alpha_many.py");
    assert_eq!(owned_res.candidates[0].file_id, Some(FileId(2_147_483_648)));
    assert_eq!(owned_res.candidates[0].source, CandidateSource::BaseSnapshot);
    assert_eq!(owned_res.candidates[0].matched_symbols.len(), 1);
    assert_eq!(
        owned_res.candidates[0].matched_symbols[0].canonical_key,
        "pkg/alpha_many.py::sym_0000#function"
    );
    assert_eq!(owned_res.candidates[1].rel_path, "pkg/beta_small.py");
    assert_eq!(owned_res.candidates[1].file_id, Some(FileId(1_073_741_824)));
    assert_eq!(owned_res.candidates[1].source, CandidateSource::DirtyDelta);
}

#[test]
fn l2_final_rc02_harvest_collector_intermediate_retained_byte_rejection() {
    assert_eq!(HARD_MAX_INTERMEDIATE_RETAINED_BYTES, 8 * 1024 * 1024);

    let mut summaries = Vec::new();
    let mut nodes = Vec::new();
    for i in 0..10u32 {
        let p = format!("src/long_retained_budget_module_name_{i:02}.py");
        let m = format!("src.long_retained_budget_module_name_{i:02}");
        summaries.push(make_summary(&p, &m));
        nodes.push(make_ir_node(
            &format!("{p}::<module>#module"),
            &p,
            &m,
            "<module>",
            "module",
            1,
            5,
            NodeIdentityKind::Module,
        ));
        nodes.push(make_ir_node(
            &format!("{p}::shared_sym_{i:02}#function"),
            &p,
            &m,
            "shared_sym",
            "function",
            2,
            4,
            NodeIdentityKind::Symbol,
        ));
    }
    let view = compile_owned_from_ir(summaries, nodes, vec![], 1, 1);
    let handle = HarvestViewHandle::for_immutable_owned(&view);

    // 1. Validation rejects ceiling above HARD_MAX_INTERMEDIATE_RETAINED_BYTES
    assert!(matches!(
        harvest_with_handle(
            &handle,
            &HarvestRequest {
                budgets: HarvestBudgets {
                    max_intermediate_retained_bytes: HARD_MAX_INTERMEDIATE_RETAINED_BYTES + 1,
                    ..HarvestBudgets::default()
                },
                ..HarvestRequest::default()
            },
        ),
        Err(HarvestError::BudgetExceeded {
            resource: "max_intermediate_retained_bytes",
            ..
        })
    ));

    // 2. Collector fails incrementally on max_intermediate_retained_bytes EVEN WHEN wide_limit=2 and max_result_dto_estimated_bytes=1MiB
    let err = harvest_with_handle(
        &handle,
        &HarvestRequest {
            short_names: vec!["shared_sym".into()],
            budgets: HarvestBudgets {
                wide_limit: 2,
                max_intermediate_retained_bytes: 512,
                max_result_dto_estimated_bytes: 1_048_576,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect_err("HarvestCollector must reject excess intermediate retained bytes before final DTO");
    assert!(matches!(
        err,
        HarvestError::BudgetExceeded {
            resource: "max_intermediate_retained_bytes",
            limit: 512,
            ..
        }
    ));

    // 3. Raising intermediate budget lets Collector finish and truncate to wide_limit=2 cleanly;
    //    separately constraining max_result_dto_estimated_bytes catches final DTO bytes.
    let ok = harvest_with_handle(
        &handle,
        &HarvestRequest {
            short_names: vec!["shared_sym".into()],
            budgets: HarvestBudgets {
                wide_limit: 2,
                max_intermediate_retained_bytes: 65_536,
                max_result_dto_estimated_bytes: 1_048_576,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect("sufficient intermediate budget succeeds");
    assert_eq!(ok.candidates.len(), 2);
    assert_eq!(ok.diagnostics.truncated_count, 8);

    let dto_err = harvest_with_handle(
        &handle,
        &HarvestRequest {
            short_names: vec!["shared_sym".into()],
            budgets: HarvestBudgets {
                wide_limit: 2,
                max_intermediate_retained_bytes: 65_536,
                max_result_dto_estimated_bytes: 400,
                ..HarvestBudgets::default()
            },
            ..HarvestRequest::default()
        },
    )
    .expect_err("tight final DTO budget fails separately");
    assert!(matches!(
        dto_err,
        HarvestError::BudgetExceeded {
            resource: "max_result_dto_estimated_bytes",
            ..
        }
    ));
}

#[test]
fn l2_final_rc03_unverified_external_composed_attribution_honesty() {
    struct LexicalExternalView {
        gen_id: String,
        files: Vec<String>,
        nodes: Vec<GraphNodeRef>,
    }
    impl GraphIndexView for LexicalExternalView {
        fn generation_id(&self) -> &str { &self.gen_id }
        fn source_revision(&self) -> Option<&str> { None }
        fn node_count(&self) -> usize { self.nodes.len() }
        fn edge_count(&self) -> usize { 0 }
        fn lookup_symbol(&self, ck: &str) -> Option<GraphNodeRef> {
            self.nodes.iter().find(|n| n.canonical_key == ck).cloned()
        }
        fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef> {
            let Some(fid) = self.files.iter().position(|f| f == rel_path) else {
                return Vec::new();
            };
            self.nodes.iter().filter(|n| n.file_id.0 as usize == fid).cloned().collect()
        }
        fn incoming_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { Vec::new() }
        fn outgoing_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> { Vec::new() }
        fn search_terms(&self, terms: &[String], limit: usize) -> Vec<SearchHit> {
            let mut hits = Vec::new();
            for n in &self.nodes {
                if terms.iter().any(|t| n.name.contains(t) || n.canonical_key.contains(t)) {
                    hits.push(SearchHit {
                        node_id: n.id,
                        score: 2.5,
                    });
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            hits
        }
        fn file_capability(&self, rel_path: &str) -> Option<FileCapability> {
            if self.files.iter().any(|f| f == rel_path) {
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
                source_revision: CapabilitySupport::Unsupported,
            }
        }
        fn file_count(&self) -> usize { self.files.len() }
        fn file_path(&self, file_id: FileId) -> Option<String> {
            self.files.get(file_id.0 as usize).cloned()
        }
        fn files(&self) -> Vec<String> { self.files.clone() }
        fn files_with_prefix(&self, p: &str, l: usize) -> Vec<String> {
            self.files.iter().filter(|f| f.starts_with(p)).take(l).cloned().collect()
        }
        fn node_by_id(&self, node: NodeId) -> Option<GraphNodeRef> {
            self.nodes.get(node.0 as usize).cloned()
        }
        fn lookup_symbols_by_name(&self, name: &str, l: usize) -> Vec<GraphNodeRef> {
            self.nodes.iter().filter(|n| n.name == name).take(l).cloned().collect()
        }
        fn lookup_symbols_by_prefix(&self, pfx: &str, l: usize) -> Vec<GraphNodeRef> {
            self.nodes.iter().filter(|n| n.name.starts_with(pfx)).take(l).cloned().collect()
        }
    }

    let ext_base = LexicalExternalView {
        gen_id: "ext-base-1".into(),
        files: vec!["pkg/base_only.py".into(), "pkg/will_shadow.py".into()],
        nodes: vec![
            GraphNodeRef {
                id: NodeId(0),
                file_id: FileId(0),
                canonical_key: "pkg/base_only.py::shared_hit#function".into(),
                name: "shared_hit".into(),
                kind: "function".into(),
                start_line: 1,
                end_line: 3,
            },
            GraphNodeRef {
                id: NodeId(1),
                file_id: FileId(1),
                canonical_key: "pkg/will_shadow.py::old_fn#function".into(),
                name: "old_fn".into(),
                kind: "function".into(),
                start_line: 1,
                end_line: 3,
            },
        ],
    };
    let ext_delta = LexicalExternalView {
        gen_id: "ext-delta-1".into(),
        files: vec!["pkg/delta_local.py".into()],
        nodes: vec![GraphNodeRef {
            id: NodeId(0),
            file_id: FileId(0),
            canonical_key: "pkg/delta_local.py::shared_hit#function".into(),
            name: "shared_hit".into(),
            kind: "function".into(),
            start_line: 1,
            end_line: 3,
        }],
    };
    let ext_composed = BasePlusDeltaView::from_views(
        ext_base,
        ext_delta,
        BTreeSet::from(["pkg/will_shadow.py".to_string(), "pkg/delta_local.py".to_string()]),
        BTreeSet::new(),
        "aa".repeat(16),
        1,
        1,
    )
    .expect("ext composed");
    assert!(!ext_composed.is_native_csr_backed());

    let ext_handle = HarvestViewHandle::for_composed_view(&ext_composed);
    assert_eq!(
        ext_handle.summary().authority,
        HarvestProvenanceAuthority::UnverifiedExternalView
    );
    assert!(ext_handle.summary().admitted_delta_paths.is_empty());

    let ext_res = harvest_with_handle(
        &ext_handle,
        &HarvestRequest {
            query: "shared_hit".into(),
            ..HarvestRequest::default()
        },
    )
    .expect("unverified external lexical harvest");
    assert_eq!(ext_res.candidates.len(), 2);
    for c in &ext_res.candidates {
        assert_eq!(c.source, CandidateSource::UnverifiedExternal);
        assert_ne!(c.source, CandidateSource::BaseSnapshot);
        assert_eq!(c.best_channel, HarvestChannel::LexicalSearchUnverifiedExternal);
        let sc = c.lexical_score.as_ref().expect("lexical score");
        assert_eq!(sc.comparability, ScoreComparability::UnverifiedExternalScore);
        assert_ne!(sc.comparability, ScoreComparability::BaseSnapshotBm25);
    }

    // Contrast against verified native BasePlusDeltaView keeping exact BaseSnapshot/DirtyDelta & BM25 attribution
    let native_base = compile_owned_from_ir(
        vec![make_summary("pkg/base_only.py", "pkg.base_only")],
        vec![
            make_ir_node("pkg/base_only.py::<module>#module", "pkg/base_only.py", "pkg.base_only", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("pkg/base_only.py::shared_hit#function", "pkg/base_only.py", "pkg.base_only", "shared_hit", "function", 2, 4, NodeIdentityKind::Symbol),
        ],
        vec![],
        1,
        1,
    );
    let native_delta = compile_owned_from_ir(
        vec![make_summary("pkg/delta_local.py", "pkg.delta_local")],
        vec![
            make_ir_node("pkg/delta_local.py::<module>#module", "pkg/delta_local.py", "pkg.delta_local", "<module>", "module", 1, 5, NodeIdentityKind::Module),
            make_ir_node("pkg/delta_local.py::shared_hit#function", "pkg/delta_local.py", "pkg.delta_local", "shared_hit", "function", 2, 4, NodeIdentityKind::Symbol),
        ],
        vec![],
        0,
        0,
    );
    let native_comp = BasePlusDeltaView::from_owned_base(
        native_base,
        native_delta,
        BTreeSet::from(["pkg/delta_local.py".to_string()]),
        BTreeSet::new(),
        "bb".repeat(16),
        1,
        1,
    )
    .expect("native comp");
    let nat_res = harvest_with_handle(
        &HarvestViewHandle::for_composed_view(&native_comp),
        &HarvestRequest {
            query: "shared_hit".into(),
            ..HarvestRequest::default()
        },
    )
    .expect("native lexical harvest");
    assert_eq!(nat_res.candidates.len(), 2);
    let nat_by_path: BTreeMap<_, _> = nat_res.candidates.iter().map(|c| (c.rel_path.as_str(), c)).collect();
    assert_eq!(nat_by_path["pkg/delta_local.py"].source, CandidateSource::DirtyDelta);
    assert_eq!(
        nat_by_path["pkg/delta_local.py"].lexical_score.as_ref().expect("sc").comparability,
        ScoreComparability::DeltaOverlayBm25Local
    );
    assert_eq!(nat_by_path["pkg/base_only.py"].source, CandidateSource::BaseSnapshot);
    assert_eq!(
        nat_by_path["pkg/base_only.py"].lexical_score.as_ref().expect("sc").comparability,
        ScoreComparability::BaseSnapshotBm25
    );
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_final_rc01_session_harvest_owned_and_mmap_many_symbols_file_navigation() {
    use repo_harness::{commit_all, init_git_repo, publish_live_snapshot, write_repo_files};
    use std::fmt::Write as _;

    let repo = TempDir::new().expect("repo");
    let graphs = TempDir::new().expect("graphs");
    init_git_repo(repo.path());

    let mut many_py = String::new();
    for i in 0..2000u32 {
        let _ = writeln!(many_py, "def sym_{i:04}():\n    return {i}");
    }
    write_repo_files(
        repo.path(),
        &[
            ("pkg/alpha_many.py", many_py.as_bytes()),
            ("pkg/beta_small.py", b"def beta_old():\n    return 1\n"),
        ],
    );
    commit_all(repo.path(), "2k base");
    publish_live_snapshot(repo.path(), graphs.path(), 1);

    // 1. Clean UsableFresh across Owned & Mmap
    for mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode: mode,
                ..FreshnessPolicy::default()
            },
        );
        let res = harvest_from_session(
            &sess,
            &HarvestRequest {
                file_paths: vec!["pkg/alpha_many.py".into()],
                path_prefixes: vec!["pkg/".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("fresh 2k nav harvest");
        assert_eq!(res.candidates.len(), 2);
        assert_eq!(res.candidates[0].rel_path, "pkg/alpha_many.py");
        assert_eq!(res.candidates[0].file_id, Some(FileId(0)));
        assert_eq!(res.candidates[0].matched_symbols.len(), 1);
        assert_eq!(
            res.candidates[0].matched_symbols[0].canonical_key,
            "pkg/alpha_many.py::sym_0000#function"
        );
    }

    // 2. Dirty overlay modifying pkg/beta_small.py -> Owned & Mmap session harvest
    write_repo_files(repo.path(), &[("pkg/beta_small.py", b"def beta_dirty():\n    return 2\n")]);
    for mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode: mode,
                ..FreshnessPolicy::default()
            },
        );
        let res = harvest_from_session(
            &sess,
            &HarvestRequest {
                file_paths: vec!["pkg/alpha_many.py".into()],
                path_prefixes: vec!["pkg/beta".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("overlay 2k nav harvest");
        assert_eq!(res.candidates.len(), 2);
        assert_eq!(res.candidates[0].file_id, Some(FileId(2_147_483_648)));
        assert_eq!(res.candidates[0].matched_symbols.len(), 1);
        assert_eq!(
            res.candidates[0].matched_symbols[0].canonical_key,
            "pkg/alpha_many.py::sym_0000#function"
        );
        assert_eq!(res.candidates[1].rel_path, "pkg/beta_small.py");
        assert_eq!(res.candidates[1].file_id, Some(FileId(1_073_741_824)));
        assert_eq!(res.candidates[1].source, CandidateSource::DirtyDelta);
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l2_final_rc02_stage0_pre_clone_budget_rejection_mod_add_rename() {
    use priornoesis_graph::OverlayBudgets;
    use priornoesis_locate::StaleReason;
    use repo_harness::{commit_all, git, init_git_repo, publish_live_snapshot, write_repo_files};

    let init_repo_with = |files: &[(&str, &[u8])]| {
        let r = TempDir::new().expect("r");
        let g = TempDir::new().expect("g");
        init_git_repo(r.path());
        write_repo_files(r.path(), files);
        commit_all(r.path(), "init");
        publish_live_snapshot(r.path(), g.path(), 1);
        (r, g)
    };

    // 1. Modified file > max_single_file_bytes rejected BEFORE cloning into DirtyFileChange::Modified
    {
        let (r, g) = init_repo_with(&[("a.py", b"def a():\n    return 1\n")]);
        let big = format!("# {}\ndef big_mod():\n    return 1\n", "x".repeat(600));
        write_repo_files(r.path(), &[("a.py", big.as_bytes())]);
        let s = evaluate_freshness_and_open(
            r.path(),
            g.path(),
            &FreshnessPolicy {
                overlay_budgets: OverlayBudgets {
                    max_single_file_bytes: 256,
                    ..OverlayBudgets::default()
                },
                ..FreshnessPolicy::default()
            },
        );
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::DirtyDeltaExceedsOverlayBound { ref detail, .. })
            if detail == "max_single_file_bytes"
        ));
    }

    // 2. Added files aggregate > max_aggregate_delta_source_bytes rejected BEFORE cloning
    {
        let (r, g) = init_repo_with(&[("base.py", b"def b():\n    return 0\n")]);
        let p1 = format!("# {}\ndef add1():\n    return 1\n", "a".repeat(200));
        let p2 = format!("# {}\ndef add2():\n    return 2\n", "b".repeat(200));
        write_repo_files(r.path(), &[("add1.py", p1.as_bytes()), ("add2.py", p2.as_bytes())]);
        let s = evaluate_freshness_and_open(
            r.path(),
            g.path(),
            &FreshnessPolicy {
                overlay_budgets: OverlayBudgets {
                    max_single_file_bytes: 512,
                    max_aggregate_delta_source_bytes: 300,
                    ..OverlayBudgets::default()
                },
                ..FreshnessPolicy::default()
            },
        );
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::DirtyDeltaExceedsOverlayBound { ref detail, .. })
            if detail == "max_aggregate_delta_source_bytes"
        ));
    }

    // 3. Rename target > max_single_file_bytes rejected BEFORE cloning
    {
        let (r, g) = init_repo_with(&[("old_mod.py", b"def old_fn():\n    return 1\n")]);
        git(r.path(), &["mv", "old_mod.py", "new_mod.py"]);
        let big_ren = format!("# {}\ndef new_fn():\n    return 2\n", "r".repeat(600));
        write_repo_files(r.path(), &[("new_mod.py", big_ren.as_bytes())]);
        let s = evaluate_freshness_and_open(
            r.path(),
            g.path(),
            &FreshnessPolicy {
                overlay_budgets: OverlayBudgets {
                    max_single_file_bytes: 256,
                    ..OverlayBudgets::default()
                },
                ..FreshnessPolicy::default()
            },
        );
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::DirtyDeltaExceedsOverlayBound { ref detail, .. })
            if detail == "max_single_file_bytes"
        ));
    }

    // 4. Rename + extra upsert > max_overlay_files rejected BEFORE cloning
    {
        let (r, g) = init_repo_with(&[
            ("r_old.py", b"def r_old():\n    return 1\n"),
            ("keep.py", b"def keep():\n    return 2\n"),
        ]);
        git(r.path(), &["mv", "r_old.py", "r_new.py"]);
        write_repo_files(r.path(), &[("keep.py", b"def keep2():\n    return 3\n")]);
        let s = evaluate_freshness_and_open(
            r.path(),
            g.path(),
            &FreshnessPolicy {
                overlay_budgets: OverlayBudgets {
                    max_overlay_files: 1,
                    ..OverlayBudgets::default()
                },
                ..FreshnessPolicy::default()
            },
        );
        assert!(matches!(
            s.state,
            GraphFreshnessState::Stale(StaleReason::DirtyDeltaExceedsOverlayBound { ref detail, .. })
            if detail == "max_overlay_files"
        ));
    }
}
