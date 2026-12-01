//! Phase 3-L2 Stage 0 Freshness & Stage 1 Deterministic Candidate Harvest Controls.
//!
//! Covers all 14 frozen verification controls across `--no-default-features` (V05),
//! default `lang-python` (V06), `tier1a-langs` (V07), and `--all-features` (V08).

use jev_graph::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, BasePlusDeltaView, CapabilitySupport,
    CsrHeaderMetadata, FileCapability, FileId, FileIrSummary, FileUnresolvedItems, GraphEdgeRef,
    GraphIndexView, GraphIr, GraphNodeRef, GraphViewCapabilities, IrEdge, IrIdentityStability,
    IrNode, IrResolutionCompleteness, NodeAstFp, NodeId, NodeIdentityKind, OwnedCsrView,
    SearchHit, UnresolvedItemsUnavailableReason,
};
use jev_locate::{
    evaluate_freshness_and_open, harvest_candidates, FreshnessPolicy, FreshnessStateKind,
    GraphFreshnessState, HarvestBudgets, HarvestChannel, HarvestError, HarvestProvenanceContext,
    HarvestRequest, ProvenanceBindingError, SearchTermMode,
};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use jev_locate::{CandidateSource, OpenViewMode, ScoreComparability, UnavailableReason};
#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
use jev_locate::UnsupportedReason;
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
mod repo_harness {
    use jev_core::git::{derive_worktree_id, read_git_head_oid_bytes, GitHeadOidResult};
    use jev_graph::scanner::{
        enabled_implemented_langs_mask, scan_workspace_worktree_with_options, ScanHooks, ScanOptions,
        RESOLUTION_PROFILE_ID_V1,
    };
    use jev_graph::{
        compile_graph_ir_to_csr, serialize_framed_snapshot, WorkspaceGraphBuilder,
        CURRENT_BUILDER_SEMANTICS_VER,
    };
    use jev_storage::{GraphManifest, GraphWorktreeLayout};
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
            jev_graph::CsrHeaderMetadata {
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
        nodes: nodes.into_iter().map(|n| (n.canonical_key.clone(), n)).collect(),
        edges: edges.into_iter().collect(),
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
        assert_eq!(jev_graph::scanner::enabled_implemented_langs_mask(), 0);
        assert_eq!(
            sess.state,
            GraphFreshnessState::Unsupported(UnsupportedReason::NoEnabledLanguageAdapters)
        );
        assert!(sess.active_view().is_none());
        assert!(sess.provenance().is_none());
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
        assert_ne!(jev_graph::scanner::enabled_implemented_langs_mask(), 0);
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
    let prov = HarvestProvenanceContext::for_clean_external_view(&ext);
    let res = harvest_candidates(
        &ext,
        &prov,
        &HarvestRequest {
            short_names: vec!["run".into()],
            ..HarvestRequest::default()
        },
    )
    .expect("harvest on minimal external view");
    assert_eq!(res.candidates.len(), 1);
    let cand = &res.candidates[0];
    assert_eq!(cand.rel_path, "src/a.py");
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
    let bad_prov = HarvestProvenanceContext::for_clean_external_view(&bad);
    let err_ck = harvest_candidates(
        &bad,
        &bad_prov,
        &HarvestRequest {
            canonical_keys: vec!["broken::sym#function".into()],
            ..HarvestRequest::default()
        },
    )
    .expect_err("bad ck file_id must fail");
    assert!(matches!(err_ck, HarvestError::InconsistentViewReference(_)));

    let err_lex = harvest_candidates(
        &bad,
        &bad_prov,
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
    let prov = HarvestProvenanceContext::for_base_plus_delta(
        &view,
        FreshnessStateKind::UsableWithDirtyOverlay,
    );

    // MC-01: deduplicate across CanonicalKey + ShortNameExact + LexicalSearch BEFORE wide_limit=2 truncation
    let res = harvest_candidates(
        &view,
        &prov,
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
    let multi = harvest_candidates(
        &view,
        &prov,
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
    let prov_a = HarvestProvenanceContext::for_base_plus_delta(
        &view_a,
        FreshnessStateKind::UsableWithDirtyOverlay,
    );
    let prov_b = HarvestProvenanceContext::for_base_plus_delta(
        &view_b,
        FreshnessStateKind::UsableWithDirtyOverlay,
    );
    assert_ne!(prov_a, prov_b);

    // PT-03 / MC-02: Mismatched session provenance against view_b rejected
    let mismatch = harvest_candidates(&view_b, &prov_a, &HarvestRequest::default())
        .expect_err("mismatch must fail");
    assert!(matches!(mismatch, HarvestError::ProvenanceViewMismatch(_)));

    // PT-01: Tampering serialized HarvestProvenanceContext fails cryptographic seal!
    let mut json_val: serde_json::Value = serde_json::to_value(&prov_a).expect("serialize prov");
    json_val["admitted_delta_paths"] = serde_json::json!(["forged.py"]);
    let forged: HarvestProvenanceContext = serde_json::from_value(json_val).expect("deserialize");
    assert_eq!(
        forged.verify_binding(&view_a),
        Err(ProvenanceBindingError::IntegrityViolation)
    );
    let tamper_err = harvest_candidates(&view_a, &forged, &HarvestRequest::default())
        .expect_err("tampered provenance must fail");
    assert_eq!(tamper_err, HarvestError::ProvenanceIntegrityViolation);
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
    let prov = HarvestProvenanceContext::for_clean_owned(&view);

    // MC-03: OverrideQuery with empty search_terms skips lexical search cleanly
    let skip_lex = harvest_candidates(
        &view,
        &prov,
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
    let merged = harvest_candidates(
        &view,
        &prov,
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
        harvest_candidates(
            &view,
            &prov,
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
        harvest_candidates(
            &view,
            &prov,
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
        harvest_candidates(
            &view,
            &prov,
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
        harvest_candidates(
            &view,
            &prov,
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
    let sat = harvest_candidates(
        &view,
        &prov,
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
        let (view, prov) = sess.view_and_provenance().expect("usable fresh");
        let res = harvest_candidates(
            view,
            prov,
            &HarvestRequest {
                short_names: vec!["ok".into()],
                ..HarvestRequest::default()
            },
        )
        .expect("harvest fresh git");
        assert_eq!(res.candidates.len(), 1);
        assert_eq!(res.candidates[0].source, CandidateSource::BaseSnapshot);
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
    let (v_ng, p_ng) = sess_ng.view_and_provenance().expect("usable fresh nongit");
    let res_ng = harvest_candidates(
        v_ng,
        p_ng,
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

    let (view, prov) = sess.view_and_provenance().expect("overlay view");
    assert_eq!(sess.live_git_head, view.source_revision().map(str::to_string));

    let res = harvest_candidates(
        view,
        prov,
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
    let lex_only = harvest_candidates(
        view,
        prov,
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
    use jev_locate::StaleReason;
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
        let (v, _) = s.view_and_provenance().expect("fs03 view");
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
            GraphFreshnessState::Missing(jev_locate::MissingReason::ManifestAbsent)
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
        let (view, prov) = sess.view_and_provenance().expect("coherent handoff");
        let res = harvest_candidates(
            view,
            prov,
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

    let (view, prov) = sess.view_and_provenance().expect("overlay");
    let res = harvest_candidates(
        view,
        prov,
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
    use jev_core::git::derive_worktree_id;
    use jev_storage::GraphWorktreeLayout;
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
    let (v1, p1) = s1.view_and_provenance().expect("fresh");
    let _ = harvest_candidates(v1, p1, &HarvestRequest::default()).expect("harvest");
    assert_eq!(dir_tree_digest(graphs.path()), before);

    // 2. UsableWithDirtyOverlay
    write_repo_files(repo.path(), &[("a.py", b"def keep_dirty():\n    return 2\n")]);
    let s2 = evaluate_freshness_and_open(repo.path(), graphs.path(), &FreshnessPolicy::default());
    let (v2, p2) = s2.view_and_provenance().expect("dirty");
    let _ = harvest_candidates(v2, p2, &HarvestRequest::default()).expect("harvest");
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
    use jev_locate::StaleReason;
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
            overlay_budgets: jev_graph::OverlayBudgets {
                max_overlay_files: 1,
                ..jev_graph::OverlayBudgets::default()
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
    use jev_locate::StaleReason;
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
    let (v, prov) = sess.view_and_provenance().expect("tier1a overlay");
    let res = harvest_candidates(
        v,
        prov,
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
    let (v, prov) = sess.view_and_provenance().expect("all-features overlay");
    let res = harvest_candidates(
        v,
        prov,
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
