use priornoesis_graph::{
    compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot,
    CommunityAssignment, CommunityPeerScope, CommunityPeerStatus, CommunityProvenance,
    CsrHeaderMetadata, EdgeProvenanceKind, FileCapability, FileIrSummary, GraphIndexView,
    GraphIr, GraphPublisher, IrEdge, IrIdentityStability, IrNode, IrResolutionCompleteness,
    NodeIdentityKind, OwnedCsrView, PeerTruncationReason, PublishOptions, RationaleProvenanceKind,
    RelationKind,
};

// Independently grounded normative peer caps (never imported from production constants)
const CONTRACT_MAX_PEERS_PER_SEED: usize = 64;
const CONTRACT_MAX_PEERS_TOTAL_DEFAULT: usize = 32;
const CONTRACT_MAX_FILE_RECORDS_INSPECTED_HARD: usize = 16_384;
use priornoesis_locate::impact::analyze_dirty_community_and_rationale_on_view;
use priornoesis_locate::{
    analyze_impact_on_view, analyze_l4_verified, build_shortlist_verified_sealed,
    evaluate_freshness_and_open, harvest_verified_from_session, judge_verified, rank_verified,
    FreshnessPolicy, GraphFreshnessState, HarvestBudgets, HarvestL3Policy, HarvestRequest,
    ImpactPolicy, JudgmentPolicy, L4ImpactResult, L4Policy, L4Request, RankPolicy, ShortlistPolicy,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

struct PyClusterFixture {
    _tmp: TempDir,
    repo: std::path::PathBuf,
    graphs_dir: std::path::PathBuf,
}

impl PyClusterFixture {
    fn new(name: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join(name);
        let graphs_dir = tmp.path().join("graphs");
        fs::create_dir_all(repo.join("alpha")).unwrap();
        fs::create_dir_all(repo.join("beta")).unwrap();
        fs::create_dir_all(&graphs_dir).unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "v43@jev.local"]);
        run_git(&repo, &["config", "user.name", "JEV V43"]);

        // Cluster Alpha: strongly connected 4-file cycle so Leiden assigns a distinct community
        fs::write(
            repo.join("alpha/a_core.py"),
            "from alpha import b_peer, d_extra\n\n\
             def alpha_core_entry(x):\n    \
                 \"\"\"Alpha core rationale docstring unchanged\"\"\"\n    \
                 return b_peer.alpha_peer_step(x) + d_extra.alpha_extra_leaf(x)\n",
        )
        .unwrap();
        fs::write(
            repo.join("alpha/b_peer.py"),
            "from alpha import c_peer\n\n\
             def alpha_peer_step(x):\n    \
                 \"\"\"Alpha peer B docstring\"\"\"\n    \
                 return c_peer.alpha_peer_tail(x) + 1\n",
        )
        .unwrap();
        fs::write(
            repo.join("alpha/c_peer.py"),
            "from alpha import a_core, d_extra\n\n\
             def alpha_peer_tail(x):\n    \
                 \"\"\"Alpha peer C docstring\"\"\"\n    \
                 return x * 2 + d_extra.alpha_extra_leaf(x)\n",
        )
        .unwrap();
        fs::write(
            repo.join("alpha/d_extra.py"),
            "def alpha_extra_leaf(x):\n    \
                 \"\"\"Alpha extra leaf docstring\"\"\"\n    \
                 return x + 7\n",
        )
        .unwrap();
        fs::write(repo.join("alpha/__init__.py"), "").unwrap();

        // Cluster Beta: separate disconnected component in another directory
        fs::write(
            repo.join("beta/x_hub.py"),
            "from beta import y_leaf\n\n\
             def beta_hub_entry(v):\n    \
                 \"\"\"Beta hub docstring\"\"\"\n    \
                 return y_leaf.beta_leaf_step(v)\n",
        )
        .unwrap();
        fs::write(
            repo.join("beta/y_leaf.py"),
            "from beta import x_hub\n\n\
             def beta_leaf_step(v):\n    \
                 \"\"\"Beta leaf docstring\"\"\"\n    \
                 return v + 11\n",
        )
        .unwrap();
        fs::write(repo.join("beta/__init__.py"), "").unwrap();

        // File with zero symbols / unassigned community edge case
        fs::write(repo.join("lonely_empty.py"), "# empty helper module\n").unwrap();

        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial two-cluster python repo"]);

        GraphPublisher::publish_worktree(&repo, &graphs_dir, &PublishOptions::default()).unwrap();
        Self {
            _tmp: tmp,
            repo,
            graphs_dir,
        }
    }
}

fn build_synthetic_community_view(
    files_and_cids: &[(&str, u32)],
    comm_names: Vec<String>,
) -> OwnedCsrView {
    let mut ir = GraphIr::default();
    let mut node_communities = BTreeMap::new();
    let mut file_communities = BTreeMap::new();
    let mut prev_fn_by_comm: BTreeMap<u32, String> = BTreeMap::new();

    for (idx, (rel_path, cid)) in files_and_cids.iter().enumerate() {
        let module_name = format!("mod_{idx:05}");
        ir.files.insert(
            (*rel_path).to_string(),
            FileIrSummary {
                rel_path: (*rel_path).to_string(),
                module_name: module_name.clone(),
                content_blake3: format!("{idx:064x}"),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: FileCapability {
                    language: "python".to_string(),
                    analysis_tier: 1,
                    parse_status: "ok".to_string(),
                    symbol_resolution: "ast_v2_local".to_string(),
                    call_graph: "python_ast_v2_cross_file".to_string(),
                    unresolved_references: 0,
                },
            },
        );
        let mod_ck = format!("{rel_path}::<module>#module");
        ir.nodes.insert(
            mod_ck.clone(),
            std::sync::Arc::new(IrNode {
                canonical_key: mod_ck.clone(),
                file_path: (*rel_path).to_string(),
                module_name: module_name.clone(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: module_name.clone(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            })
        );
        let fn_name = format!("sym_{idx:05}");
        let fn_ck = format!("{rel_path}::{fn_name}#function");
        ir.nodes.insert(
            fn_ck.clone(),
            std::sync::Arc::new(IrNode {
                canonical_key: fn_ck.clone(),
                file_path: (*rel_path).to_string(),
                module_name: module_name.clone(),
                container: None,
                name: fn_name.clone(),
                qualified_name: format!("{module_name}.{fn_name}"),
                kind: "function".to_string(),
                start_line: 2,
                end_line: 4,
                identity_kind: NodeIdentityKind::Symbol,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: Some(format!("fp_{idx:05}")),
                resolution_fp: "r".to_string(),
                docstring: None,
            })
        );
        ir.edges.insert(std::sync::Arc::new(IrEdge::new(
            mod_ck.as_str(),
            fn_ck.as_str(),
            RelationKind::References,
            EdgeProvenanceKind::LexicalSymbolReference,
            *rel_path,
            1,
            Vec::new(),
        )));
        if *cid > 0 {
            node_communities.insert(mod_ck, *cid);
            node_communities.insert(fn_ck.clone(), *cid);
            file_communities.insert((*rel_path).to_string(), *cid);
            if let Some(prev) = prev_fn_by_comm.insert(*cid, fn_ck.clone()) {
                let src_site = prev.split_once("::").map(|(f, _)| f).unwrap_or(*rel_path);
                ir.edges.insert(std::sync::Arc::new(IrEdge::new(
                    prev.as_str(),
                    fn_ck.as_str(),
                    RelationKind::Calls,
                    EdgeProvenanceKind::LexicalDirectCall,
                    src_site,
                    2,
                    Vec::new(),
                )));
            }
        }
    }

    let meta = CsrHeaderMetadata {
        generation_id: 99,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0u8; 16],
        built_at_unix: 1_796_000_000,
    };
    let csr = if comm_names.is_empty() {
        compile_graph_ir_to_csr(&ir, meta).unwrap()
    } else {
        let canonical_node_keys: Vec<String> = ir.nodes.keys().cloned().collect();
        let node_communities_vec: Vec<u32> = canonical_node_keys
            .iter()
            .map(|k| node_communities[k])
            .collect();
        let assign = CommunityAssignment {
            community_count: comm_names.len() as u32,
            community_names: comm_names,
            node_communities,
            file_communities,
            node_communities_vec,
            canonical_node_keys,
        };
        compile_graph_ir_to_csr_with_communities(&ir, meta, Some(&assign)).unwrap()
    };
    let (bytes, _hdr) = serialize_framed_snapshot(&csr).unwrap();
    OwnedCsrView::from_bytes(&bytes).unwrap()
}

#[test]
fn l6_a3_48_dirty_existing_file_retains_community_with_provenance_and_exposes_new_symbol() {
    let fix = PyClusterFixture::new("dirty_comm");

    // Clean baseline check
    let clean_sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    assert!(matches!(clean_sess.state, GraphFreshnessState::UsableFresh { .. }));
    let clean_view = clean_sess.active_view().unwrap();
    let clean_comm = clean_view
        .file_community_with_provenance("alpha/a_core.py")
        .expect("clean existing cluster file must have community");
    assert_eq!(clean_comm.provenance, CommunityProvenance::CurrentBaseSnapshot);
    let beta_comm = clean_view
        .file_community_with_provenance("beta/x_hub.py")
        .expect("beta hub must have community");
    assert_ne!(
        clean_comm.community_id, beta_comm.community_id,
        "alpha and beta clusters should hold distinct Leiden community IDs"
    );

    // Modify existing alpha/a_core.py cleanly (adding a brand new function) AND add brand-new dirty file
    fs::write(
        fix.repo.join("alpha/a_core.py"),
        "from alpha import b_peer, d_extra\n\n\
         def alpha_core_entry(x):\n    \
             \"\"\"Alpha core rationale docstring unchanged\"\"\"\n    \
             return b_peer.alpha_peer_step(x) + d_extra.alpha_extra_leaf(x)\n\n\
         def brand_new_dirty_symbol_in_alpha(z):\n    \
             \"\"\"Newly added dirty symbol docstring\"\"\"\n    \
             return z + 99\n",
    )
    .unwrap();
    fs::write(
        fix.repo.join("brand_new_untracked.py"),
        "def untracked_brand_new_fn():\n    return 42\n",
    )
    .unwrap();

    let dirty_sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    assert!(matches!(
        dirty_sess.state,
        GraphFreshnessState::UsableWithDirtyOverlay { .. }
    ));
    let dirty_view = dirty_sess.active_view().unwrap();

    // L2 legacy methods remain masked on dirty overlay (preserving all V01-V08 L2 invariants)
    assert!(dirty_view.community_names().is_empty());
    assert_eq!(dirty_view.file_community_id("alpha/a_core.py"), None);

    // L6 provenance-aware method retains base community for dirty existing file,
    // while returning None for brand-new untracked dirty file.
    let dirty_comm = dirty_view
        .file_community_with_provenance("alpha/a_core.py")
        .expect("dirty existing file must retain inherited base community");
    assert_eq!(dirty_comm.community_id, clean_comm.community_id);
    assert_eq!(dirty_comm.community_name, clean_comm.community_name);
    assert_eq!(
        dirty_comm.provenance,
        CommunityProvenance::InheritedBaseDirtyExistingFile
    );
    assert_eq!(
        dirty_view.file_community_with_provenance("brand_new_untracked.py"),
        None
    );

    // New symbol added in dirty buffer is searchable via GraphIndexView
    let syms = dirty_view.lookup_symbols_by_name("brand_new_dirty_symbol_in_alpha", 8);
    assert!(
        syms.iter()
            .any(|s| s.name == "brand_new_dirty_symbol_in_alpha"),
        "newly added dirty symbol must be searchable on dirty view"
    );

    // Full production pipeline: harvest -> rank -> judge (offline) -> shortlist -> analyze_l4_verified
    // must deliver InheritedBaseDirtyExistingFile seed_communities for dirty alpha/a_core.py and
    // exclude brand-new untracked files from inherited seed communities.
    let harvest_req = HarvestRequest {
        query: "brand_new_dirty_symbol_in_alpha alpha_core_entry untracked_brand_new_fn".to_string(),
        search_terms: Vec::new(),
        scope_prefix: None,
        budgets: HarvestBudgets::default(),
        ..HarvestRequest::default()
    };
    let harvested =
        harvest_verified_from_session(&dirty_sess, &harvest_req, &HarvestL3Policy::default())
            .unwrap();
    let ranked = rank_verified(&dirty_sess, harvested, &RankPolicy::verified_default()).unwrap();
    let judged =
        judge_verified(&dirty_sess, ranked, None, &JudgmentPolicy::DisabledOffline).unwrap();
    let verified_sl =
        build_shortlist_verified_sealed(&dirty_sess, judged, &ShortlistPolicy::default()).unwrap();
    let l4_res = analyze_l4_verified(
        &dirty_sess,
        &verified_sl,
        &L4Request::default(),
        &L4Policy::default(),
    )
    .unwrap();

    let alpha_seed_comm = l4_res
        .impact
        .seed_communities
        .iter()
        .find(|sc| sc.rel_path == "alpha/a_core.py")
        .expect("production L4ImpactResult must include seed_communities entry for dirty alpha/a_core.py");
    assert_eq!(alpha_seed_comm.community_id, clean_comm.community_id);
    assert_eq!(alpha_seed_comm.community_name, clean_comm.community_name);
    assert_eq!(
        alpha_seed_comm.provenance,
        CommunityProvenance::InheritedBaseDirtyExistingFile
    );
    assert!(
        !l4_res
            .impact
            .seed_communities
            .iter()
            .any(|sc| sc.rel_path == "brand_new_untracked.py"),
        "brand-new untracked file must not receive an inherited base community"
    );

    // Verify L5-compatible JSON deserialization when seed_communities field is absent
    let mut legacy_val = serde_json::to_value(&l4_res.impact).unwrap();
    legacy_val.as_object_mut().unwrap().remove("seed_communities");
    let decoded_legacy: L4ImpactResult = serde_json::from_value(legacy_val).unwrap();
    assert!(decoded_legacy.seed_communities.is_empty());
}

#[test]
fn l6_a3_48_stage3_and_view_return_bounded_same_community_peers_excluding_other_clusters() {
    let fix = PyClusterFixture::new("stage3_peers");

    // Make alpha/a_core.py dirty so we prove both clean & dirty Stage-3 peer discovery
    fs::write(
        fix.repo.join("alpha/a_core.py"),
        "from alpha import b_peer, d_extra\n\n\
         def alpha_core_entry(x):\n    \
             \"\"\"Alpha core rationale docstring unchanged\"\"\"\n    \
             return b_peer.alpha_peer_step(x) + d_extra.alpha_extra_leaf(x) + 1\n",
    )
    .unwrap();

    let sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    let view = sess.active_view().unwrap();

    let peers_res = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameCommunityAll,
        16,
        4096,
    );
    assert_eq!(peers_res.status, CommunityPeerStatus::Supported);
    let peer_paths: Vec<&str> = peers_res.peers.iter().map(|p| p.rel_path.as_str()).collect();
    assert!(peer_paths.contains(&"alpha/b_peer.py"));
    assert!(peer_paths.contains(&"alpha/c_peer.py"));
    assert!(!peer_paths.contains(&"alpha/a_core.py"), "must exclude self");
    assert!(
        !peer_paths.iter().any(|p| p.starts_with("beta/")),
        "must exclude foreign cluster beta/*"
    );

    // Stage-3 analyze_impact_on_view AND analyze_dirty_community_and_rationale_on_view
    let impact = analyze_impact_on_view(
        view,
        &["alpha/a_core.py".to_string()],
        &[],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(impact.peer_status, Some(CommunityPeerStatus::Supported));
    assert!(impact
        .community_peers
        .iter()
        .any(|p| p.rel_path == "alpha/b_peer.py"));
    assert!(!impact
        .community_peers
        .iter()
        .any(|p| p.rel_path.starts_with("beta/")));

    let summary = analyze_dirty_community_and_rationale_on_view(
        view,
        &["alpha/a_core.py".to_string()],
        &CommunityPeerScope::SameCommunityAll,
        16,
        4096,
    );
    assert_eq!(summary.seed_communities.len(), 1);
    assert_eq!(
        summary.seed_communities[0].1.as_ref().unwrap().provenance,
        CommunityProvenance::InheritedBaseDirtyExistingFile
    );
    assert!(summary.peers[0]
        .peers
        .iter()
        .any(|p| p.rel_path == "alpha/b_peer.py"));
}

#[test]
fn l6_a3_48_dirty_rationale_requires_live_buffer_content_not_ast_fp_alone() {
    let fix = PyClusterFixture::new("rationale_live");

    let clean_sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    let clean_view = clean_sess.active_view().unwrap();
    let base_sym = clean_view
        .lookup_symbols_by_name("alpha_core_entry", 4)
        .into_iter()
        .find(|n| n.kind == "function")
        .unwrap();
    let base_fp = clean_view.node_ast_fp(base_sym.id);

    // Edit ONLY the Python docstring (keeping function AST body 100% identical so ast_fp stays identical!)
    // Also remove docstring completely on alpha_helper_b while keeping AST identical.
    fs::write(
        fix.repo.join("alpha/a_core.py"),
        "from alpha import b_peer, d_extra\n\n\
         def alpha_core_entry(x):\n    \
             \"\"\"MODIFIED DIRTY RATIONALE TEXT\"\"\"\n    \
             return b_peer.alpha_peer_step(x) + d_extra.alpha_extra_leaf(x)\n",
    )
    .unwrap();
    // In alpha/d_extra.py: DELETE the docstring without changing executable body AST
    fs::write(
        fix.repo.join("alpha/d_extra.py"),
        "def alpha_extra_leaf(x):\n    return x + 7\n",
    )
    .unwrap();

    let dirty_sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    let dirty_view = dirty_sess.active_view().unwrap();

    // Prove ast_fp remained identical despite docstring change!
    let dirty_sym = dirty_view
        .lookup_symbols_by_name("alpha_core_entry", 4)
        .into_iter()
        .find(|n| n.kind == "function")
        .unwrap();
    let dirty_fp = dirty_view.node_ast_fp(dirty_sym.id);
    assert_eq!(base_fp, dirty_fp, "Python ast_v2 skips docstrings so ast_fp stays equal");

    // Provenance MUST NOT falsely mark stale base docstring as CurrentVerifiedUnchangedContent!
    let rat_a = dirty_view.file_rationale_with_provenance("alpha/a_core.py");
    assert_eq!(rat_a.len(), 1);
    assert_eq!(rat_a[0].rationale_text, "MODIFIED DIRTY RATIONALE TEXT");
    assert_eq!(
        rat_a[0].provenance,
        RationaleProvenanceKind::CurrentDirtyBufferDocstring
    );
    assert!(rat_a[0].is_current);
    assert!(
        !rat_a
            .iter()
            .any(|e| e.rationale_text.contains("Alpha core rationale docstring unchanged")),
        "stale base docstring must never leak when live dirty buffer modified docstring"
    );

    // Deleted docstring in alpha/d_extra.py -> NEVER marked CurrentVerifiedUnchangedContent!
    let rat_d = dirty_view.file_rationale_with_provenance("alpha/d_extra.py");
    assert!(
        rat_d
            .iter()
            .all(|e| !e.is_current && e.provenance == RationaleProvenanceKind::HistoricalBaseNonCurrent),
        "deleted docstring on disk must be marked HistoricalBaseNonCurrent (is_current=false) or suppressed, got {rat_d:?}"
    );
}

#[test]
fn l6_a3_48_shadowed_and_deleted_file_edges_never_surface_as_current_peers_or_rationale() {
    let fix = PyClusterFixture::new("shadow_delete");

    // Delete alpha/c_peer.py and modify alpha/b_peer.py (removing its old symbol & docstring)
    fs::remove_file(fix.repo.join("alpha/c_peer.py")).unwrap();
    fs::write(
        fix.repo.join("alpha/b_peer.py"),
        "def brand_new_replacement_fn(x):\n    return x + 100\n",
    )
    .unwrap();

    let dirty_sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    assert!(matches!(
        dirty_sess.state,
        GraphFreshnessState::UsableWithDirtyOverlay { .. }
    ));
    let dirty_view = dirty_sess.active_view().unwrap();

    // Deleted file community & rationale completely suppressed
    assert_eq!(
        dirty_view.file_community_with_provenance("alpha/c_peer.py"),
        None
    );
    assert!(dirty_view
        .file_rationale_with_provenance("alpha/c_peer.py")
        .is_empty());

    // Deleted and shadowed files must NEVER surface as current community peers of alpha/a_core.py
    let peers = dirty_view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameCommunityAll,
        16,
        4096,
    );
    let peer_paths: Vec<&str> = peers.peers.iter().map(|p| p.rel_path.as_str()).collect();
    assert!(!peer_paths.contains(&"alpha/c_peer.py"));
    assert!(!peer_paths.contains(&"alpha/b_peer.py"));

    // Deleted symbol rationale from alpha/b_peer.py must be strictly suppressed (not even historical)
    assert!(dirty_view
        .file_rationale_with_provenance("alpha/b_peer.py")
        .is_empty());

    // Stage-3 impact must not return deleted/shadowed base edges as current relations or peers
    let imp = analyze_impact_on_view(
        dirty_view,
        &["alpha/a_core.py".to_string()],
        &[],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert!(!imp
        .community_peers
        .iter()
        .any(|p| p.rel_path == "alpha/c_peer.py" || p.rel_path == "alpha/b_peer.py"));
}

#[test]
fn l6_a3_48_peer_query_respects_hard_bounds_scope_typed_status_and_inspected_count() {
    let fix = PyClusterFixture::new("peer_bounds");
    let sess =
        evaluate_freshness_and_open(&fix.repo, &fix.graphs_dir, &FreshnessPolicy::default());
    let view = sess.active_view().unwrap();

    // 1. Scope: SameDirectoryPrefix("alpha/") vs non-matching prefix("other/") -> Empty
    let alpha_pref = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameDirectoryPrefix("alpha/".to_string()),
        16,
        4096,
    );
    assert_eq!(alpha_pref.status, CommunityPeerStatus::Supported);
    let sorted_check: Vec<&str> = alpha_pref
        .peers
        .iter()
        .map(|p| p.rel_path.as_str())
        .collect();
    let mut expected_sorted = sorted_check.clone();
    expected_sorted.sort();
    assert_eq!(sorted_check, expected_sorted, "peers must be sorted lexicographically");

    let empty_pref = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameDirectoryPrefix("nonexistent_dir/".to_string()),
        16,
        4096,
    );
    assert_eq!(empty_pref.status, CommunityPeerStatus::Empty);
    assert!(empty_pref.peers.is_empty());
    assert!(!empty_pref.truncated);

    // 2. Scope: SameLanguage("python") -> Supported, vs "rust" -> Empty
    let py_scope = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameLanguage("python".to_string()),
        16,
        4096,
    );
    assert_eq!(py_scope.status, CommunityPeerStatus::Supported);
    let rs_scope = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameLanguage("rust".to_string()),
        16,
        4096,
    );
    assert_eq!(rs_scope.status, CommunityPeerStatus::Empty);

    // 3. MaxPeers truncation
    let trunc_peers = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameCommunityAll,
        1,
        4096,
    );
    assert_eq!(trunc_peers.status, CommunityPeerStatus::Truncated);
    assert!(trunc_peers.truncated);
    assert_eq!(trunc_peers.truncation_reason, Some(PeerTruncationReason::MaxPeers));
    assert_eq!(trunc_peers.peers.len(), 1);

    // 4. MaxFileRecordsInspected truncation & inspected count bound
    let trunc_insp = view.community_peers_bounded(
        "alpha/a_core.py",
        &CommunityPeerScope::SameCommunityAll,
        16,
        2,
    );
    assert_eq!(trunc_insp.status, CommunityPeerStatus::Truncated);
    assert!(trunc_insp.truncated);
    assert_eq!(
        trunc_insp.truncation_reason,
        Some(PeerTruncationReason::MaxFileRecordsInspected)
    );
    assert!(trunc_insp.file_records_inspected <= 2);

    // 5. Independent synthetic multi-file/multi-community OwnedCsrView fixtures proving hard bounds:
    //    - single-seed hard cap == CONTRACT_MAX_PEERS_PER_SEED (64, discriminating 64 vs 128)
    //    - multi-seed aggregate peer cap == CONTRACT_MAX_PEERS_TOTAL_DEFAULT (32)
    //    - multi-seed aggregate inspected cap == CONTRACT_MAX_FILE_RECORDS_INSPECTED_HARD (16384)
    //    - Unsupported when graph lacks community metadata

    // Fixture 5a: 150-file single community -> usize::MAX must clamp to CONTRACT_MAX_PEERS_PER_SEED (64)
    let paths_150: Vec<(String, u32)> = (0..150)
        .map(|i| (format!("src/f_{i:03}.py"), 1u32))
        .collect();
    let refs_150: Vec<(&str, u32)> = paths_150.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let view_150 = build_synthetic_community_view(&refs_150, vec!["comm_big".to_string()]);
    let hard_per_seed = view_150.community_peers_bounded(
        "src/f_000.py",
        &CommunityPeerScope::SameCommunityAll,
        usize::MAX,
        usize::MAX,
    );
    assert_eq!(
        hard_per_seed.peers.len(),
        CONTRACT_MAX_PEERS_PER_SEED,
        "per-seed peer query must clamp at 64 (not 128)"
    );
    assert_eq!(hard_per_seed.status, CommunityPeerStatus::Truncated);
    assert!(hard_per_seed.truncated);
    assert_eq!(
        hard_per_seed.truncation_reason,
        Some(PeerTruncationReason::MaxPeers)
    );

    let trunc_insp_150 = view_150.community_peers_bounded(
        "src/f_000.py",
        &CommunityPeerScope::SameCommunityAll,
        200,
        20,
    );
    assert_eq!(trunc_insp_150.status, CommunityPeerStatus::Truncated);
    assert_eq!(
        trunc_insp_150.truncation_reason,
        Some(PeerTruncationReason::MaxFileRecordsInspected)
    );
    assert_eq!(trunc_insp_150.file_records_inspected, 20);

    // Fixture 5b: 75-file 2-community view -> multi-seed analyze_impact_on_view caps peers at
    // CONTRACT_MAX_PEERS_TOTAL_DEFAULT (32) with Truncated status and populates seed_communities
    let mut paths_75 = Vec::new();
    for i in 0..39 {
        paths_75.push((format!("src/c1_{i:02}.py"), 1u32));
    }
    for i in 0..36 {
        paths_75.push((format!("src/c2_{i:02}.py"), 2u32));
    }
    let refs_75: Vec<(&str, u32)> = paths_75.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let view_75 = build_synthetic_community_view(
        &refs_75,
        vec!["comm_one".to_string(), "comm_two".to_string()],
    );
    let imp_multi = analyze_impact_on_view(
        &view_75,
        &["src/c1_00.py".to_string(), "src/c2_00.py".to_string()],
        &[],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(
        imp_multi.community_peers.len(),
        CONTRACT_MAX_PEERS_TOTAL_DEFAULT
    );
    assert_eq!(imp_multi.peer_status, Some(CommunityPeerStatus::Truncated));
    assert_eq!(imp_multi.seed_communities.len(), 2);

    // Fixture 5c: 2,000-file CSR with 12 distinct 1-file seed communities + 1,988 filler files ->
    // aggregate peer_file_records_inspected across 12 seeds must never exceed 16384
    let mut paths_2000 = Vec::with_capacity(2000);
    let mut seeds_12 = Vec::with_capacity(12);
    for c in 1u32..=12 {
        let p = format!("src/seed_{c:02}.py");
        seeds_12.push(p.clone());
        paths_2000.push((p, c));
    }
    for i in 0..1988 {
        paths_2000.push((format!("src/filler_{i:04}.py"), 13u32));
    }
    let refs_2000: Vec<(&str, u32)> = paths_2000.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let mut names_13: Vec<String> = (1..=12).map(|c| format!("seed_comm_{c:02}")).collect();
    names_13.push("filler_comm".to_string());
    let view_2000 = build_synthetic_community_view(&refs_2000, names_13);
    let imp_agg = analyze_impact_on_view(
        &view_2000,
        &seeds_12,
        &[],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(
        imp_agg.peer_file_records_inspected,
        CONTRACT_MAX_FILE_RECORDS_INSPECTED_HARD,
        "12 seeds over 2000 files must enforce aggregate 16384 file-records ceiling (not 24000)"
    );
    assert_eq!(imp_agg.peer_status, Some(CommunityPeerStatus::Truncated));

    // Fixture 5d: No community metadata -> CommunityPeerStatus::Unsupported
    let view_no_comm =
        build_synthetic_community_view(&[("src/plain_a.py", 0), ("src/plain_b.py", 0)], Vec::new());
    let unsup = view_no_comm.community_peers_bounded(
        "src/plain_a.py",
        &CommunityPeerScope::SameCommunityAll,
        16,
        4096,
    );
    assert_eq!(unsup.status, CommunityPeerStatus::Unsupported);
    let imp_unsup = analyze_impact_on_view(
        &view_no_comm,
        &["src/plain_a.py".to_string()],
        &[],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(imp_unsup.peer_status, Some(CommunityPeerStatus::Unsupported));
    assert!(imp_unsup.seed_communities.is_empty());

    // 6. Unknown seed -> CommunityPeerStatus::Unknown
    let unk = view.community_peers_bounded(
        "does_not_exist.py",
        &CommunityPeerScope::SameCommunityAll,
        16,
        4096,
    );
    assert_eq!(unk.status, CommunityPeerStatus::Unknown);
}
