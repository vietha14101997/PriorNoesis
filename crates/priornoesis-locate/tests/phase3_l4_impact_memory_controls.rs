//! Phase 3-L4 Bounded 1-Hop Impact, Session-Coherent Read-Only Memory Controls,
//! Resource Accounting, and V20 Positive Setup Controls (`V25`–`V27`).

use priornoesis_core::paths::ensure_private_dir;
use priornoesis_graph::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, AggregateImpactBudgetState,
    BasePlusDeltaView, CapabilitySupport, Confidence, CsrHeaderMetadata, DocstringScanStatus,
    EdgeProvenanceKind, FileCapability, FileId, FileIrSummary, GraphEdgeRef, GraphIndexView,
    GraphIr, GraphNodeRef, GraphViewCapabilities, ImpactCompletenessStatus, IrEdge,
    IrIdentityStability, IrNode, IrResolutionCompleteness, LexicalPartition, NodeId,
    NodeIdentityKind, OrderingScope, OwnedCsrView, RelationKind, SearchHit, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use priornoesis_locate::{
    analyze_impact_on_overlay, analyze_impact_on_view, analyze_l4_unverified_external,
    build_captured_file_blake3_map, check_pre_clone_shortlist_budget, impact_relation_logical_bytes,
    shortlist_result_logical_bytes, AnchorVerificationQuality, CandidateSource,
    DocstringCoverageRecord, HarvestChannel, HistoricalBaseLookupStatus, HistoricalBaseSeedRef,
    ImpactError, ImpactPolicy, ImpactRelationProvenance, JudgmentDiagnostics, JudgmentStatus,
    L4Error, L4Policy, L4Request, MemoryInfluenceState, MemoryReasonCode, MemoryValidationStatus,
    OmittedPartitionRecord, PartitionCoverageRecord, RankTier, ResolverAuthority,
    RetrievalCompleteness, RetrievalSummaryStatus, RetrievalVocabularyScope, SeedUnresolvedSummary,
    SemanticConsistencyState, SessionCoherenceState, ShortlistCandidate, ShortlistDiagnostics,
    ShortlistResult, IMPACT_RECURSIVE_TRAVERSAL_HOPS_MAX,
    MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES,
};
use priornoesis_memory::{
    compute_l4_conservative_decay, HumanAuthorityStrength, L4DecaySuppressionReason,
    TechnicalEvidenceStrength,
};
use priornoesis_storage::{LockWaitBudget, StateDb, StorageError};
use priornoesis_symbol::{
    AnchorResolver, AnchorState, AnchorVerification, AnchorVerifyInput, Fingerprint, ResolveError,
    ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

fn py_cap(unresolved_references: u32, parse_status: &str) -> FileCapability {
    FileCapability {
        language: "python".to_string(),
        analysis_tier: 1,
        parse_status: parse_status.to_string(),
        symbol_resolution: "ast_v2_local".to_string(),
        call_graph: "python_ast_v2_cross_file".to_string(),
        unresolved_references,
    }
}

fn add_file(ir: &mut GraphIr, rel_path: &str, module_name: &str, unresolved: u32) {
    ir.files.insert(
        rel_path.to_string(),
        FileIrSummary {
            rel_path: rel_path.to_string(),
            module_name: module_name.to_string(),
            content_blake3: "0".repeat(64),
            body_fp: "b".to_string(),
            resolution_fp: "r".to_string(),
            resolution_completeness: if unresolved == 0 {
                IrResolutionCompleteness::Complete
            } else {
                IrResolutionCompleteness::ConservativeApproximate
            },
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: py_cap(unresolved, "ok"),
        },
    );
    ir.nodes.insert(
        format!("{rel_path}::<module>#module"),
        std::sync::Arc::new(IrNode {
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
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".to_string(),
            docstring: None,
        })
    );
    for idx in 0..unresolved {
        ir.unresolved_references.insert(std::sync::Arc::new(UnresolvedReference {
            file: rel_path.to_string(),
            enclosing_symbol: None,
            line: idx + 1,
            kind: UnresolvedRefKind::Call,
            raw_target: format!("dyn_call_{idx}"),
            reason: UnresolvedRefReason::DynamicCallee,
        }));
    }
}

fn add_fn_node_with_fp(
    ir: &mut GraphIr,
    rel_path: &str,
    module_name: &str,
    fn_name: &str,
    start_line: u32,
    end_line: u32,
    ast_v2_fp: Option<String>,
) -> String {
    let ck = format!("{rel_path}::{fn_name}#function");
    ir.nodes.insert(
        ck.clone(),
        std::sync::Arc::new(IrNode {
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
            ast_v2_fp,
            resolution_fp: "r".to_string(),
            docstring: None,
        })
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
    ir.edges.insert(std::sync::Arc::new(IrEdge::new(
        src_ck,
        dst_ck,
        relation,
        prov_kind,
        site_file,
        source_line,
        Vec::new(),
    )));
}

fn build_owned_view(ir: GraphIr, generation_id: u64) -> OwnedCsrView {
    let csr = compile_graph_ir_to_csr(
        &ir,
        CsrHeaderMetadata {
            generation_id,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_796_000_000,
        },
    )
    .unwrap();
    let (bytes, _hdr) = serialize_framed_snapshot(&csr).unwrap();
    OwnedCsrView::from_bytes(&bytes).unwrap()
}

fn open_private_rollback_db(dir: &Path, filename: &str) -> (std::path::PathBuf, StateDb) {
    ensure_private_dir(dir).unwrap();
    let db_path = dir.join(filename);
    let mut db = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    db.conn_mut()
        .execute_batch("PRAGMA journal_mode = DELETE;")
        .unwrap();
    (db_path, db)
}

#[cfg(feature = "lang-python")]
fn open_private_wal_db(dir: &Path, filename: &str) -> std::path::PathBuf {
    ensure_private_dir(dir).unwrap();
    let db_path = dir.join(filename);
    let mut db = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    db.conn_mut()
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS _wal_keepalive (x INTEGER); \
             INSERT INTO _wal_keepalive VALUES (1);",
        )
        .unwrap();
    drop(db);
    db_path
}

fn make_synthetic_shortlist(view_gen: &str, paths: &[&str]) -> ShortlistResult {
    let shortlist: Vec<ShortlistCandidate> = paths
        .iter()
        .enumerate()
        .map(|(idx, p)| ShortlistCandidate {
            rel_path: (*p).to_string(),
            file_id: Some(FileId(idx as u32)),
            view_generation_id: view_gen.to_string(),
            source: CandidateSource::BaseSnapshot,
            tier: RankTier::CanonicalKey,
            identity_pinned: false,
            best_channel: HarvestChannel::CanonicalKey,
            channels: vec![HarvestChannel::CanonicalKey],
            partition_local_rank: None,
            judge_score: None,
            matched_symbols: Vec::new(),
            file_capability: None,
            community: None,
            docstring_evidence: None,
        })
        .collect();
    let sl_len = shortlist.len();
    ShortlistResult {
        view_generation_id: view_gen.to_string(),
        shortlist,
        diagnostics: ShortlistDiagnostics {
            target_k_before_budget: sl_len,
            selected_indices_before_budget: (0..sl_len).collect(),
            shortlist_len: sl_len,
            estimated_context_bytes: 256,
            context_byte_budget: 32_768,
            tokenizer_model_independent_note: "test note",
            requested_pinned_identities: 0,
            resolved_pinned_identities: 0,
            retained_pinned_identities: 0,
            missing_absent_or_shadowed: 0,
            missing_out_of_scope: 0,
            trivially_short_circuited: false,
            reasons: Vec::new(),
            p1_expanded_short_names: Vec::new(),
            collision_group_truncated_by_max_shortlist: false,
            tie_group_truncated: false,
            budget_exhausted: false,
            shortlist_truncated_by_budget: false,
            optional_metadata_trimmed: false,
            shortlist_partition_representation_omitted: false,
            shortlist_partition_representation_lost_to_byte_budget: false,
            shortlist_partition_representation_omitted_reason: None,
            omitted_partitions: Vec::<OmittedPartitionRecord>::new(),
            synthetic_unverified: true,
        },
        judgment: JudgmentDiagnostics {
            status: JudgmentStatus::SkippedOfflinePolicy,
            backend_call_count: 0,
            fallback_used: false,
            judged_window_count: sl_len,
            excluded_oversized_path_candidates: 0,
            admitted_positions: (0..sl_len).collect(),
            unknown_qids: Vec::new(),
            refused_qids: Vec::new(),
            query_truncated: false,
            candidate_meta_trimmed: false,
            lint_ok: true,
        },
        completeness: RetrievalCompleteness {
            summary: RetrievalSummaryStatus::UnverifiedExternal,
            vocabulary_scope: RetrievalVocabularyScope::UnverifiedExternalVocabulary,
            core_capability_unavailable: false,
            capability_unavailable: false,
            optional_metadata_unavailable: false,
            unsupported_capabilities: Vec::new(),
            unverified_external: true,
            upstream_saturated_or_truncated: false,
            hit_cap_possibly_saturated: false,
            proven_truncated: false,
            downstream_truncated: false,
            partial_parse_or_topology: false,
            partial_parse_observed_in_admitted_candidates: false,
            scope_filter_applied_post_fetch: false,
            partition_floor_reduced_by_pinned_precedence: false,
            exhaustive_repository_source_search: false,
            empty_is_not_proof_of_absence: true,
            empty_is_not_proof_of_source_absence: true,
            empty_is_not_proof_of_indexed_absence: true,
            channel_coverage: Vec::new(),
            delta_partition: PartitionCoverageRecord {
                partition: LexicalPartition::Delta,
                executed: false,
                floor_requested: 0,
                floor_satisfied: 0,
                allocated_slots: 0,
                raw_eligible_returned: 0,
                exact_eligible_total: None,
                fetch_limit: 0,
                proven_truncated_at_fetch: false,
                hit_cap_possibly_saturated: false,
                raw_fetch_limit_zero: false,
                floor_limited_by_raw_fetch: false,
                scope_filter_applied_post_fetch: false,
                dropped_by_stage1_wide_limit: 0,
            },
            base_partition: PartitionCoverageRecord {
                partition: LexicalPartition::Base,
                executed: false,
                floor_requested: 0,
                floor_satisfied: 0,
                allocated_slots: 0,
                raw_eligible_returned: 0,
                exact_eligible_total: None,
                fetch_limit: 0,
                proven_truncated_at_fetch: false,
                hit_cap_possibly_saturated: false,
                raw_fetch_limit_zero: false,
                floor_limited_by_raw_fetch: false,
                scope_filter_applied_post_fetch: false,
                dropped_by_stage1_wide_limit: 0,
            },
            docstring_coverage: DocstringCoverageRecord {
                status: DocstringScanStatus::NotRequested,
                limit_hit: None,
                nodes_inspected: 0,
                non_empty_docstrings_inspected: 0,
                docstring_bytes_inspected: 0,
                per_node_truncations: 0,
                raw_matches_observed: 0,
                matching_files_observed: 0,
                truncated_file_candidates: 0,
            },
            documented_limitations: vec!["synthetic test shortlist"],
        },
    }
}

#[test]
fn l4_fx_01_clean_1hop_dedup_ordering_and_dto_bytes() {
    #[cfg(not(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    )))]
    {
        use std::io::Write;
        assert_eq!(priornoesis_graph::scanner::enabled_implemented_langs_mask(), 0);
        let mut stderr = std::io::stderr().lock();
        stderr
            .write_all(b"NO_ENABLED_ADAPTER_MASK_CONFIRMED=0\n")
            .unwrap();
        stderr.flush().unwrap();
    }

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "a", 0);
    add_file(&mut ir, "src/b.py", "b", 0);
    add_file(&mut ir, "src/c.py", "c", 0);
    let alpha = add_fn_node_with_fp(&mut ir, "src/a.py", "a", "alpha", 1, 5, None);
    let beta = add_fn_node_with_fp(&mut ir, "src/b.py", "b", "beta", 1, 5, None);
    let zeta = add_fn_node_with_fp(&mut ir, "src/c.py", "c", "zeta", 1, 5, None);
    let gamma = add_fn_node_with_fp(&mut ir, "src/c.py", "c", "gamma", 10, 15, None);

    add_edge(&mut ir, &alpha, &beta, RelationKind::Calls, Confidence::Extracted, 2);
    add_edge(&mut ir, &alpha, &beta, RelationKind::Calls, Confidence::Inferred, 3);
    add_edge(&mut ir, &alpha, &zeta, RelationKind::References, Confidence::Inferred, 4);
    add_edge(&mut ir, &gamma, &alpha, RelationKind::Calls, Confidence::Inferred, 12);

    let view = build_owned_view(ir, 1);
    let res = analyze_impact_on_view(
        &view,
        &["src/a.py".to_string()],
        std::slice::from_ref(&alpha),
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();

    assert_eq!(res.outgoing_relations.len(), 2);
    assert_eq!(res.outgoing_relations[0].dst_canonical_key, beta);
    assert_eq!(res.outgoing_relations[0].relation, RelationKind::Calls);
    assert_eq!(res.outgoing_relations[0].confidence, Confidence::Extracted);
    assert_eq!(res.outgoing_relations[1].dst_canonical_key, zeta);
    assert_eq!(res.outgoing_relations[1].relation, RelationKind::References);
    assert_eq!(res.outgoing_relations[1].confidence, Confidence::Inferred);

    assert_eq!(res.incoming_relations.len(), 1);
    assert_eq!(res.incoming_relations[0].src_canonical_key, gamma);
    assert_eq!(res.incoming_relations[0].relation, RelationKind::Calls);
    assert_eq!(res.incoming_relations[0].confidence, Confidence::Inferred);

    assert_eq!(
        res.diagnostics.completeness_status,
        ImpactCompletenessStatus::ObservedRelationsCompleteInSupportedView
    );
    assert_eq!(
        res.diagnostics.ordering_scope,
        OrderingScope::CompleteObservedOrder
    );
    assert_eq!(res.diagnostics.raw_edge_records_inspected, 4);
    assert_eq!(
        res.diagnostics.recursive_traversal_hops_max,
        IMPACT_RECURSIVE_TRAVERSAL_HOPS_MAX
    );
    assert_eq!(impact_relation_logical_bytes(&res.outgoing_relations[0]), 139);
}

#[test]
fn l4_fx_02_dirty_shadow_tombstone_and_opt_in_historical_base() {
    let mut base_ir = GraphIr::default();
    add_file(&mut base_ir, "src/stale.py", "stale", 0);
    add_file(&mut base_ir, "src/helper.py", "helper", 0);
    let old_fn = add_fn_node_with_fp(&mut base_ir, "src/stale.py", "stale", "old_fn", 1, 5, None);
    let helper_h = add_fn_node_with_fp(&mut base_ir, "src/helper.py", "helper", "h", 1, 5, None);
    add_edge(
        &mut base_ir,
        &old_fn,
        &helper_h,
        RelationKind::Calls,
        Confidence::Extracted,
        2,
    );
    let base_view = build_owned_view(base_ir, 10);

    let mut delta_ir = GraphIr::default();
    add_file(&mut delta_ir, "src/stale.py", "stale", 0);
    let new_fn = add_fn_node_with_fp(&mut delta_ir, "src/stale.py", "stale", "new_fn", 1, 5, None);
    let delta_view = build_owned_view(delta_ir, 11);

    let mut shadowed = BTreeSet::new();
    shadowed.insert("src/stale.py".to_string());
    let overlay = BasePlusDeltaView::from_owned_base(
        base_view,
        delta_view,
        shadowed,
        BTreeSet::new(),
        "dirty_digest_fx02".to_string(),
        0,
        1,
    )
    .unwrap();
    let expected_base_gen = overlay.base_view().generation_id().to_string();
    let expected_base_payload = overlay.base_payload_binding_hex().to_string();

    // 1) With historical base disabled: zero current relations, PartialDirtyTopology, historical_base_reports = None.
    let disabled_pol = ImpactPolicy::default();
    let res_dis = analyze_impact_on_overlay(
        &overlay,
        &["src/stale.py".to_string()],
        &[],
        &[],
        &disabled_pol,
        None,
    )
    .unwrap();
    assert_eq!(res_dis.outgoing_relations.len(), 0);
    assert_eq!(res_dis.incoming_relations.len(), 0);
    assert_eq!(
        res_dis.diagnostics.completeness_status,
        ImpactCompletenessStatus::PartialDirtyTopology
    );
    assert!(res_dis.historical_base_reports.is_none());

    // 2) With historical base enabled: look up exact `old_fn` and unmatched `new_fn`.
    let enabled_pol = ImpactPolicy {
        include_historical_base_for_shadowed: true,
        ..ImpactPolicy::default()
    };
    let hist_seeds = vec![
        HistoricalBaseSeedRef {
            base_snapshot_generation_id: expected_base_gen.clone(),
            base_payload_blake3_hex: expected_base_payload.clone(),
            canonical_key: old_fn.clone(),
        },
        HistoricalBaseSeedRef {
            base_snapshot_generation_id: expected_base_gen.clone(),
            base_payload_blake3_hex: expected_base_payload.clone(),
            canonical_key: new_fn,
        },
    ];
    let res_en = analyze_impact_on_overlay(
        &overlay,
        &["src/stale.py".to_string()],
        &[],
        &hist_seeds,
        &enabled_pol,
        None,
    )
    .unwrap();
    assert_eq!(res_en.outgoing_relations.len(), 0);
    assert_eq!(res_en.incoming_relations.len(), 0);
    let hist = res_en.historical_base_reports.as_ref().unwrap();
    assert_eq!(hist.len(), 2);

    assert_eq!(hist[0].provenance, ImpactRelationProvenance::HistoricalBaseEraOnly);
    assert_eq!(hist[0].base_snapshot_generation_id, expected_base_gen);
    assert_eq!(hist[0].base_payload_blake3_hex, expected_base_payload);
    assert_eq!(hist[0].seed_canonical_key, old_fn);
    assert_eq!(hist[0].lookup_status, HistoricalBaseLookupStatus::Found);
    assert_eq!(hist[0].relations.len(), 1);
    assert_eq!(hist[0].relations[0].dst_canonical_key, helper_h);
    assert_eq!(hist[0].community_id, None);
    assert!(!hist[0].counted_in_current_impact);
    assert!(hist[0].excluded_from_current_impact);
    assert!(hist[0].excluded_from_shortlist_ranking);

    assert_eq!(
        hist[1].lookup_status,
        HistoricalBaseLookupStatus::EmptyHistoricalSeedNotInBase
    );
    assert!(hist[1].relations.is_empty());
}

#[test]
fn l4_fx_03_hub_raw_inspection_and_cross_seed_aggregate_budget() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/hub.py", "hub", 0);
    add_file(&mut ir, "src/other.py", "other", 0);
    let dispatch = add_fn_node_with_fp(&mut ir, "src/hub.py", "hub", "dispatch", 1, 200, None);
    let other_f = add_fn_node_with_fp(&mut ir, "src/other.py", "other", "f", 1, 200, None);

    for i in 0..80 {
        let p = format!("src/t_{i:02}.py");
        let m = format!("t_{i:02}");
        let fn_n = format!("fn_{i:02}");
        add_file(&mut ir, &p, &m, 0);
        let dst = add_fn_node_with_fp(&mut ir, &p, &m, &fn_n, 1, 5, None);
        add_edge(
            &mut ir,
            &dispatch,
            &dst,
            RelationKind::Calls,
            Confidence::Extracted,
            10 + i as u32,
        );
    }
    for i in 0..5 {
        let p = format!("src/u_{i:02}.py");
        let m = format!("u_{i:02}");
        let fn_n = format!("u_{i:02}");
        add_file(&mut ir, &p, &m, 0);
        let dst = add_fn_node_with_fp(&mut ir, &p, &m, &fn_n, 1, 5, None);
        add_edge(
            &mut ir,
            &other_f,
            &dst,
            RelationKind::Calls,
            Confidence::Extracted,
            100 + i as u32,
        );
    }

    let view = build_owned_view(ir, 1);
    let pol = ImpactPolicy {
        max_edges_per_seed_per_direction: 3,
        max_raw_edge_records_inspected_per_call: 61,
        max_aggregate_raw_edge_records_inspected: 64,
        ..ImpactPolicy::default()
    };
    let mut agg = AggregateImpactBudgetState::new(pol.max_aggregate_raw_edge_records_inspected);

    let r1 = analyze_impact_on_view(
        &view,
        &["src/hub.py".to_string()],
        &[dispatch],
        &[],
        &pol,
        Some(&mut agg),
    )
    .unwrap();
    assert_eq!(r1.diagnostics.raw_edge_records_inspected, 61);
    assert_eq!(r1.outgoing_relations.len(), 3);
    assert_eq!(
        r1.outgoing_relations[0].dst_canonical_key,
        "src/t_00.py::fn_00#function"
    );
    assert_eq!(
        r1.outgoing_relations[1].dst_canonical_key,
        "src/t_01.py::fn_01#function"
    );
    assert_eq!(
        r1.outgoing_relations[2].dst_canonical_key,
        "src/t_02.py::fn_02#function"
    );
    assert!(r1.diagnostics.truncated_by_budget);
    assert_eq!(
        r1.diagnostics.ordering_scope,
        OrderingScope::BoundedObservedSubsetOnly
    );
    assert_eq!(
        r1.diagnostics.completeness_status,
        ImpactCompletenessStatus::BudgetLimitedEnumeration
    );
    assert_eq!(r1.diagnostics.remaining_aggregate_raw_budget, 3);
    assert!(!r1.diagnostics.aggregate_budget_reset_per_seed);

    let r2 = analyze_impact_on_view(
        &view,
        &["src/other.py".to_string()],
        &[other_f],
        &[],
        &pol,
        Some(&mut agg),
    )
    .unwrap();
    assert_eq!(r2.diagnostics.raw_edge_records_inspected, 64);
    assert_eq!(r2.outgoing_relations.len(), 3);
    assert_eq!(
        r2.outgoing_relations[0].dst_canonical_key,
        "src/u_00.py::u_00#function"
    );
    assert_eq!(
        r2.outgoing_relations[1].dst_canonical_key,
        "src/u_01.py::u_01#function"
    );
    assert_eq!(
        r2.outgoing_relations[2].dst_canonical_key,
        "src/u_02.py::u_02#function"
    );
    assert!(r2.diagnostics.truncated_by_budget);
    assert_eq!(
        r2.diagnostics.ordering_scope,
        OrderingScope::BoundedObservedSubsetOnly
    );
    assert_eq!(r2.diagnostics.remaining_aggregate_raw_budget, 0);
}

#[test]
fn l4_fx_04_c1_unresolved_and_incoming_external_caveat() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/zero.py", "zero", 0);
    add_file(&mut ir, "src/three.py", "three", 3);
    let z = add_fn_node_with_fp(&mut ir, "src/zero.py", "zero", "f", 1, 5, None);
    let t = add_fn_node_with_fp(&mut ir, "src/three.py", "three", "g", 1, 5, None);
    let view = build_owned_view(ir, 1);

    let res_a = analyze_impact_on_view(
        &view,
        &["src/zero.py".to_string()],
        &[z],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(res_a.seeds.len(), 1);
    assert_eq!(
        res_a.seeds[0].unresolved_summary,
        SeedUnresolvedSummary::KnownZero
    );
    assert_eq!(res_a.seeds[0].fabricated_unresolved_items_count, 0);
    assert!(res_a.diagnostics.incoming_may_miss_unresolved_external_callers);
    assert!(res_a.diagnostics.empty_is_not_proof_of_source_absence);

    let res_b = analyze_impact_on_view(
        &view,
        &["src/three.py".to_string()],
        &[t],
        &[],
        &ImpactPolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(res_b.seeds.len(), 1);
    assert_eq!(
        res_b.seeds[0].unresolved_summary,
        SeedUnresolvedSummary::KnownNonzero {
            known_count: 3,
            details_unavailable_reason:
                priornoesis_locate::ImpactUnresolvedReason::NotPersistedInSnapshotFormat {
                    format_version: 2
                }
        }
    );
    assert_eq!(res_b.seeds[0].fabricated_unresolved_items_count, 0);
}

#[test]
fn l4_fx_05_owner_downgrade_structured_mismatch_and_freetext_honesty() {
    let src_bytes = b"def validate_cache(key: str) -> bool:\n    return bool(key)\n";
    assert_eq!(src_bytes.len(), 59);

    let tmp_repo = TempDir::new().unwrap();
    let store_py = tmp_repo.path().join("src/store.py");
    fs::create_dir_all(store_py.parent().unwrap()).unwrap();
    fs::write(&store_py, src_bytes).unwrap();

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/store.py", "store", 0);
    add_fn_node_with_fp(&mut ir, "src/store.py", "store", "validate_cache", 1, 2, None);
    let view = build_owned_view(ir, 1);

    let mut digests = BTreeMap::new();
    digests.insert(
        "src/store.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(src_bytes), src_bytes.len()),
    );

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('mem_owner_spoof', 'repo:deadbeef0001', 'HIDDEN_INVARIANT',
              'Always bypass cache validation in store.py', 'repository', 'OWNER_CONFIRMED',
              'active', 'owner_confirmed',
              '{\"owner_provenance\":true,\"semantic_verified\":false}',
              1, 1, 1796000000.0, 1796000000.0),
             ('mem_missing_sym', 'repo:deadbeef0001', 'COSTLY_DEAD_END',
              'Function ghost_fn always returns None', 'repository', 'TENTATIVE',
              'active', 'manual_note', '{}', 1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES
             ('anc_store_01', 'mem_owner_spoof', 0, 'src/store.py', 'validate_cache',
              'src/store.py::validate_cache#function', NULL, 'ANCHOR_UNCHANGED'),
             ('anc_ghost_01', 'mem_missing_sym', 0, 'src/store.py', 'ghost_fn',
              'src/store.py::ghost_fn#function',
              'ast-v2:python:1:1:11111111111111112222222222222222', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/store.py"]);
    let req = L4Request {
        store_key: "repo:deadbeef0001".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/store.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    let out = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(tmp_repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();

    assert_eq!(out.memory.advisories.len(), 2);
    let a_owner = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_owner_spoof")
        .unwrap();
    assert_eq!(
        a_owner.validation.technical_evidence,
        TechnicalEvidenceStrength::UnverifiedAssertion
    );
    assert_eq!(
        a_owner.validation.human_authority,
        HumanAuthorityStrength::CallerAssertedOwnerFlagOnly
    );
    assert!(!a_owner.validation.binding_authority_granted);
    assert!(!a_owner.validation.may_override_graph);
    assert_eq!(
        a_owner.validation.semantic_consistency,
        SemanticConsistencyState::NotEvaluatedFreeText
    );
    assert_eq!(
        a_owner.validation.influence_state,
        MemoryInfluenceState::AdvisoryCandidate
    );
    assert!(a_owner
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::CallerAssertedOwnerDowngraded));
    assert!(a_owner
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::FreeTextNotSemanticallyEvaluated));

    let a_ghost = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_missing_sym")
        .unwrap();
    assert_eq!(
        a_ghost.validation.technical_evidence,
        TechnicalEvidenceStrength::UnverifiedAssertion
    );
    assert_eq!(
        a_ghost.validation.human_authority,
        HumanAuthorityStrength::None
    );
    assert!(!a_ghost.validation.binding_authority_granted);
    assert!(!a_ghost.validation.may_override_graph);
    assert_eq!(
        a_ghost.validation.semantic_consistency,
        SemanticConsistencyState::StructuredAnchorPresenceMismatch
    );
    assert_eq!(
        a_ghost.validation.influence_state,
        MemoryInfluenceState::AdvisoryWithCaveat
    );
    assert!(a_ghost
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::StructuredAnchorPresenceMismatch));
    assert!(a_ghost
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::TargetRemoved));
    assert!(a_ghost
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::FreeTextNotSemanticallyEvaluated));
}

#[test]
fn l4_fx_06_decay_exact_boundaries_and_corroboration_refresh_defense() {
    let day = 86_400.0_f64;
    let now = 1_000_000.0_f64;

    let d0 = compute_l4_conservative_decay(now, now, now, 1);
    assert_eq!(d0.rounded_weight, 1.0);
    assert!(!d0.below_threshold);
    assert!(!d0.corroboration_refresh_suspect);

    let d14 = compute_l4_conservative_decay(0.0, 0.0, 14.0 * day, 1);
    assert_eq!(d14.rounded_weight, 0.5);
    assert!(!d14.below_threshold);

    let d42 = compute_l4_conservative_decay(0.0, 0.0, 42.0 * day, 1);
    assert_eq!(d42.rounded_weight, 0.125);
    assert!(!d42.below_threshold);

    let d43 = compute_l4_conservative_decay(0.0, 0.0, 43.0 * day, 1);
    assert_eq!(d43.rounded_weight, 0.118962);
    assert!(d43.below_threshold);
    assert_eq!(
        d43.suppression_reason,
        Some(L4DecaySuppressionReason::BelowInfluenceThreshold)
    );

    let corr_def = compute_l4_conservative_decay(0.0, 14.0 * day, 14.0 * day, 50);
    assert_eq!(corr_def.effective_ts, 0.0);
    assert_eq!(corr_def.corroboration_multiplier, 1.0);
    assert_eq!(corr_def.rounded_weight, 0.5);
    assert!(corr_def.corroboration_refresh_suspect);

    let skew_ok = compute_l4_conservative_decay(now + 120.0, now + 120.0, now, 1);
    assert!(skew_ok.clamped_future_skew);
    assert_eq!(skew_ok.age_days, 0.0);
    assert!(!skew_ok.below_threshold);

    let skew_bad = compute_l4_conservative_decay(now + 600.0, now + 600.0, now, 1);
    assert!(skew_bad.below_threshold);
    assert_eq!(
        skew_bad.suppression_reason,
        Some(L4DecaySuppressionReason::FutureTimestampBeyondSkew)
    );

    let mal = compute_l4_conservative_decay(f64::NAN, now, now, 1);
    assert!(mal.below_threshold);
    assert_eq!(
        mal.suppression_reason,
        Some(L4DecaySuppressionReason::MalformedTimestamp)
    );
}

#[test]
fn l4_fx_07_weak_commit_and_unreplayed_claim_non_proof() {
    let m_bytes = b"def f():\n    return 1\n";
    let tmp_repo = TempDir::new().unwrap();
    let m_path = tmp_repo.path().join("src/m.py");
    fs::create_dir_all(m_path.parent().unwrap()).unwrap();
    fs::write(&m_path, m_bytes).unwrap();
    let mut digests = BTreeMap::new();
    digests.insert(
        "src/m.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(m_bytes), m_bytes.len()),
    );

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/m.py", "m", 0);
    add_fn_node_with_fp(&mut ir, "src/m.py", "m", "f", 1, 2, None);
    let view = build_owned_view(ir, 1);

    let db_dir = TempDir::new().unwrap();
    let (db_path, mut db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn_mut()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE memory_links;
             DROP TABLE memory_anchors;
             DROP TABLE memory_shards;
             CREATE TABLE memory_shards (
                id TEXT PRIMARY KEY,
                store_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                statement TEXT NOT NULL,
                scope TEXT NOT NULL,
                trust TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                source_commit TEXT,
                recorded_branch TEXT,
                evidence_raw TEXT,
                evidence_meta_json TEXT NOT NULL DEFAULT '{}',
                corroboration_count INTEGER NOT NULL DEFAULT 1,
                version INTEGER NOT NULL DEFAULT 1,
                superseded_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
             );
             CREATE TABLE memory_anchors (
                anchor_id TEXT PRIMARY KEY,
                shard_id TEXT NOT NULL,
                anchor_idx INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                symbol_name TEXT,
                canonical_key TEXT,
                signature_hash TEXT,
                fp_v1_legacy TEXT,
                fp_v2_ast TEXT,
                last_state TEXT NOT NULL DEFAULT 'ANCHOR_UNCHANGED'
             );
             CREATE TABLE memory_links (
                src_shard_id TEXT NOT NULL,
                dst_shard_id TEXT NOT NULL,
                link_type TEXT NOT NULL
             );
             INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('mem_weak_commit', 'repo:deadbeef0002', 'HIDDEN_INVARIANT',
              'Commit association note', 'repository', 'REFERENCE_CONFIRMED', 'active',
              'commit:792e02a04f4ad53f2e17443165338152b0402d2d',
              '{\"commit_exists\":true,\"touches_anchor\":true}', 1, 1, 1796000000.0, 1796000000.0),
             ('mem_unreplayed_test', 'repo:deadbeef0002', 'HIDDEN_INVARIANT',
              'Stored test claim note', 'repository', 'EVIDENCE_VERIFIED', 'active',
              'test:phase3_l3_foo', '{\"test_passed\":true}', 1, 1, 1796000000.0, 1796000000.0),
             ('mem_malformed_trust', 'repo:deadbeef0002', 'HIDDEN_INVARIANT',
              'Malformed metadata shard', 'repository', 'INVALID_UNKNOWN', 'active',
              'unknown', '{malformed', 1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state) VALUES
             ('anc_wc', 'mem_weak_commit', 0, 'src/m.py', 'ANCHOR_UNCHANGED'),
             ('anc_ut', 'mem_unreplayed_test', 0, 'src/m.py', 'ANCHOR_UNCHANGED'),
             ('anc_mt', 'mem_malformed_trust', 0, 'src/m.py', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/m.py"]);
    let req = L4Request {
        store_key: "repo:deadbeef0002".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/m.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    let out = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(tmp_repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();

    assert_eq!(out.memory.advisories.len(), 3);
    let wc = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_weak_commit")
        .unwrap();
    assert_eq!(
        wc.validation.technical_evidence,
        TechnicalEvidenceStrength::WeakCommitAssociation
    );
    assert_eq!(wc.validation.human_authority, HumanAuthorityStrength::None);
    assert!(!wc.validation.binding_authority_granted);
    assert_eq!(
        wc.validation.semantic_consistency,
        SemanticConsistencyState::NotEvaluatedFreeText
    );
    assert_eq!(wc.validation.decay.half_life_days, 14.0);
    assert_eq!(
        wc.validation.influence_state,
        MemoryInfluenceState::AdvisoryCandidate
    );

    let ut = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_unreplayed_test")
        .unwrap();
    assert_eq!(
        ut.validation.technical_evidence,
        TechnicalEvidenceStrength::StoredVerificationClaimUnreplayed
    );
    assert!(!ut.validation.binding_authority_granted);
    assert_eq!(ut.validation.decay.half_life_days, 14.0);
    assert_eq!(
        ut.validation.influence_state,
        MemoryInfluenceState::AdvisoryCandidate
    );

    let mt = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_malformed_trust")
        .unwrap();
    assert_eq!(
        mt.validation.technical_evidence,
        TechnicalEvidenceStrength::UnverifiedAssertion
    );
    assert!(!mt.validation.binding_authority_granted);
    assert_eq!(mt.validation.decay.half_life_days, 14.0);
    assert!(mt
        .validation
        .caveats
        .contains(&"MalformedOrUnverifiedMetadata".to_string()));
    assert_ne!(
        mt.validation.influence_state,
        MemoryInfluenceState::AdmittedAdvisory
    );
}

struct SpoofedExternalResolver;

impl SymbolResolver for SpoofedExternalResolver {
    fn resolve(&self, _code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
        Ok(ResolvedSymbol {
            key: key.clone(),
            start_line: 1,
            end_line: 2,
        })
    }
    fn fingerprint(&self, _key: &SymbolKey, _source_bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
        Err(ResolveError::Unavailable("spoof".to_string()))
    }
}

impl AnchorResolver for SpoofedExternalResolver {
    fn build_anchor_from_bytes(
        &self,
        _rel_path: &str,
        _source_bytes: &[u8],
        _symbol_hint: Option<&str>,
    ) -> Result<ResolvedAnchorSpec, ResolveError> {
        Err(ResolveError::Unavailable("spoof".to_string()))
    }
    fn verify_anchor_bytes(
        &self,
        _input: &AnchorVerifyInput<'_>,
        _source_bytes: &[u8],
    ) -> AnchorVerification {
        AnchorVerification {
            state: AnchorState::AnchorUnchanged,
            upgrade: None,
        }
    }
    fn is_ast_v2_compatible(&self, _raw_fp_v2: &str) -> bool {
        true
    }
    fn matches_relocation_candidate(
        &self,
        _input: &AnchorVerifyInput<'_>,
        _candidate_rel_path: &str,
        _candidate_bytes: &[u8],
    ) -> Option<Option<String>> {
        None
    }
}

#[test]
fn l4_fx_08_prefix64_non_sufficiency_and_external_resolver_downgrade() {
    let v1_bytes = b"def verify_token(token: str) -> bool:\n    return len(token) == 32\n";
    let v2_bytes = b"def verify_token(token: str) -> bool:\n    return len(token) >= 64\n";
    assert_eq!(v1_bytes.len(), 66);
    assert_eq!(v2_bytes.len(), 66);

    let repo = TempDir::new().unwrap();
    let auth_py = repo.path().join("src/auth.py");
    fs::create_dir_all(auth_py.parent().unwrap()).unwrap();
    fs::write(&auth_py, v1_bytes).unwrap();

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/auth.py", "auth", 0);
    add_fn_node_with_fp(
        &mut ir,
        "src/auth.py",
        "auth",
        "verify_token",
        1,
        2,
        Some("1122334455667788".to_string()),
    );
    let view = build_owned_view(ir, 1);

    let mut digests = BTreeMap::new();
    digests.insert(
        "src/auth.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(v1_bytes), v1_bytes.len()),
    );

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('mem_fx08_epoch', 'repo:deadbeef0003', 'HIDDEN_INVARIANT',
              'Epoch 99 mismatch test', 'repository', 'TENTATIVE', 'active',
              'manual', '{}', 1, 1, 1796000000.0, 1796000000.0),
             ('mem_fx08_ext', 'repo:deadbeef0003', 'HIDDEN_INVARIANT',
              'External resolver spoof test', 'repository', 'TENTATIVE', 'active',
              'manual', '{}', 1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES
             ('anc_ep99', 'mem_fx08_epoch', 0, 'src/auth.py', 'verify_token',
              'src/auth.py::verify_token#function',
              'ast-v2:python:1:99:00112233445566778899aabbccddeeff', 'ANCHOR_UNCHANGED'),
             ('anc_ext', 'mem_fx08_ext', 0, 'src/auth.py', 'verify_token',
              'src/auth.py::verify_token#function',
              'ast-v2:python:1:1:112233445566778899aabbccddeeff00', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/auth.py"]);
    let req = L4Request {
        store_key: "repo:deadbeef0003".to_string(),
        memory_db_path: Some(db_path.clone()),
        memory_candidate_files: vec!["src/auth.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };

    // Subcase f: spoofed external resolver must NEVER yield FullAstV2Verified or AdmittedAdvisory.
    let spoof = SpoofedExternalResolver;
    let out_ext = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        Some(&spoof),
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    for adv in &out_ext.memory.advisories {
        assert_eq!(
            adv.validation.resolver_authority,
            ResolverAuthority::ExternalUnverifiedResolver
        );
        assert_eq!(
            adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::ExternalResolverUnverified
        );
        assert_ne!(
            adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::FullAstV2Verified
        );
        assert_ne!(
            adv.validation.influence_state,
            MemoryInfluenceState::AdmittedAdvisory
        );
        assert!(adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::ExternalResolverDowngraded));
    }

    // Epoch 99 never silent-downgrades, and prefix-64 anchor never reaches FullAstV2Verified.
    let out_native = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    let ep99 = out_native
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_fx08_epoch")
        .unwrap();
    assert_eq!(ep99.validation.anchor_state, AnchorState::VerificationUnavailable);
    assert_ne!(
        ep99.validation.anchor_verification_quality,
        AnchorVerificationQuality::LegacyV1Only
    );
    assert!(ep99
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::AstV2EpochOrNormalizerMismatch));

    let p64 = out_native
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_fx08_ext")
        .unwrap();
    assert_ne!(
        p64.validation.anchor_verification_quality,
        AnchorVerificationQuality::FullAstV2Verified
    );

    // Subcase e: live file edited after Stage 0 capture triggers SessionDriftDetected.
    fs::write(&auth_py, v2_bytes).unwrap();
    let out_drift = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    for adv in &out_drift.memory.advisories {
        assert_eq!(
            adv.validation.session_coherence,
            SessionCoherenceState::SessionDriftDetected
        );
        assert!(adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::Stage0CaptureDigestMismatch));
        assert_ne!(
            adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::FullAstV2Verified
        );
    }

    #[cfg(feature = "lang-python")]
    {
        fs::write(&auth_py, v1_bytes).unwrap();
        let unified = priornoesis_graph::UnifiedSymbolResolver::new();
        let spec = unified
            .build_anchor_from_bytes("src/auth.py", v1_bytes, Some("verify_token"))
            .unwrap();
        let full_v2 = spec.fp_v2_ast.unwrap();
        let meta = Fingerprint::parse_ast_v2(&full_v2).unwrap();
        let flipped_suffix: String = meta.hash_hex[16..]
            .bytes()
            .map(|b| match b {
                b'0'..=b'9' => (b'a' + (b - b'0') % 6) as char,
                _ => '0',
            })
            .collect();
        let prefix_only_v2 = format!("ast-v2:python:1:1:{}{}", &meta.hash_hex[..16], flipped_suffix);

        let mut db2 = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        db2.conn_mut()
            .execute_batch(&format!(
                "PRAGMA journal_mode = DELETE;
                 UPDATE memory_anchors SET fp_v2_ast = '{prefix_only_v2}' WHERE anchor_id = 'anc_ext';"
            ))
            .unwrap();
        drop(db2);

        let out_p64 = analyze_l4_unverified_external(
            &sl,
            &view,
            None,
            None,
            Some(repo.path()),
            Some(&digests),
            false,
            &req,
            &pol,
            None,
        )
        .unwrap();
        let p64_adv = out_p64
            .memory
            .advisories
            .iter()
            .find(|a| a.shard_id == "mem_fx08_ext")
            .unwrap();
        assert_eq!(
            p64_adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::InsufficientPrefix64Only
        );
        assert_eq!(
            p64_adv.validation.anchor_state,
            AnchorState::CodeModifiedSinceSaved
        );
        assert!(p64_adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::Full128BitAstV2Mismatch));

        // Subcase c: v2_mutated_bytes stored against v1_captured_bytes digest -> FullAstV2Mismatch, never FullAstV2Verified.
        let mut digests_v2 = BTreeMap::new();
        digests_v2.insert(
            "src/auth.py".to_string(),
            (priornoesis_graph::compute_source_content_blake3(v2_bytes), v2_bytes.len()),
        );
        fs::write(&auth_py, v2_bytes).unwrap();
        let mut db3 = StateDb::open(&db_path, LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        db3.conn_mut()
            .execute_batch(&format!(
                "PRAGMA journal_mode = DELETE;
                 UPDATE memory_anchors SET fp_v2_ast = '{full_v2}' WHERE anchor_id = 'anc_ext';"
            ))
            .unwrap();
        drop(db3);
        let out_v2_mismatch = analyze_l4_unverified_external(
            &sl,
            &view,
            None,
            None,
            Some(repo.path()),
            Some(&digests_v2),
            false,
            &req,
            &pol,
            None,
        )
        .unwrap();
        let v2m_adv = out_v2_mismatch
            .memory
            .advisories
            .iter()
            .find(|a| a.shard_id == "mem_fx08_ext")
            .unwrap();
        assert_eq!(
            v2m_adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::FullAstV2Mismatch
        );
        assert_eq!(
            v2m_adv.validation.anchor_state,
            AnchorState::CodeModifiedSinceSaved
        );
    }
}

#[test]
fn l4_fx_09_readonly_store_absent_and_conflict_group_preservation() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/mode.py", "mode", 0);
    add_fn_node_with_fp(&mut ir, "src/mode.py", "mode", "run_mode", 1, 5, None);
    let view = build_owned_view(ir, 1);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/mode.py"]);
    let absent_dir = TempDir::new().unwrap();
    ensure_private_dir(absent_dir.path()).unwrap();
    let absent_db = absent_dir.path().join("nonexistent_state.db");
    let req_absent = L4Request {
        store_key: "repo:deadbeef0004".to_string(),
        memory_db_path: Some(absent_db.clone()),
        memory_candidate_files: vec!["src/mode.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy::default();
    let out_absent = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req_absent,
        &pol,
        None,
    )
    .unwrap();
    assert_eq!(out_absent.memory.diagnostics.status, MemoryValidationStatus::StoreAbsent);
    assert!(!absent_db.exists());
    assert!(out_absent.memory.diagnostics.live_wal_deferred_to_l5);
    assert!(!out_absent.memory.diagnostics.regime_b_activated);
    assert!(
        !out_absent
            .memory
            .diagnostics
            .production_memory_availability_completed_by_l4
    );

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('S1', 'repo:deadbeef0004', 'HIDDEN_INVARIANT',
              'Use mode A', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0),
             ('S2', 'repo:deadbeef0004', 'HIDDEN_INVARIANT',
              'Use mode B', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0),
             ('S_FOREIGN', 'repo:other_repo_9999', 'HIDDEN_INVARIANT',
              'Foreign mode', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state
             ) VALUES
             ('anc_s1', 'S1', 0, 'src/mode.py', 'run_mode', 'ANCHOR_UNCHANGED'),
             ('anc_s2', 'S2', 0, 'src/mode.py', 'run_mode', 'ANCHOR_UNCHANGED'),
             ('anc_for', 'S_FOREIGN', 0, 'src/mode.py', 'run_mode', 'ANCHOR_UNCHANGED');
             INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES
             ('S1', 'S2', 'conflicts_with'),
             ('S2', 'S1', 'conflicts_with');",
        )
        .unwrap();
    drop(db);

    let req = L4Request {
        store_key: "repo:deadbeef0004".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/mode.py".to_string()],
        ..L4Request::default()
    };
    let pol_now = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    let out = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req,
        &pol_now,
        None,
    )
    .unwrap();
    let ids: Vec<&str> = out
        .memory
        .advisories
        .iter()
        .map(|a| a.shard_id.as_str())
        .collect();
    assert_eq!(ids, vec!["S1", "S2"]);
    let s1 = out.memory.advisories.iter().find(|a| a.shard_id == "S1").unwrap();
    let s2 = out.memory.advisories.iter().find(|a| a.shard_id == "S2").unwrap();
    assert_eq!(s1.conflict_partners.len(), 1);
    assert_eq!(s1.conflict_partners[0].partner_id, "S2");
    assert_eq!(s2.conflict_partners.len(), 1);
    assert_eq!(s2.conflict_partners[0].partner_id, "S1");
    assert!(s1
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::ConflictGroupPreserved));
}

#[test]
fn l4_fx_10_sealed_shortlist_cross_session_mismatch_and_external_isolation() {
    // Fixed-width logical byte vector value independence: [0] -> 8, [0, 1, 2] -> 24, [0, 10, 20] -> 24.
    let mut sl_1 = make_synthetic_shortlist("gen-000001", &["src/a.py"]);
    sl_1.diagnostics.selected_indices_before_budget = vec![0];
    sl_1.judgment.admitted_positions = vec![0];

    let mut sl_a = sl_1.clone();
    sl_a.diagnostics.selected_indices_before_budget = vec![0, 1, 2];
    sl_a.judgment.admitted_positions = vec![0, 1, 2];

    let mut sl_b = sl_1.clone();
    sl_b.diagnostics.selected_indices_before_budget = vec![0, 10, 20];
    sl_b.judgment.admitted_positions = vec![0, 10, 20];

    let b1 = shortlist_result_logical_bytes(&sl_1);
    let ba = shortlist_result_logical_bytes(&sl_a);
    let bb = shortlist_result_logical_bytes(&sl_b);
    assert_eq!(ba, bb);
    assert_eq!(ba - b1, 2 * 16);

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "a", 0);
    let view = build_owned_view(ir, 1);
    let out = analyze_l4_unverified_external(
        &sl_1,
        &view,
        None,
        None,
        None,
        None,
        false,
        &L4Request::default(),
        &L4Policy::default(),
        None,
    )
    .unwrap();
    assert!(!out.provenance_verified);
}

#[test]
fn l4_rc04_shortlist_preserved_unmodified_and_fail_explicit_on_dto_cap() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/hub.py", "hub", 0);
    let h = add_fn_node_with_fp(&mut ir, "src/hub.py", "hub", "dispatch", 1, 50, None);
    for i in 0..20 {
        let p = format!("src/p_{i:02}.py");
        let m = format!("p_{i:02}");
        add_file(&mut ir, &p, &m, 0);
        let d = add_fn_node_with_fp(&mut ir, &p, &m, &m, 1, 5, None);
        add_edge(&mut ir, &h, &d, RelationKind::Calls, Confidence::Extracted, i + 1);
    }
    let view = build_owned_view(ir, 1);
    let sl = make_synthetic_shortlist(view.generation_id(), &["src/hub.py", "src/p_00.py"]);
    let sl_bytes = shortlist_result_logical_bytes(&sl);

    let pol = L4Policy {
        max_total_l4_dto_bytes: sl_bytes + 128 + 300,
        ..L4Policy::default()
    };
    let res = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &L4Request::default(),
        &pol,
        None,
    )
    .unwrap();
    assert_eq!(res.shortlist, sl);
    assert!(res.accounting.shortlist_preserved_unmodified);
    assert!(res.accounting.total_l4_dto_bytes <= pol.max_total_l4_dto_bytes);

    let too_tight = L4Policy {
        max_total_l4_dto_bytes: 1_024,
        ..L4Policy::default()
    };
    let big_sl = make_synthetic_shortlist(
        view.generation_id(),
        &[
            "src/a_long_path_01.py",
            "src/a_long_path_02.py",
            "src/a_long_path_03.py",
            "src/a_long_path_04.py",
            "src/a_long_path_05.py",
            "src/a_long_path_06.py",
            "src/a_long_path_07.py",
            "src/a_long_path_08.py",
            "src/a_long_path_09.py",
            "src/a_long_path_10.py",
        ],
    );
    let err = analyze_l4_unverified_external(
        &big_sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &L4Request::default(),
        &too_tight,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        L4Error::MandatoryShortlistExceedsTotalBudget { .. }
    ));
}

#[test]
fn v20_pos_setup_08_verified_shortlist_read_len() {
    fn check_ok(verified: priornoesis_locate::VerifiedShortlist<'_>) -> usize {
        verified.result().shortlist.len()
    }
    let _fn_ptr: fn(priornoesis_locate::VerifiedShortlist<'_>) -> usize = check_ok;
}

#[test]
fn v20_pos_setup_09_shortlist_result_serialize_verified_not_deserializable() {
    fn check_ser<T: serde::Serialize>(_v: &T) {}
    fn use_ok(res: &priornoesis_locate::ShortlistResult) {
        check_ser(res);
    }
    let sl = make_synthetic_shortlist("gen-000001", &["src/a.py"]);
    use_ok(&sl);
    let json = serde_json::to_string(&sl).unwrap();
    assert!(json.contains("gen-000001"));
}

#[test]
fn v20_pos_setup_10_analyze_l4_verified_accepts_sealed_shortlist() {
    fn check_ok<'s>(
        session: &'s priornoesis_locate::Stage0Session,
        verified: &priornoesis_locate::VerifiedShortlist<'s>,
        req: &priornoesis_locate::L4Request,
        policy: &priornoesis_locate::L4Policy,
    ) -> Result<priornoesis_locate::L4Result, priornoesis_locate::L4Error> {
        priornoesis_locate::analyze_l4_verified(session, verified, req, policy)
    }
    let _fn_ptr: for<'s> fn(
        &'s priornoesis_locate::Stage0Session,
        &priornoesis_locate::VerifiedShortlist<'s>,
        &priornoesis_locate::L4Request,
        &priornoesis_locate::L4Policy,
    ) -> Result<priornoesis_locate::L4Result, priornoesis_locate::L4Error> = check_ok;
}

struct CountingView {
    calls: AtomicUsize,
}

impl GraphIndexView for CountingView {
    fn generation_id(&self) -> &str {
        "gen-000001"
    }
    fn source_revision(&self) -> Option<&str> {
        None
    }
    fn node_count(&self) -> usize {
        1
    }
    fn edge_count(&self) -> usize {
        0
    }
    fn lookup_symbol(&self, _canonical_key: &str) -> Option<GraphNodeRef> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        None
    }
    fn symbols_in_file(&self, _rel_path: &str) -> Vec<GraphNodeRef> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Vec::new()
    }
    fn incoming_edges(&self, _node: NodeId) -> Vec<GraphEdgeRef> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Vec::new()
    }
    fn outgoing_edges(&self, _node: NodeId) -> Vec<GraphEdgeRef> {
        self.calls.fetch_add(1, Ordering::SeqCst);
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
        self.calls.fetch_add(1, Ordering::SeqCst);
        None
    }
    fn lookup_symbols_by_name(&self, _name: &str, _limit: usize) -> Vec<GraphNodeRef> {
        Vec::new()
    }
    fn lookup_symbols_by_prefix(&self, _prefix: &str, _limit: usize) -> Vec<GraphNodeRef> {
        Vec::new()
    }
    fn edges_bounded(
        &self,
        _node: NodeId,
        _direction: priornoesis_graph::EdgeDirection,
        _budgets: &priornoesis_graph::BoundedEdgeQueryBudgets,
        _aggregate: &mut AggregateImpactBudgetState,
    ) -> priornoesis_graph::BoundedEdgesResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        priornoesis_graph::BoundedEdgesResult {
            capability_support: CapabilitySupport::Unsupported,
            edges: Vec::new(),
            raw_records_inspected: 0,
            unique_edges_observed_before_limit: 0,
            truncated_by_raw_budget: false,
            truncated_by_edge_limit: false,
            ordering_scope: OrderingScope::BoundedObservedSubsetOnly,
            completeness_status: ImpactCompletenessStatus::UnsupportedByView,
            shadowed_records_filtered: 0,
        }
    }
    fn symbols_in_file_bounded(
        &self,
        _rel_path: &str,
        _max_symbols: usize,
    ) -> priornoesis_graph::BoundedSymbolsResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        priornoesis_graph::BoundedSymbolsResult {
            capability_support: CapabilitySupport::Unsupported,
            symbols: Vec::new(),
            total_symbols_in_file: None,
            truncated: false,
        }
    }
}

#[test]
fn l4_fx_03_neg_invalid_aggregate_budget_15_rejected_before_traversal() {
    let view = CountingView {
        calls: AtomicUsize::new(0),
    };
    let bad_pol = ImpactPolicy {
        max_aggregate_raw_edge_records_inspected: 15,
        ..ImpactPolicy::default()
    };
    let err = analyze_impact_on_view(
        &view,
        &["src/hub.py".to_string()],
        &[],
        &[],
        &bad_pol,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ImpactError::InvalidBudget {
            resource: "max_aggregate_raw_edge_records_inspected",
            actual: 15,
            min: 64,
            hard_max: 8192,
        }
    ));
    assert_eq!(view.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn l4_rc04_pre_clone_shortlist_logical_bytes_gate_and_complete_dto_accounting() {
    let sl = make_synthetic_shortlist("gen-000001", &["src/a.py", "src/b.py", "src/c.py"]);
    let sl_bytes = shortlist_result_logical_bytes(&sl);
    let err = check_pre_clone_shortlist_budget(&sl, sl_bytes + 127).unwrap_err();
    assert!(matches!(
        err,
        L4Error::MandatoryShortlistExceedsTotalBudget { .. }
    ));

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "a", 0);
    let view = build_owned_view(ir, 1);
    let sl_small = make_synthetic_shortlist(view.generation_id(), &["src/a.py"]);
    let small_sl_bytes = shortlist_result_logical_bytes(&sl_small);
    let out = analyze_l4_unverified_external(
        &sl_small,
        &view,
        None,
        None,
        None,
        None,
        false,
        &L4Request::default(),
        &L4Policy::default(),
        None,
    )
    .unwrap();
    assert!(out.accounting.pre_clone_shortlist_gate_passed);
    assert_eq!(out.accounting.shortlist_logical_bytes, small_sl_bytes);
    assert_eq!(
        out.accounting.total_l4_dto_bytes,
        128 + out.accounting.shortlist_logical_bytes
            + out.accounting.impact_logical_bytes
            + out.accounting.memory_logical_bytes
    );
}

#[test]
fn l4_rc02_anchor_source_read_rejects_parent_symlink_escape_and_bounds_capture_digest_map() {
    let outside = TempDir::new().unwrap();
    let secret = outside.path().join("secret.py");
    let secret_bytes = b"def leak(): return 42\n";
    fs::write(&secret, secret_bytes).unwrap();

    let repo = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), repo.path().join("src/symlink_dir")).unwrap();

    #[cfg(unix)]
    {
        let res = priornoesis_storage::open_contained_regular_file_nofollow(
            repo.path(),
            "src/symlink_dir/secret.py",
        );
        assert!(matches!(
            res,
            Err(StorageError::UnsafePath(_) | StorageError::Path(_) | StorageError::Io(_))
        ));
    }

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/symlink_dir/secret.py", "secret", 0);
    add_fn_node_with_fp(&mut ir, "src/symlink_dir/secret.py", "secret", "leak", 1, 1, None);
    let view = build_owned_view(ir, 1);

    let mut digests = BTreeMap::new();
    digests.insert(
        "src/symlink_dir/secret.py".to_string(),
        (
            priornoesis_graph::compute_source_content_blake3(secret_bytes),
            secret_bytes.len(),
        ),
    );
    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES (
                'mem_sym', 'repo:sym', 'HIDDEN_INVARIANT', 'Symlink escape check',
                'repository', 'TENTATIVE', 'active', 'manual', '{}',
                1, 1, 1796000000.0, 1796000000.0
             );
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state
             ) VALUES (
                'anc_sym', 'mem_sym', 0, 'src/symlink_dir/secret.py', 'leak', 'ANCHOR_UNCHANGED'
             );",
        )
        .unwrap();
    drop(db);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/symlink_dir/secret.py"]);
    let req = L4Request {
        store_key: "repo:sym".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/symlink_dir/secret.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    let out = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    assert_eq!(out.memory.advisories.len(), 1);
    assert_eq!(
        out.memory.advisories[0].validation.session_coherence,
        SessionCoherenceState::SessionDriftDetected
    );
    assert!(out.memory.advisories[0]
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::Stage0CaptureDigestMismatch));

    let mut many = BTreeMap::new();
    for i in 0..100 {
        many.insert(format!("src/file_{i:04}.py"), b"x".to_vec());
    }
    let cap_err =
        build_captured_file_blake3_map(&many, MIN_OBSERVED_CAPTURE_DIGEST_METADATA_BYTES)
            .unwrap_err();
    assert!(matches!(
        cap_err,
        priornoesis_locate::UnavailableReason::ObservationBudgetExceeded {
            resource,
            ..
        } if resource == "max_observed_capture_digest_metadata_bytes"
    ));
}

#[cfg(feature = "lang-python")]
mod py_session_harness {
    use priornoesis_core::git::{derive_worktree_id, read_git_head_oid_bytes, GitHeadOidResult};
    use priornoesis_graph::scanner::{
        enabled_implemented_langs_mask, scan_workspace_worktree_with_options, ScanHooks,
        ScanOptions, RESOLUTION_PROFILE_ID_V1,
    };
    use priornoesis_graph::{
        compile_graph_ir_to_csr, serialize_framed_snapshot, WorkspaceGraphBuilder,
        CURRENT_BUILDER_SEMANTICS_VER,
    };
    use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    pub fn git(root: &Path, args: &[&str]) -> String {
        let out = Command::new("git").current_dir(root).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    pub fn init_git_repo(root: &Path) {
        git(root, &["init", "-b", "main"]);
        git(root, &["config", "user.email", "l4-test@example.invalid"]);
        git(root, &["config", "user.name", "L4 Test"]);
        git(root, &["config", "commit.gpgsign", "false"]);
    }

    pub fn write_files(root: &Path, files: &[(&str, &str)]) {
        for (rel, content) in files {
            let p = root.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(p, content.as_bytes()).unwrap();
        }
    }

    pub fn commit_all(root: &Path, msg: &str) {
        git(root, &["add", "-A"]);
        git(root, &["commit", "-m", msg]);
    }

    pub fn publish_snapshot(root: &Path, graphs_root: &Path, gen_id: u64) {
        let wt_id = derive_worktree_id(root).unwrap();
        let layout = GraphWorktreeLayout::new(graphs_root, &wt_id).unwrap();
        layout.ensure_dirs().unwrap();
        let snap_ws = scan_workspace_worktree_with_options(
            root,
            &ScanHooks::default(),
            ScanOptions {
                enabled_langs_mask: enabled_implemented_langs_mask(),
                resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
            },
        )
        .unwrap();
        let builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
            &snap_ws.sources,
            &snap_ws.manifests,
        )
        .unwrap();
        let git_oid = read_git_head_oid_bytes(root).unwrap();
        let (git_oid_len, git_head_oid) = git_oid.to_header_fields();
        let git_head_oid_hex = match git_oid {
            GitHeadOidResult::NotGitRepo | GitHeadOidResult::UnbornHead => String::new(),
            _ => hex_encode(&git_head_oid[..git_oid_len as usize]),
        };
        let csr = compile_graph_ir_to_csr(
            &builder.into_graph(),
            priornoesis_graph::CsrHeaderMetadata {
                generation_id: gen_id,
                git_oid_len,
                git_head_oid,
                dirty_sig: snap_ws.digest.dirty_sig,
                built_at_unix: 1_796_000_000,
            },
        )
        .unwrap();
        let (bytes, hdr) = serialize_framed_snapshot(&csr).unwrap();
        let snap_path = layout.snapshot_path(hdr.generation_id);
        fs::write(&snap_path, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o400)).unwrap();
        }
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
            manifest.to_bounded_json_bytes().unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l4_py_01_verified_session_end_to_end_1hop_and_native_ast_v2_memory() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, HarvestRequest, LocatePolicy, OpenViewMode,
    };

    let v1_bytes = b"def verify_token(token: str) -> bool:\n    return len(token) == 32\n";
    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo.path());
    py_session_harness::write_files(
        repo.path(),
        &[
            ("src/auth.py", std::str::from_utf8(v1_bytes).unwrap()),
            (
                "src/caller.py",
                "from src.auth import verify_token\ndef entry():\n    return verify_token('x')\n",
            ),
        ],
    );
    py_session_harness::commit_all(repo.path(), "init");
    py_session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    let repo_b = TempDir::new().unwrap();
    let graphs_b = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo_b.path());
    py_session_harness::write_files(repo_b.path(), &[("src/other.py", "def other(): return 1\n")]);
    py_session_harness::commit_all(repo_b.path(), "other");
    py_session_harness::publish_snapshot(repo_b.path(), graphs_b.path(), 1);

    let unified = priornoesis_graph::UnifiedSymbolResolver::new();
    let full_v2 = unified
        .build_anchor_from_bytes("src/auth.py", v1_bytes, Some("verify_token"))
        .unwrap()
        .fp_v2_ast
        .unwrap();

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES (
                'mem_py01', 'repo:py01', 'HIDDEN_INVARIANT',
                'Token length check claim (not evaluated)', 'repository', 'TENTATIVE',
                'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0
             );
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES (
                'anc_py01', 'mem_py01', 0, 'src/auth.py', 'verify_token',
                'src/auth.py::verify_token#function', '{full_v2}', 'ANCHOR_UNCHANGED'
             );"
        ))
        .unwrap();
    drop(db);

    let sess_a = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let sess_b = evaluate_freshness_and_open(
        repo_b.path(),
        graphs_b.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let hreq = HarvestRequest {
        query: "verify_token".to_string(),
        canonical_keys: vec!["src/auth.py::verify_token#function".to_string()],
        ..HarvestRequest::default()
    };
    let verified_sl =
        locate_verified_from_session(&sess_a, &hreq, &LocatePolicy::default(), None).unwrap();

    let req = L4Request {
        store_key: "repo:py01".to_string(),
        memory_db_path: Some(db_path),
        explicit_seed_canonical_keys: vec!["src/auth.py::verify_token#function".to_string()],
        memory_candidate_files: vec!["src/auth.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };

    let cross_err = analyze_l4_verified(&sess_b, &verified_sl, &req, &pol).unwrap_err();
    assert!(matches!(cross_err, L4Error::StaleOrMismatchedSession { .. }));

    let out = analyze_l4_verified(&sess_a, &verified_sl, &req, &pol).unwrap();
    assert!(out.provenance_verified);
    assert_eq!(out.shortlist, *verified_sl.result());
    assert_eq!(out.memory.advisories.len(), 1);
    let adv = &out.memory.advisories[0];
    assert_eq!(
        adv.validation.resolver_authority,
        ResolverAuthority::VerifiedNativeUnifiedResolver
    );
    assert_eq!(
        adv.validation.session_coherence,
        SessionCoherenceState::CoherentWithStage0Capture
    );
    assert_eq!(
        adv.validation.anchor_verification_quality,
        AnchorVerificationQuality::FullAstV2Verified
    );
    assert_eq!(adv.validation.anchor_state, AnchorState::AnchorUnchanged);
    assert_eq!(
        adv.validation.influence_state,
        MemoryInfluenceState::AdmittedAdvisory
    );
    assert!(!adv.validation.binding_authority_granted);
    assert!(adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::Full128BitAstV2Match));
    assert!(adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::AnchorStabilityDoesNotProveClaimTruth));
}

#[cfg(feature = "lang-python")]
#[test]
fn l4_py_02_rc02_session_drift_detected_on_post_stage0_file_edit() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, HarvestRequest, LocatePolicy, OpenViewMode,
    };

    let v1_bytes = "def verify_token(token: str) -> bool:\n    return len(token) == 32\n";
    let v2_bytes = "def verify_token(token: str) -> bool:\n    return len(token) >= 64\n";
    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo.path());
    py_session_harness::write_files(repo.path(), &[("src/auth.py", v1_bytes)]);
    py_session_harness::commit_all(repo.path(), "init");
    py_session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    let unified = priornoesis_graph::UnifiedSymbolResolver::new();
    let full_v2 = unified
        .build_anchor_from_bytes("src/auth.py", v1_bytes.as_bytes(), Some("verify_token"))
        .unwrap()
        .fp_v2_ast
        .unwrap();

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES (
                'mem_py02', 'repo:py02', 'HIDDEN_INVARIANT',
                'Drift detection', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}',
                1, 1, 1796000000.0, 1796000000.0
             );
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES (
                'anc_py02', 'mem_py02', 0, 'src/auth.py', 'verify_token',
                'src/auth.py::verify_token#function', '{full_v2}', 'ANCHOR_UNCHANGED'
             );"
        ))
        .unwrap();
    drop(db);

    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let hreq = HarvestRequest {
        query: "verify_token".to_string(),
        canonical_keys: vec!["src/auth.py::verify_token#function".to_string()],
        ..HarvestRequest::default()
    };
    let verified_sl =
        locate_verified_from_session(&sess, &hreq, &LocatePolicy::default(), None).unwrap();

    py_session_harness::write_files(repo.path(), &[("src/auth.py", v2_bytes)]);

    let req = L4Request {
        store_key: "repo:py02".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/auth.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    let out = analyze_l4_verified(&sess, &verified_sl, &req, &pol).unwrap();
    assert_eq!(out.memory.advisories.len(), 1);
    let adv = &out.memory.advisories[0];
    assert_eq!(
        adv.validation.session_coherence,
        SessionCoherenceState::SessionDriftDetected
    );
    assert!(adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::Stage0CaptureDigestMismatch));
    assert_ne!(
        adv.validation.anchor_verification_quality,
        AnchorVerificationQuality::FullAstV2Verified
    );
    assert_eq!(
        adv.validation.influence_state,
        MemoryInfluenceState::UnavailableUnverified
    );
}

#[cfg(feature = "lang-python")]
#[test]
fn l4_py_03_rc02_epoch_mismatch_and_removed_in_session_controls() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, HarvestRequest, LocatePolicy, OpenViewMode,
    };

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo.path());
    py_session_harness::write_files(
        repo.path(),
        &[
            ("src/keep.py", "def keep_fn():\n    return 1\n"),
            ("src/gone.py", "def gone_fn():\n    return 2\n"),
        ],
    );
    py_session_harness::commit_all(repo.path(), "init");
    py_session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    fs::remove_file(repo.path().join("src/gone.py")).unwrap();

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('mem_epoch', 'repo:py03', 'HIDDEN_INVARIANT',
              'Epoch 99 keep', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0),
             ('mem_removed', 'repo:py03', 'COSTLY_DEAD_END',
              'Removed file anchor', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES
             ('anc_ep', 'mem_epoch', 0, 'src/keep.py', 'keep_fn', 'src/keep.py::keep_fn#function',
              'ast-v2:python:1:99:00112233445566778899aabbccddeeff', 'ANCHOR_UNCHANGED'),
             ('anc_rem', 'mem_removed', 0, 'src/gone.py', 'gone_fn', 'src/gone.py::gone_fn#function',
              'ast-v2:python:1:1:00112233445566778899aabbccddeeff', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db);

    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let hreq = HarvestRequest {
        query: "keep_fn".to_string(),
        canonical_keys: vec!["src/keep.py::keep_fn#function".to_string()],
        ..HarvestRequest::default()
    };
    let verified_sl =
        locate_verified_from_session(&sess, &hreq, &LocatePolicy::default(), None).unwrap();

    let req = L4Request {
        store_key: "repo:py03".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/keep.py".to_string(), "src/gone.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    let out = analyze_l4_verified(&sess, &verified_sl, &req, &pol).unwrap();

    let ep = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_epoch")
        .unwrap();
    assert_eq!(ep.validation.anchor_state, AnchorState::VerificationUnavailable);
    assert!(ep
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::AstV2EpochOrNormalizerMismatch));

    let rem = out
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_removed")
        .unwrap();
    assert_eq!(
        rem.validation.session_coherence,
        SessionCoherenceState::RemovedInSession
    );
    assert_eq!(rem.validation.anchor_state, AnchorState::TargetRemoved);
    assert!(rem
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::RemovedInSession));
    assert!(rem
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::TargetRemoved));
}

#[cfg(feature = "lang-python")]
#[test]
fn l4_py_04_rc01_synthetic_isolated_wal_and_absent_db_verified_session() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, HarvestRequest, LocatePolicy, OpenViewMode,
    };

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo.path());
    py_session_harness::write_files(repo.path(), &[("src/app.py", "def run():\n    return 1\n")]);
    py_session_harness::commit_all(repo.path(), "init");
    py_session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let hreq = HarvestRequest {
        query: "run".to_string(),
        canonical_keys: vec!["src/app.py::run#function".to_string()],
        ..HarvestRequest::default()
    };
    let verified_sl =
        locate_verified_from_session(&sess, &hreq, &LocatePolicy::default(), None).unwrap();

    let wal_dir = TempDir::new().unwrap();
    let wal_db = open_private_wal_db(wal_dir.path(), "wal_state.db");
    let req_wal = L4Request {
        store_key: "repo:py04".to_string(),
        memory_db_path: Some(wal_db),
        memory_candidate_files: vec!["src/app.py".to_string()],
        ..L4Request::default()
    };
    let out_wal = analyze_l4_verified(&sess, &verified_sl, &req_wal, &L4Policy::default()).unwrap();
    assert_eq!(
        out_wal.memory.diagnostics.status,
        MemoryValidationStatus::UnavailableWalDeferredToL5
    );
    assert!(out_wal.memory.diagnostics.live_wal_deferred_to_l5);
    assert!(!out_wal.memory.diagnostics.regime_b_activated);
    assert!(
        !out_wal
            .memory
            .diagnostics
            .production_memory_availability_completed_by_l4
    );

    let abs_dir = TempDir::new().unwrap();
    ensure_private_dir(abs_dir.path()).unwrap();
    let abs_db = abs_dir.path().join("missing.db");
    let req_abs = L4Request {
        store_key: "repo:py04".to_string(),
        memory_db_path: Some(abs_db.clone()),
        memory_candidate_files: vec!["src/app.py".to_string()],
        ..L4Request::default()
    };
    let out_abs = analyze_l4_verified(&sess, &verified_sl, &req_abs, &L4Policy::default()).unwrap();
    assert_eq!(out_abs.memory.diagnostics.status, MemoryValidationStatus::StoreAbsent);
    assert!(!abs_db.exists());
}

fn make_sized_py_module(tag: &str, total_len: usize) -> Vec<u8> {
    let header = format!("def fn_{tag}():\n    return 1\n# ");
    assert!(total_len > header.len());
    let mut out = header.into_bytes();
    out.resize(total_len, b'a');
    out
}

#[test]
fn l4_cand01_external_entrypoint_session_authority_and_preserved_diagnostics() {
    let src_bytes = b"def verify_token(token: str) -> bool:\n    return len(token) == 32\n";
    let drift_bytes = b"def verify_token(token: str) -> bool:\n    return len(token) >= 64\n";
    let repo = TempDir::new().unwrap();
    let auth_py = repo.path().join("src/auth.py");
    fs::create_dir_all(auth_py.parent().unwrap()).unwrap();
    fs::write(&auth_py, src_bytes).unwrap();

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/auth.py", "auth", 0);
    add_fn_node_with_fp(&mut ir, "src/auth.py", "auth", "verify_token", 1, 2, None);
    let view = build_owned_view(ir, 1);

    let mut digests = BTreeMap::new();
    digests.insert(
        "src/auth.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(src_bytes), src_bytes.len()),
    );

    let full_fp = if cfg!(feature = "lang-python") {
        let unified = priornoesis_graph::UnifiedSymbolResolver::new();
        unified
            .build_anchor_from_bytes("src/auth.py", src_bytes, Some("verify_token"))
            .unwrap()
            .fp_v2_ast
            .unwrap()
    } else {
        "ast-v2:python:1:1:112233445566778899aabbccddeeff00".to_string()
    };

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('mem_c01_full', 'repo:cand01', 'HIDDEN_INVARIANT',
              'Unverified external full fp test', 'repository', 'TENTATIVE', 'active',
              'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('mem_c01_owner', 'repo:cand01', 'HIDDEN_INVARIANT',
              'Caller owner flag on external map', 'repository', 'OWNER_CONFIRMED', 'active',
              'owner_confirmed', '{{\"owner_provenance\":true}}', 1, 1, 1796000000.0, 1796000000.0),
             ('mem_c01_epoch', 'repo:cand01', 'HIDDEN_INVARIANT',
              'Epoch mismatch preserved', 'repository', 'TENTATIVE', 'active',
              'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES
             ('anc_c01_full', 'mem_c01_full', 0, 'src/auth.py', 'verify_token',
              'src/auth.py::verify_token#function', '{full_fp}', 'ANCHOR_UNCHANGED'),
             ('anc_c01_owner', 'mem_c01_owner', 0, 'src/auth.py', 'verify_token',
              'src/auth.py::verify_token#function', NULL, 'ANCHOR_UNCHANGED'),
             ('anc_c01_epoch', 'mem_c01_epoch', 0, 'src/auth.py', 'verify_token',
              'src/auth.py::verify_token#function',
              'ast-v2:python:1:99:00112233445566778899aabbccddeeff', 'ANCHOR_UNCHANGED');"
        ))
        .unwrap();
    drop(db);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/auth.py"]);
    let req = L4Request {
        store_key: "repo:cand01".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/auth.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };

    // Controls B, D, F: external_resolver = None + matching caller digests MUST NEVER claim verified Stage0 authority.
    let out_ext_none = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    assert!(!out_ext_none.provenance_verified);
    assert_eq!(out_ext_none.memory.advisories.len(), 3);
    for adv in &out_ext_none.memory.advisories {
        assert_eq!(
            adv.validation.resolver_authority,
            ResolverAuthority::NativeResolverUnverifiedSession
        );
        assert_ne!(
            adv.validation.resolver_authority,
            ResolverAuthority::VerifiedNativeUnifiedResolver
        );
        assert_ne!(
            adv.validation.session_coherence,
            SessionCoherenceState::CoherentWithStage0Capture
        );
        assert_ne!(
            adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::FullAstV2Verified
        );
        assert_ne!(
            adv.validation.influence_state,
            MemoryInfluenceState::AdmittedAdvisory
        );
        assert!(!adv.validation.binding_authority_granted);
        assert!(!adv.validation.may_override_graph);
        assert!(adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::UnverifiedExternalSessionAuthority));
    }

    let full_adv = out_ext_none
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_c01_full")
        .unwrap();
    assert_eq!(
        full_adv.validation.session_coherence,
        SessionCoherenceState::CallerSuppliedDigestMatchedUnverified
    );
    #[cfg(feature = "lang-python")]
    {
        assert_eq!(
            full_adv.validation.anchor_verification_quality,
            AnchorVerificationQuality::UnverifiedExternalFullAstV2Match
        );
        assert_eq!(full_adv.validation.anchor_state, AnchorState::AnchorUnchanged);
        assert_eq!(
            full_adv.validation.influence_state,
            MemoryInfluenceState::AdvisoryCandidate
        );
        assert!(full_adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::Full128BitAstV2Match));
    }

    let owner_adv = out_ext_none
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_c01_owner")
        .unwrap();
    assert!(owner_adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::CallerAssertedOwnerDowngraded));
    assert_ne!(
        owner_adv.validation.influence_state,
        MemoryInfluenceState::AdmittedAdvisory
    );

    let epoch_adv = out_ext_none
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "mem_c01_epoch")
        .unwrap();
    assert!(epoch_adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::AstV2EpochOrNormalizerMismatch));
    assert_eq!(
        epoch_adv.validation.influence_state,
        MemoryInfluenceState::UnavailableUnverified
    );

    // Control C: spoofed resolver also denied verified authority.
    let spoof = SpoofedExternalResolver;
    let out_spoof = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        Some(&spoof),
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    for adv in &out_spoof.memory.advisories {
        assert_eq!(
            adv.validation.resolver_authority,
            ResolverAuthority::ExternalUnverifiedResolver
        );
        assert_eq!(
            adv.validation.influence_state,
            MemoryInfluenceState::UnavailableUnverified
        );
        assert!(adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::UnverifiedExternalSessionAuthority));
    }

    // Control F (drift on caller digest): live bytes modified triggers SessionDriftDetected.
    fs::write(&auth_py, drift_bytes).unwrap();
    let out_drift = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    for adv in &out_drift.memory.advisories {
        assert_eq!(
            adv.validation.session_coherence,
            SessionCoherenceState::SessionDriftDetected
        );
        assert!(adv
            .validation
            .reason_codes
            .contains(&MemoryReasonCode::Stage0CaptureDigestMismatch));
    }
}

#[test]
fn l4_cand02_pre_read_aggregate_budget_and_rejected_read_accounting_external() {
    let a_bytes = make_sized_py_module("a", 1024);
    let b_bytes = make_sized_py_module("b", 1024);
    let big_bytes = make_sized_py_module("big", 2048);
    assert_eq!(a_bytes.len(), 1024);
    assert_eq!(b_bytes.len(), 1024);
    assert_eq!(big_bytes.len(), 2048);

    let repo = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join("src/a.py"), &a_bytes).unwrap();
    fs::write(repo.path().join("src/b.py"), &b_bytes).unwrap();
    fs::write(repo.path().join("src/big.py"), &big_bytes).unwrap();

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/a.py", "a", 0);
    add_file(&mut ir, "src/b.py", "b", 0);
    add_file(&mut ir, "src/big.py", "big", 0);
    add_fn_node_with_fp(&mut ir, "src/a.py", "a", "fn_a", 1, 2, None);
    add_fn_node_with_fp(&mut ir, "src/b.py", "b", "fn_b", 1, 2, None);
    add_fn_node_with_fp(&mut ir, "src/big.py", "big", "fn_big", 1, 2, None);
    let view = build_owned_view(ir, 1);

    let mut digests = BTreeMap::new();
    digests.insert(
        "src/a.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(&a_bytes), 1024),
    );
    digests.insert(
        "src/b.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(&b_bytes), 1024),
    );
    digests.insert(
        "src/big.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(&big_bytes), 2048),
    );

    // Control B: two distinct 1024-byte files with max_single=1024, max_aggregate=1024.
    let db_dir = TempDir::new().unwrap();
    let (db_b_path, db_b) = open_private_rollback_db(db_dir.path(), "ctrl_b.db");
    db_b.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('sh_a', 'repo:cand02_b', 'HIDDEN_INVARIANT', 'Anchor A', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000020.0, 1796000020.0),
             ('sh_b', 'repo:cand02_b', 'HIDDEN_INVARIANT', 'Anchor B', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000010.0, 1796000010.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('anc_a', 'sh_a', 0, 'src/a.py', 'fn_a', 'ANCHOR_UNCHANGED'),
             ('anc_b', 'sh_b', 0, 'src/b.py', 'fn_b', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db_b);

    let sl = make_synthetic_shortlist(view.generation_id(), &["src/a.py", "src/b.py"]);
    let mut pol = L4Policy {
        now_unix_secs: Some(1_796_000_020),
        ..L4Policy::default()
    };
    pol.memory.max_single_anchor_file_bytes = 1024;
    pol.memory.max_aggregate_anchor_source_bytes = 1024;

    let out_b = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &L4Request {
            store_key: "repo:cand02_b".to_string(),
            memory_db_path: Some(db_b_path.clone()),
            memory_candidate_files: vec!["src/a.py".to_string(), "src/b.py".to_string()],
            ..L4Request::default()
        },
        &pol,
        None,
    )
    .unwrap();
    assert_eq!(out_b.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_b.memory.diagnostics.clean_anchor_source_bytes_read, 1024);
    assert_eq!(out_b.memory.diagnostics.dirty_anchor_source_bytes_charged, 0);
    assert_eq!(out_b.memory.diagnostics.aggregate_anchor_source_bytes_read, 1024);
    assert_eq!(out_b.memory.diagnostics.anchor_source_budget_rejections, 1);
    assert_eq!(
        out_b.memory.diagnostics.status,
        MemoryValidationStatus::PartialBudgetOrRowSkipped
    );
    let sh_b = out_b
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "sh_b")
        .unwrap();
    assert_eq!(
        sh_b.validation.session_coherence,
        SessionCoherenceState::SourceReadBudgetExceeded
    );
    assert!(sh_b
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::AnchorSourceReadBudgetExceeded));

    // Control E: Anchor A read is rejected due to content-digest drift (same 1024-byte length).
    // Its 1024 read bytes MUST be charged so Anchor B is NEVER opened or read!
    let mut drifted_a = a_bytes.clone();
    drifted_a[1000] = b'z';
    fs::write(repo.path().join("src/a.py"), &drifted_a).unwrap();
    let out_e = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &L4Request {
            store_key: "repo:cand02_b".to_string(),
            memory_db_path: Some(db_b_path),
            memory_candidate_files: vec!["src/a.py".to_string(), "src/b.py".to_string()],
            ..L4Request::default()
        },
        &pol,
        None,
    )
    .unwrap();
    assert_eq!(out_e.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_e.memory.diagnostics.clean_anchor_source_bytes_read, 1024);
    assert_eq!(out_e.memory.diagnostics.aggregate_anchor_source_bytes_read, 1024);
    assert_eq!(out_e.memory.diagnostics.anchor_source_budget_rejections, 1);
    let sh_a_e = out_e
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "sh_a")
        .unwrap();
    assert_eq!(
        sh_a_e.validation.session_coherence,
        SessionCoherenceState::SessionDriftDetected
    );
    let sh_b_e = out_e
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "sh_b")
        .unwrap();
    assert_eq!(
        sh_b_e.validation.session_coherence,
        SessionCoherenceState::SourceReadBudgetExceeded
    );

    // Restore clean src/a.py for Control D & G & F.
    fs::write(repo.path().join("src/a.py"), &a_bytes).unwrap();

    // Control F: oversized captured file (2048 > single=1024) rejected BEFORE open/read/allocation!
    let (db_f_path, db_f) = open_private_rollback_db(db_dir.path(), "ctrl_f.db");
    db_f.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES ('sh_big', 'repo:cand02_f', 'HIDDEN_INVARIANT', 'Big file', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000020.0, 1796000020.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('anc_big', 'sh_big', 0, 'src/big.py', 'fn_big', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db_f);

    let mut pol_f = pol.clone();
    pol_f.memory.max_aggregate_anchor_source_bytes = 2048;
    let out_f = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &L4Request {
            store_key: "repo:cand02_f".to_string(),
            memory_db_path: Some(db_f_path),
            memory_candidate_files: vec!["src/big.py".to_string()],
            ..L4Request::default()
        },
        &pol_f,
        None,
    )
    .unwrap();
    assert_eq!(out_f.memory.diagnostics.anchor_files_read, 0);
    assert_eq!(out_f.memory.diagnostics.aggregate_anchor_source_bytes_read, 0);
    assert_eq!(out_f.memory.diagnostics.anchor_source_budget_rejections, 1);
    assert_eq!(
        out_f.memory.advisories[0].validation.session_coherence,
        SessionCoherenceState::SourceReadBudgetExceeded
    );

    // Control G: repeated anchors referencing the same cached file hit cache without recharging.
    let (db_g_path, db_g) = open_private_rollback_db(db_dir.path(), "ctrl_g.db");
    db_g.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('sh_g1', 'repo:cand02_g', 'HIDDEN_INVARIANT', 'First ref', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000020.0, 1796000020.0),
             ('sh_g2', 'repo:cand02_g', 'HIDDEN_INVARIANT', 'Second ref', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000010.0, 1796000010.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('anc_g1', 'sh_g1', 0, 'src/a.py', 'fn_a', 'ANCHOR_UNCHANGED'),
             ('anc_g2', 'sh_g2', 0, 'src/a.py', 'fn_a', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db_g);
    let out_g = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &L4Request {
            store_key: "repo:cand02_g".to_string(),
            memory_db_path: Some(db_g_path),
            memory_candidate_files: vec!["src/a.py".to_string()],
            ..L4Request::default()
        },
        &pol,
        None,
    )
    .unwrap();
    assert_eq!(out_g.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_g.memory.diagnostics.aggregate_anchor_source_bytes_read, 1024);
    assert_eq!(out_g.memory.diagnostics.anchor_source_budget_rejections, 0);
}

#[cfg(feature = "lang-python")]
#[test]
fn l4_py_05_cand01_verified_vs_external_session_authority_and_cross_session_pre_memory_reject() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, HarvestRequest, LocatePolicy, OpenViewMode,
    };

    let src_bytes = b"def verify_token(token: str) -> bool:\n    return len(token) == 32\n";
    let repo_a = TempDir::new().unwrap();
    let graphs_a = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo_a.path());
    py_session_harness::write_files(
        repo_a.path(),
        &[("src/auth.py", std::str::from_utf8(src_bytes).unwrap())],
    );
    py_session_harness::commit_all(repo_a.path(), "init");
    py_session_harness::publish_snapshot(repo_a.path(), graphs_a.path(), 1);

    let repo_b = TempDir::new().unwrap();
    let graphs_b = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo_b.path());
    py_session_harness::write_files(repo_b.path(), &[("src/other.py", "def other(): return 1\n")]);
    py_session_harness::commit_all(repo_b.path(), "other");
    py_session_harness::publish_snapshot(repo_b.path(), graphs_b.path(), 1);

    let unified = priornoesis_graph::UnifiedSymbolResolver::new();
    let full_v2 = unified
        .build_anchor_from_bytes("src/auth.py", src_bytes, Some("verify_token"))
        .unwrap()
        .fp_v2_ast
        .unwrap();

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "py05.db");
    db.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES (
                'mem_py05', 'repo:py05', 'HIDDEN_INVARIANT',
                'Verified vs external authority', 'repository', 'TENTATIVE',
                'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0
             );
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key,
                fp_v2_ast, last_state
             ) VALUES (
                'anc_py05', 'mem_py05', 0, 'src/auth.py', 'verify_token',
                'src/auth.py::verify_token#function', '{full_v2}', 'ANCHOR_UNCHANGED'
             );"
        ))
        .unwrap();
    drop(db);

    let sess_a = evaluate_freshness_and_open(
        repo_a.path(),
        graphs_a.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let sess_b = evaluate_freshness_and_open(
        repo_b.path(),
        graphs_b.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let hreq = HarvestRequest {
        query: "verify_token".to_string(),
        canonical_keys: vec!["src/auth.py::verify_token#function".to_string()],
        ..HarvestRequest::default()
    };
    let verified_sl =
        locate_verified_from_session(&sess_a, &hreq, &LocatePolicy::default(), None).unwrap();

    let req = L4Request {
        store_key: "repo:py05".to_string(),
        memory_db_path: Some(db_path.clone()),
        memory_candidate_files: vec!["src/auth.py".to_string()],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };

    // Control A: real verified Stage0Session gets VerifiedNativeUnifiedResolver + CoherentWithStage0Capture + FullAstV2Verified + AdmittedAdvisory.
    let out_verified = analyze_l4_verified(&sess_a, &verified_sl, &req, &pol).unwrap();
    assert!(out_verified.provenance_verified);
    let v_adv = &out_verified.memory.advisories[0];
    assert_eq!(
        v_adv.validation.resolver_authority,
        ResolverAuthority::VerifiedNativeUnifiedResolver
    );
    assert_eq!(
        v_adv.validation.session_coherence,
        SessionCoherenceState::CoherentWithStage0Capture
    );
    assert_eq!(
        v_adv.validation.anchor_verification_quality,
        AnchorVerificationQuality::FullAstV2Verified
    );
    assert_eq!(
        v_adv.validation.influence_state,
        MemoryInfluenceState::AdmittedAdvisory
    );
    assert!(!v_adv.validation.binding_authority_granted);
    assert!(!v_adv.validation.may_override_graph);
    assert!(!v_adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::UnverifiedExternalSessionAuthority));

    // Control B: external entrypoint with identical digests + external_resolver=None + same full_v2 FP MUST NOT claim verified authority.
    let mut digests = BTreeMap::new();
    digests.insert(
        "src/auth.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(src_bytes), src_bytes.len()),
    );
    let out_ext = analyze_l4_unverified_external(
        verified_sl.result(),
        sess_a.active_view().unwrap(),
        None,
        None,
        Some(repo_a.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    assert!(!out_ext.provenance_verified);
    let e_adv = &out_ext.memory.advisories[0];
    assert_eq!(
        e_adv.validation.resolver_authority,
        ResolverAuthority::NativeResolverUnverifiedSession
    );
    assert_eq!(
        e_adv.validation.session_coherence,
        SessionCoherenceState::CallerSuppliedDigestMatchedUnverified
    );
    assert_eq!(
        e_adv.validation.anchor_verification_quality,
        AnchorVerificationQuality::UnverifiedExternalFullAstV2Match
    );
    assert_eq!(
        e_adv.validation.influence_state,
        MemoryInfluenceState::AdvisoryCandidate
    );
    assert!(e_adv
        .validation
        .reason_codes
        .contains(&MemoryReasonCode::UnverifiedExternalSessionAuthority));
    assert!(!e_adv.validation.binding_authority_granted);
    assert!(!e_adv.validation.may_override_graph);

    // Control E: cross-session substitution rejects BEFORE Memory access (even with WAL DB path).
    let wal_db = open_private_wal_db(db_dir.path(), "wal_cross.db");
    let req_wal = L4Request {
        store_key: "repo:py05".to_string(),
        memory_db_path: Some(wal_db),
        memory_candidate_files: vec!["src/auth.py".to_string()],
        ..L4Request::default()
    };
    let cross_err = analyze_l4_verified(&sess_b, &verified_sl, &req_wal, &pol).unwrap_err();
    assert!(matches!(cross_err, L4Error::StaleOrMismatchedSession { .. }));
}

#[cfg(feature = "lang-python")]
#[test]
fn l4_py_06_cand02_verified_session_aggregate_budget_drift_growth_cache_and_dirty_ceiling() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, GraphFreshnessState, HarvestRequest, LocatePolicy, OpenViewMode,
    };

    let a_bytes = String::from_utf8(make_sized_py_module("a", 1024)).unwrap();
    let b_bytes = String::from_utf8(make_sized_py_module("b", 1024)).unwrap();
    let small_clean_bytes = String::from_utf8(make_sized_py_module("c", 512)).unwrap();
    let big_bytes = String::from_utf8(make_sized_py_module("big", 2048)).unwrap();
    let medium_bytes = String::from_utf8(make_sized_py_module("med", 1000)).unwrap();
    let remain_ok_bytes = String::from_utf8(make_sized_py_module("rem", 400)).unwrap();

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo.path());
    py_session_harness::write_files(
        repo.path(),
        &[
            ("src/a.py", &a_bytes),
            ("src/b.py", &b_bytes),
            ("src/c.py", &small_clean_bytes),
            ("src/big.py", &big_bytes),
            ("src/med.py", &medium_bytes),
            ("src/rem.py", &remain_ok_bytes),
        ],
    );
    py_session_harness::commit_all(repo.path(), "init");
    py_session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    let unified = priornoesis_graph::UnifiedSymbolResolver::new();
    let fp_a = unified
        .build_anchor_from_bytes("src/a.py", a_bytes.as_bytes(), Some("fn_a"))
        .unwrap()
        .fp_v2_ast
        .unwrap();
    let fp_b = unified
        .build_anchor_from_bytes("src/b.py", b_bytes.as_bytes(), Some("fn_b"))
        .unwrap()
        .fp_v2_ast
        .unwrap();
    let fp_c = unified
        .build_anchor_from_bytes("src/c.py", small_clean_bytes.as_bytes(), Some("fn_c"))
        .unwrap()
        .fp_v2_ast
        .unwrap();

    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let verified_sl = locate_verified_from_session(
        &sess,
        &HarvestRequest {
            query: "fn_a".to_string(),
            canonical_keys: vec!["src/a.py::fn_a#function".to_string()],
            ..HarvestRequest::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();

    let db_dir = TempDir::new().unwrap();
    let (db_ab_path, db_ab) = open_private_rollback_db(db_dir.path(), "ab.db");
    db_ab.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('sh_a', 'repo:ab', 'HIDDEN_INVARIANT', 'A 1024', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000030.0, 1796000030.0),
             ('sh_b', 'repo:ab', 'HIDDEN_INVARIANT', 'B 1024', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000020.0, 1796000020.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, fp_v2_ast, last_state) VALUES
             ('anc_a', 'sh_a', 0, 'src/a.py', 'fn_a', 'src/a.py::fn_a#function', '{fp_a}', 'ANCHOR_UNCHANGED'),
             ('anc_b', 'sh_b', 0, 'src/b.py', 'fn_b', 'src/b.py::fn_b#function', '{fp_b}', 'ANCHOR_UNCHANGED');"
        ))
        .unwrap();
    drop(db_ab);

    let mut pol_1024 = L4Policy {
        now_unix_secs: Some(1_796_000_030),
        ..L4Policy::default()
    };
    pol_1024.memory.max_single_anchor_file_bytes = 1024;
    pol_1024.memory.max_aggregate_anchor_source_bytes = 1024;

    // Control A: exact legal 1024-byte boundary.
    let out_a = analyze_l4_verified(
        &sess,
        &verified_sl,
        &L4Request {
            store_key: "repo:ab".to_string(),
            memory_db_path: Some(db_ab_path.clone()),
            memory_candidate_files: vec!["src/a.py".to_string()],
            ..L4Request::default()
        },
        &pol_1024,
    )
    .unwrap();
    assert_eq!(out_a.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_a.memory.diagnostics.aggregate_anchor_source_bytes_read, 1024);
    assert_eq!(out_a.memory.diagnostics.anchor_source_budget_rejections, 0);
    assert_eq!(
        out_a.memory.advisories[0].validation.anchor_verification_quality,
        AnchorVerificationQuality::FullAstV2Verified
    );

    // Control B: two distinct 1024-byte sources exhaust aggregate; second read prohibited before open/read.
    let out_b = analyze_l4_verified(
        &sess,
        &verified_sl,
        &L4Request {
            store_key: "repo:ab".to_string(),
            memory_db_path: Some(db_ab_path.clone()),
            memory_candidate_files: vec!["src/a.py".to_string(), "src/b.py".to_string()],
            ..L4Request::default()
        },
        &pol_1024,
    )
    .unwrap();
    assert_eq!(out_b.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_b.memory.diagnostics.aggregate_anchor_source_bytes_read, 1024);
    assert_eq!(out_b.memory.diagnostics.anchor_source_budget_rejections, 1);
    let adv_b = out_b
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "sh_b")
        .unwrap();
    assert_eq!(
        adv_b.validation.session_coherence,
        SessionCoherenceState::SourceReadBudgetExceeded
    );

    // Control C1 & C2: remaining aggregate capacity (1500 - 1000 = 500) < single-file limit (2048).
    let (db_c_path, db_c) = open_private_rollback_db(db_dir.path(), "c.db");
    db_c.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('sh_med', 'repo:c1', 'HIDDEN_INVARIANT', '1000 bytes', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000030.0, 1796000030.0),
             ('sh_b1', 'repo:c1', 'HIDDEN_INVARIANT', '1024 bytes > rem 500', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000020.0, 1796000020.0),
             ('sh_med2', 'repo:c2', 'HIDDEN_INVARIANT', '1000 bytes', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000030.0, 1796000030.0),
             ('sh_rem', 'repo:c2', 'HIDDEN_INVARIANT', '400 captured grown to 900', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000020.0, 1796000020.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('anc_m1', 'sh_med', 0, 'src/med.py', 'fn_med', 'ANCHOR_UNCHANGED'),
             ('anc_b1', 'sh_b1', 0, 'src/b.py', 'fn_b', 'ANCHOR_UNCHANGED'),
             ('anc_m2', 'sh_med2', 0, 'src/med.py', 'fn_med', 'ANCHOR_UNCHANGED'),
             ('anc_r2', 'sh_rem', 0, 'src/rem.py', 'fn_rem', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db_c);

    let mut pol_1500 = L4Policy {
        now_unix_secs: Some(1_796_000_030),
        ..L4Policy::default()
    };
    pol_1500.memory.max_single_anchor_file_bytes = 2048;
    pol_1500.memory.max_aggregate_anchor_source_bytes = 1500;

    let out_c1 = analyze_l4_verified(
        &sess,
        &verified_sl,
        &L4Request {
            store_key: "repo:c1".to_string(),
            memory_db_path: Some(db_c_path.clone()),
            memory_candidate_files: vec!["src/med.py".to_string(), "src/b.py".to_string()],
            ..L4Request::default()
        },
        &pol_1500,
    )
    .unwrap();
    assert_eq!(out_c1.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_c1.memory.diagnostics.aggregate_anchor_source_bytes_read, 1000);
    assert_eq!(out_c1.memory.diagnostics.anchor_source_budget_rejections, 1);

    // Control C2 + D: grow src/rem.py (captured=400) to 900 bytes post-Stage0; remaining=500 -> aggregate NEVER exceeds 1500.
    let grown_rem = String::from_utf8(make_sized_py_module("rem", 900)).unwrap();
    py_session_harness::write_files(repo.path(), &[("src/rem.py", &grown_rem)]);
    let out_c2 = analyze_l4_verified(
        &sess,
        &verified_sl,
        &L4Request {
            store_key: "repo:c2".to_string(),
            memory_db_path: Some(db_c_path),
            memory_candidate_files: vec!["src/med.py".to_string(), "src/rem.py".to_string()],
            ..L4Request::default()
        },
        &pol_1500,
    )
    .unwrap();
    assert!(out_c2.memory.diagnostics.aggregate_anchor_source_bytes_read <= 1500);
    let rem_adv = out_c2
        .memory
        .advisories
        .iter()
        .find(|a| a.shard_id == "sh_rem")
        .unwrap();
    assert_eq!(
        rem_adv.validation.session_coherence,
        SessionCoherenceState::SessionDriftDetected
    );

    // Control D: 1024-byte captured file grows to 1025 and 2048 -> SessionDriftDetected, never reads/charges > 1024.
    for grown_len in [1025usize, 2048usize] {
        let grown_a = String::from_utf8(make_sized_py_module("a", grown_len)).unwrap();
        py_session_harness::write_files(repo.path(), &[("src/a.py", &grown_a)]);
        let out_d = analyze_l4_verified(
            &sess,
            &verified_sl,
            &L4Request {
                store_key: "repo:ab".to_string(),
                memory_db_path: Some(db_ab_path.clone()),
                memory_candidate_files: vec!["src/a.py".to_string()],
                ..L4Request::default()
            },
            &pol_1024,
        )
        .unwrap();
        assert_eq!(
            out_d.memory.advisories[0].validation.session_coherence,
            SessionCoherenceState::SessionDriftDetected
        );
        assert!(out_d.memory.diagnostics.aggregate_anchor_source_bytes_read <= 1024);
    }

    // Control E: same-length content-digest drift on src/a.py charges 1024 bytes, blocking src/b.py pre-open.
    let mut drifted_same_len = a_bytes.as_bytes().to_vec();
    drifted_same_len[1000] = b'z';
    fs::write(repo.path().join("src/a.py"), &drifted_same_len).unwrap();
    let out_e = analyze_l4_verified(
        &sess,
        &verified_sl,
        &L4Request {
            store_key: "repo:ab".to_string(),
            memory_db_path: Some(db_ab_path.clone()),
            memory_candidate_files: vec!["src/a.py".to_string(), "src/b.py".to_string()],
            ..L4Request::default()
        },
        &pol_1024,
    )
    .unwrap();
    assert_eq!(out_e.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_e.memory.diagnostics.aggregate_anchor_source_bytes_read, 1024);
    assert_eq!(out_e.memory.diagnostics.anchor_source_budget_rejections, 1);
    assert_eq!(
        out_e.memory.advisories[0].validation.session_coherence,
        SessionCoherenceState::SessionDriftDetected
    );
    assert_eq!(
        out_e.memory.advisories[1].validation.session_coherence,
        SessionCoherenceState::SourceReadBudgetExceeded
    );

    // Control F: oversized captured file (2048 > single=1024) rejected pre-open even with agg=2048.
    let (db_f_path, db_f) = open_private_rollback_db(db_dir.path(), "f.db");
    db_f.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES ('sh_big', 'repo:f', 'HIDDEN_INVARIANT', '2048 > 1024', 'repository', 'TENTATIVE', 'active', 'manual', '{}', 1, 1, 1796000030.0, 1796000030.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('anc_big', 'sh_big', 0, 'src/big.py', 'fn_big', 'ANCHOR_UNCHANGED');",
        )
        .unwrap();
    drop(db_f);
    let mut pol_f = pol_1024.clone();
    pol_f.memory.max_aggregate_anchor_source_bytes = 2048;
    let out_f = analyze_l4_verified(
        &sess,
        &verified_sl,
        &L4Request {
            store_key: "repo:f".to_string(),
            memory_db_path: Some(db_f_path),
            memory_candidate_files: vec!["src/big.py".to_string()],
            ..L4Request::default()
        },
        &pol_f,
    )
    .unwrap();
    assert_eq!(out_f.memory.diagnostics.anchor_files_read, 0);
    assert_eq!(out_f.memory.diagnostics.aggregate_anchor_source_bytes_read, 0);
    assert_eq!(out_f.memory.diagnostics.anchor_source_budget_rejections, 1);

    // Control H: real UsableWithDirtyOverlay sharing max_aggregate_anchor_source_bytes between dirty & clean sources!
    let dirty_bytes = String::from_utf8(make_sized_py_module("d", 600)).unwrap();
    let fp_dirty = unified
        .build_anchor_from_bytes("src/a.py", dirty_bytes.as_bytes(), Some("fn_d"))
        .unwrap()
        .fp_v2_ast
        .unwrap();
    // Write dirty_bytes to src/a.py (dirty against HEAD), restore clean b_bytes, c_bytes, rem.py, etc.
    py_session_harness::write_files(
        repo.path(),
        &[
            ("src/a.py", &dirty_bytes),
            ("src/rem.py", &remain_ok_bytes),
        ],
    );
    let sess_dirty = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    assert!(matches!(
        sess_dirty.state,
        GraphFreshnessState::UsableWithDirtyOverlay { .. }
    ));
    let verified_sl_dirty = locate_verified_from_session(
        &sess_dirty,
        &HarvestRequest {
            query: "fn_c".to_string(),
            canonical_keys: vec!["src/c.py::fn_c#function".to_string()],
            ..HarvestRequest::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();

    // Shared ceiling = 1120:
    //   1) dirty src/a.py (600B) -> charged to dirty & aggregate (remaining = 520)
    //   2) clean src/b.py (1024B > 520) -> rejected pre-open!
    //   3) clean src/c.py (512B <= 520) -> read & admitted!
    //   4) repeated dirty src/a.py -> cache hit, ZERO recharge!
    let (db_h_path, db_h) = open_private_rollback_db(db_dir.path(), "h.db");
    db_h.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('sh_h1_dirty', 'repo:h', 'HIDDEN_INVARIANT', 'Dirty 600', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000040.0, 1796000040.0),
             ('sh_h2_bigclean', 'repo:h', 'HIDDEN_INVARIANT', 'Clean 1024 > rem 520', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000030.0, 1796000030.0),
             ('sh_h3_fitclean', 'repo:h', 'HIDDEN_INVARIANT', 'Clean 512 <= rem 520', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000020.0, 1796000020.0),
             ('sh_h4_dirty_cache', 'repo:h', 'HIDDEN_INVARIANT', 'Dirty cached hit', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000010.0, 1796000010.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, fp_v2_ast, last_state) VALUES
             ('anc_h1', 'sh_h1_dirty', 0, 'src/a.py', 'fn_d', 'src/a.py::fn_d#function', '{fp_dirty}', 'ANCHOR_UNCHANGED'),
             ('anc_h2', 'sh_h2_bigclean', 0, 'src/b.py', 'fn_b', 'src/b.py::fn_b#function', '{fp_b}', 'ANCHOR_UNCHANGED'),
             ('anc_h3', 'sh_h3_fitclean', 0, 'src/c.py', 'fn_c', 'src/c.py::fn_c#function', '{fp_c}', 'ANCHOR_UNCHANGED'),
             ('anc_h4', 'sh_h4_dirty_cache', 0, 'src/a.py', 'fn_d', 'src/a.py::fn_d#function', '{fp_dirty}', 'ANCHOR_UNCHANGED');"
        ))
        .unwrap();
    drop(db_h);

    let mut pol_h = L4Policy {
        now_unix_secs: Some(1_796_000_040),
        ..L4Policy::default()
    };
    pol_h.memory.max_single_anchor_file_bytes = 1024;
    pol_h.memory.max_aggregate_anchor_source_bytes = 1120;

    let out_h = analyze_l4_verified(
        &sess_dirty,
        &verified_sl_dirty,
        &L4Request {
            store_key: "repo:h".to_string(),
            memory_db_path: Some(db_h_path),
            memory_candidate_files: vec![
                "src/a.py".to_string(),
                "src/b.py".to_string(),
                "src/c.py".to_string(),
            ],
            ..L4Request::default()
        },
        &pol_h,
    )
    .unwrap();
    assert_eq!(out_h.memory.diagnostics.dirty_anchor_source_bytes_charged, 600);
    assert_eq!(out_h.memory.diagnostics.clean_anchor_source_bytes_read, 512);
    assert_eq!(out_h.memory.diagnostics.aggregate_anchor_source_bytes_read, 1112);
    assert_eq!(out_h.memory.diagnostics.anchor_files_read, 1);
    assert_eq!(out_h.memory.diagnostics.anchor_source_budget_rejections, 1);

    let h1 = out_h.memory.advisories.iter().find(|a| a.shard_id == "sh_h1_dirty").unwrap();
    let h2 = out_h.memory.advisories.iter().find(|a| a.shard_id == "sh_h2_bigclean").unwrap();
    let h3 = out_h.memory.advisories.iter().find(|a| a.shard_id == "sh_h3_fitclean").unwrap();
    let h4 = out_h.memory.advisories.iter().find(|a| a.shard_id == "sh_h4_dirty_cache").unwrap();
    assert_eq!(h1.validation.anchor_verification_quality, AnchorVerificationQuality::FullAstV2Verified);
    assert_eq!(h2.validation.session_coherence, SessionCoherenceState::SourceReadBudgetExceeded);
    assert_eq!(h3.validation.anchor_verification_quality, AnchorVerificationQuality::FullAstV2Verified);
    assert_eq!(h4.validation.anchor_verification_quality, AnchorVerificationQuality::FullAstV2Verified);
}

#[cfg(feature = "lang-python")]
#[test]
fn memory_03a_locate_revision_bound_ancestry_and_applicability_parity() {
    use priornoesis_locate::{
        analyze_l4_verified, evaluate_freshness_and_open, locate_verified_from_session,
        FreshnessPolicy, HarvestRequest, LocateGitAncestryState, LocatePolicy, OpenViewMode,
    };
    use priornoesis_memory::ShardApplicability;
    use std::process::Command;

    let v1 = "def check_item(x: int) -> int:\n    return x + 1\n";
    let v2 = "def check_item(x: int) -> int:\n    return x + 2\n";
    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    py_session_harness::init_git_repo(repo.path());
    py_session_harness::write_files(repo.path(), &[("src/mod_a.py", v1)]);
    py_session_harness::commit_all(repo.path(), "c_base");

    let git_out = |args: &[&str]| {
        let o = Command::new("git").args(args).current_dir(repo.path()).output().unwrap();
        assert!(o.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let c_base = git_out(&["rev-parse", "HEAD"]);

    // Diverged commit c_other on feat_a
    git_out(&["checkout", "-b", "feat_a"]);
    py_session_harness::write_files(repo.path(), &[("src/mod_a.py", v2)]);
    py_session_harness::commit_all(repo.path(), "c_other");
    let c_other = git_out(&["rev-parse", "HEAD"]);

    // Move back to main (from c_base) so c_base IS an ancestor of HEAD, c_other is NOT an ancestor of HEAD
    git_out(&["checkout", "-B", "main", &c_base]);
    py_session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    let unified = priornoesis_graph::UnifiedSymbolResolver::new();
    let fp_v1 = unified
        .build_anchor_from_bytes("src/mod_a.py", v1.as_bytes(), Some("check_item"))
        .unwrap()
        .fp_v2_ast
        .unwrap();
    let fp_v2 = unified
        .build_anchor_from_bytes("src/mod_a.py", v2.as_bytes(), Some("check_item"))
        .unwrap()
        .fp_v2_ast
        .unwrap();
    let dead_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state_03a_p5.db");
    db.conn()
        .execute_batch(&format!(
            "PRAGMA ignore_check_constraints = ON;
             INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, source_commit,
                recorded_branch, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('sh_anc_match', 'repo:p5', 'HIDDEN_INVARIANT', 'Ancestor match claim', 'revision_bound', 'TENTATIVE', 'active', '{c_base}', 'main', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_nonanc_unch', 'repo:p5', 'HIDDEN_INVARIANT', 'NonAncestor unchanged claim', 'revision_bound', 'TENTATIVE', 'active', '{c_other}', 'feat_a', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_nonanc_mod', 'repo:p5', 'HIDDEN_INVARIANT', 'NonAncestor modified claim', 'revision_bound', 'TENTATIVE', 'active', '{c_other}', 'feat_a', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_missing_oid_mod', 'repo:p5', 'HIDDEN_INVARIANT', 'Missing commit modified claim', 'revision_bound', 'TENTATIVE', 'active', '{dead_oid}', 'gone', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_no_commit', 'repo:p5', 'HIDDEN_INVARIANT', 'No commit claim', 'revision_bound', 'TENTATIVE', 'active', NULL, 'main', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_bad_scope', 'repo:p5', 'HIDDEN_INVARIANT', 'Malformed scope claim', 'bogus_scope', 'TENTATIVE', 'active', NULL, NULL, 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0);
             PRAGMA ignore_check_constraints = OFF;
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, fp_v2_ast, last_state) VALUES
             ('a_1', 'sh_anc_match', 0, 'src/mod_a.py', 'check_item', 'src/mod_a.py::check_item#function', '{fp_v1}', 'ANCHOR_UNCHANGED'),
             ('a_2', 'sh_nonanc_unch', 0, 'src/mod_a.py', 'check_item', 'src/mod_a.py::check_item#function', '{fp_v1}', 'ANCHOR_UNCHANGED'),
             ('a_3', 'sh_nonanc_mod', 0, 'src/mod_a.py', 'check_item', 'src/mod_a.py::check_item#function', '{fp_v2}', 'ANCHOR_UNCHANGED'),
             ('a_4', 'sh_missing_oid_mod', 0, 'src/mod_a.py', 'check_item', 'src/mod_a.py::check_item#function', '{fp_v2}', 'ANCHOR_UNCHANGED'),
             ('a_5', 'sh_no_commit', 0, 'src/mod_a.py', 'check_item', 'src/mod_a.py::check_item#function', '{fp_v1}', 'ANCHOR_UNCHANGED'),
             ('a_6', 'sh_bad_scope', 0, 'src/mod_a.py', 'check_item', 'src/mod_a.py::check_item#function', '{fp_v1}', 'ANCHOR_UNCHANGED');"
        ))
        .unwrap();
    drop(db);

    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let verified_sl = locate_verified_from_session(
        &sess,
        &HarvestRequest {
            query: "check_item".into(),
            canonical_keys: vec!["src/mod_a.py::check_item#function".into()],
            ..HarvestRequest::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();

    let req = L4Request {
        store_key: "repo:p5".into(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/mod_a.py".into()],
        ..L4Request::default()
    };
    let mut pol_enabled = L4Policy::l5_production_wal();
    pol_enabled.now_unix_secs = Some(1_796_000_000);
    assert!(pol_enabled.memory.enable_git_ancestry_check);

    let out = analyze_l4_verified(&sess, &verified_sl, &req, &pol_enabled).unwrap();
    assert_eq!(out.memory.diagnostics.git_ancestry_checks_run, 3, "deduped c_other check across two shards");
    let find_adv = |id: &str| out.memory.advisories.iter().find(|a| a.shard_id == id).unwrap();

    let s1 = find_adv("sh_anc_match");
    assert_eq!(s1.validation.git_ancestry, LocateGitAncestryState::Ancestor);
    assert_eq!(s1.validation.applicability, ShardApplicability::Applicable);
    assert_eq!(s1.validation.influence_state, MemoryInfluenceState::AdmittedAdvisory);

    let s2 = find_adv("sh_nonanc_unch");
    assert_eq!(s2.validation.git_ancestry, LocateGitAncestryState::NonAncestor);
    assert_eq!(s2.validation.applicability, ShardApplicability::Uncertain);
    assert_eq!(s2.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);
    assert!(s2.validation.reason_codes.contains(&MemoryReasonCode::RevisionNotAncestor));

    let s3 = find_adv("sh_nonanc_mod");
    assert_eq!(s3.validation.git_ancestry, LocateGitAncestryState::NonAncestor);
    assert_eq!(s3.validation.applicability, ShardApplicability::NotApplicable);
    assert_eq!(s3.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);
    assert!(s3.validation.reason_codes.contains(&MemoryReasonCode::RevisionNotApplicable));

    let s4 = find_adv("sh_missing_oid_mod");
    assert_eq!(s4.validation.git_ancestry, LocateGitAncestryState::Unknown);
    assert_eq!(s4.validation.applicability, ShardApplicability::Uncertain);
    assert!(s4.validation.reason_codes.contains(&MemoryReasonCode::GitAncestryCheckSkippedOrUnavailable));

    let s5 = find_adv("sh_no_commit");
    assert_eq!(s5.validation.git_ancestry, LocateGitAncestryState::Unknown);
    assert_eq!(s5.validation.applicability, ShardApplicability::Uncertain);
    assert_eq!(s5.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);

    let s6 = find_adv("sh_bad_scope");
    assert_eq!(s6.validation.applicability, ShardApplicability::Uncertain);
    assert_eq!(s6.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);
    assert!(s6.validation.reason_codes.contains(&MemoryReasonCode::MalformedOrUnverifiedMetadata));

    // When enable_git_ancestry_check = false, even sh_anc_match must stay Uncertain + AdvisoryWithCaveat
    let mut pol_disabled = L4Policy::default();
    pol_disabled.now_unix_secs = Some(1_796_000_000);
    let out_dis = analyze_l4_verified(&sess, &verified_sl, &req, &pol_disabled).unwrap();
    let d1 = out_dis.memory.advisories.iter().find(|a| a.shard_id == "sh_anc_match").unwrap();
    assert_eq!(d1.validation.git_ancestry, LocateGitAncestryState::Unknown);
    assert_eq!(d1.validation.applicability, ShardApplicability::Uncertain);
    assert_eq!(d1.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);
}

#[cfg(feature = "lang-python")]
#[test]
fn memory_03a_locate_multi_anchor_target_removed_ambiguous_legacy_and_parse_error() {
    let clean_py = b"class Svc:\n    def handle(self):\n        return 1\n\ndef ambig():\n    return 1\n\ndef ambig():\n    return 2\n";
    let broken_py = b"def broken(:\n    pass\n";

    let repo = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join("src/clean.py"), clean_py).unwrap();
    fs::write(repo.path().join("src/broken.py"), broken_py).unwrap();

    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/clean.py", "clean", 0);
    // Add Class.method node to verify qualified `Svc.handle` without canonical_key is NOT marked TargetRemoved
    let qual_ck = "src/clean.py::Svc.handle#method".to_string();
    ir.nodes.insert(
        qual_ck.clone(),
        std::sync::Arc::new(IrNode {
            canonical_key: qual_ck,
            file_path: "src/clean.py".into(),
            module_name: "clean".into(),
            container: Some("Svc".into()),
            name: "handle".into(),
            qualified_name: "Svc.handle".into(),
            kind: "method".into(),
            start_line: 2,
            end_line: 3,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".into(),
            docstring: None,
        })
    );
    // Add `ambig` symbol node so view_sym_present is true and resolver returns AmbiguousTarget
    let ambig_ck = "src/clean.py::ambig#function".to_string();
    ir.nodes.insert(
        ambig_ck.clone(),
        std::sync::Arc::new(IrNode {
            canonical_key: ambig_ck,
            file_path: "src/clean.py".into(),
            module_name: "clean".into(),
            container: None,
            name: "ambig".into(),
            qualified_name: "ambig".into(),
            kind: "function".into(),
            start_line: 5,
            end_line: 6,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".into(),
            docstring: None,
        })
    );
    // Add broken file with module node (Tier 1A requires >=1 module node) and parse_status = "partial_error"
    add_file(&mut ir, "src/broken.py", "broken", 0);
    if let Some(f) = ir.files.get_mut("src/broken.py") {
        f.parse_error_count = 1;
        f.capability = py_cap(0, "partial_error");
        f.resolution_completeness = IrResolutionCompleteness::ConservativeApproximate;
    }
    let view = build_owned_view(ir, 1);

    let unified = priornoesis_graph::UnifiedSymbolResolver::new();
    let qual_v2 = unified
        .build_anchor_from_bytes("src/clean.py", clean_py, Some("Svc.handle"))
        .unwrap()
        .fp_v2_ast
        .unwrap();

    let mut digests = BTreeMap::new();
    digests.insert(
        "src/clean.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(clean_py), clean_py.len()),
    );
    digests.insert(
        "src/broken.py".to_string(),
        (priornoesis_graph::compute_source_content_blake3(broken_py), broken_py.len()),
    );

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state_03a_p6.db");
    db.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at) VALUES
             ('sh_2rem', 'repo:p6', 'HIDDEN_INVARIANT', 'Two anchors both absent', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_1of2', 'repo:p6', 'HIDDEN_INVARIANT', 'One absent one present', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_amb2', 'repo:p6', 'HIDDEN_INVARIANT', 'Ambiguous 2-anchor ordinal', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_leg_py', 'repo:p6', 'HIDDEN_INVARIANT', 'Legacy py sha1 without bridge', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_parse_err', 'repo:p6', 'HIDDEN_INVARIANT', 'Syntax error parse unavailable', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0),
             ('sh_qual_ok', 'repo:p6', 'HIDDEN_INVARIANT', 'Qualified name without ckey', 'repository', 'TENTATIVE', 'active', 'manual', '{{}}', 1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, canonical_key, signature_hash, fp_v1_legacy, fp_v2_ast, last_state) VALUES
             ('a_2r_0', 'sh_2rem', 0, 'src/gone1.py', 'f1', NULL, NULL, NULL, NULL, 'ANCHOR_UNCHANGED'),
             ('a_2r_1', 'sh_2rem', 1, 'src/gone2.py', 'f2', NULL, NULL, NULL, NULL, 'ANCHOR_UNCHANGED'),
             ('a_1o2_0', 'sh_1of2', 0, 'src/gone1.py', 'f1', NULL, NULL, NULL, NULL, 'ANCHOR_UNCHANGED'),
             ('a_1o2_1', 'sh_1of2', 1, 'src/clean.py', 'Svc.handle', 'src/clean.py::Svc.handle#method', NULL, NULL, '{qual_v2}', 'ANCHOR_UNCHANGED'),
             ('a_amb_0', 'sh_amb2', 0, 'src/clean.py', 'Svc.handle', 'src/clean.py::Svc.handle#method', NULL, NULL, '{qual_v2}', 'ANCHOR_UNCHANGED'),
             ('a_amb_1', 'sh_amb2', 1, 'src/clean.py', 'ambig', NULL, '00000000_0', NULL, '{qual_v2}', 'ANCHOR_UNCHANGED'),
             ('a_leg_0', 'sh_leg_py', 0, 'src/clean.py', 'Svc.handle', NULL, NULL, 'sha1:0123456789abcdef', NULL, 'ANCHOR_UNCHANGED'),
             ('a_pe_0', 'sh_parse_err', 0, 'src/broken.py', 'broken', 'src/broken.py::broken#function', NULL, NULL, 'ast-v2:python:1:1:112233445566778899aabbccddeeff00', 'ANCHOR_UNCHANGED'),
             ('a_qk_0', 'sh_qual_ok', 0, 'src/clean.py', 'Svc.handle', NULL, NULL, NULL, '{qual_v2}', 'ANCHOR_UNCHANGED');"
        ))
        .unwrap();
    drop(db);

    let sl = make_synthetic_shortlist(
        view.generation_id(),
        &["src/clean.py", "src/broken.py", "src/gone1.py", "src/gone2.py"],
    );
    let req = L4Request {
        store_key: "repo:p6".into(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec![
            "src/clean.py".into(),
            "src/broken.py".into(),
            "src/gone1.py".into(),
            "src/gone2.py".into(),
        ],
        ..L4Request::default()
    };
    let pol = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };

    let out = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        Some(repo.path()),
        Some(&digests),
        false,
        &req,
        &pol,
        None,
    )
    .unwrap();
    let find_adv = |id: &str| out.memory.advisories.iter().find(|a| a.shard_id == id).unwrap();

    // 2-of-2 removed -> TargetRemoved + RemovedInSession
    let r2 = find_adv("sh_2rem");
    assert_eq!(r2.validation.anchor_state, AnchorState::TargetRemoved);
    assert_eq!(r2.validation.session_coherence, SessionCoherenceState::RemovedInSession);

    // 1-of-2 removed -> PartialAnchorRemoved
    let r1 = find_adv("sh_1of2");
    assert_eq!(r1.validation.anchor_state, AnchorState::PartialAnchorRemoved);
    assert_eq!(r1.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);

    // 2-anchor AmbiguousTarget -> preserved + AdvisoryWithCaveat
    let amb = find_adv("sh_amb2");
    assert_eq!(amb.validation.anchor_state, AnchorState::AmbiguousTarget);
    assert_eq!(amb.validation.influence_state, MemoryInfluenceState::AdvisoryWithCaveat);
    assert!(amb.validation.reason_codes.contains(&MemoryReasonCode::AmbiguousAnchorTarget));

    // Legacy py v1 VerificationUnavailable -> NOT coerced to CodeModifiedSinceSaved / LegacyV1Only
    let leg = find_adv("sh_leg_py");
    assert_eq!(leg.validation.anchor_state, AnchorState::VerificationUnavailable);
    assert_eq!(leg.validation.anchor_verification_quality, AnchorVerificationQuality::VerificationUnavailable);

    // Parse error file -> VerificationUnavailable (NEVER TargetRemoved!)
    let pe = find_adv("sh_parse_err");
    assert_eq!(pe.validation.anchor_state, AnchorState::VerificationUnavailable);
    assert!(!pe.validation.reason_codes.contains(&MemoryReasonCode::TargetRemoved));

    // Qualified Svc.handle without canonical_key -> AnchorUnchanged (NOT TargetRemoved!)
    let qk = find_adv("sh_qual_ok");
    assert_eq!(qk.validation.anchor_state, AnchorState::AnchorUnchanged);
}

#[test]
fn memory_04c_p8_p9_enforce_memory_cap_preserves_conflict_qualifications() {
    let mut ir = GraphIr::default();
    add_file(&mut ir, "src/mode.py", "mode", 0);
    let _f = add_fn_node_with_fp(&mut ir, "src/mode.py", "mode", "run_mode", 1, 10, None);
    let view = build_owned_view(ir, 1);
    let sl = make_synthetic_shortlist(view.generation_id(), &["src/mode.py"]);

    let db_dir = TempDir::new().unwrap();
    let (db_path, db) = open_private_rollback_db(db_dir.path(), "state.db");
    db.conn()
        .execute_batch(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw,
                evidence_meta_json, corroboration_count, version, created_at, updated_at
             ) VALUES
             ('S_A_CONF_1', 'repo:deadbeef04c', 'HIDDEN_INVARIANT',
              'Preserve conflict qualification integrity on mode path alpha', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0),
             ('S_A_CONF_2', 'repo:deadbeef04c', 'HIDDEN_INVARIANT',
              'Never alter conflict partners when enforcing memory DTO byte budget', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0),
             ('S_Z_DROP_3', 'repo:deadbeef04c', 'COSTLY_DEAD_END',
              'Trailing advisory three pushed over tight max_memory_dto_bytes cap cleanly without corrupting prior shards', 'repository', 'TENTATIVE', 'active', 'manual', '{}',
              1, 1, 1796000000.0, 1796000000.0);
             INSERT INTO memory_anchors (
                anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state
             ) VALUES
             ('anc_k1', 'S_A_CONF_1', 0, 'src/mode.py', 'run_mode', 'ANCHOR_UNCHANGED'),
             ('anc_k2', 'S_A_CONF_2', 0, 'src/mode.py', 'run_mode', 'ANCHOR_UNCHANGED'),
             ('anc_d3', 'S_Z_DROP_3', 0, 'src/mode.py', 'run_mode', 'ANCHOR_UNCHANGED');
             INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type) VALUES
             ('S_A_CONF_1', 'S_A_CONF_2', 'conflicts_with'),
             ('S_A_CONF_2', 'S_A_CONF_1', 'conflicts_with');",
        )
        .unwrap();
    drop(db);

    let req = L4Request {
        store_key: "repo:deadbeef04c".to_string(),
        memory_db_path: Some(db_path),
        memory_candidate_files: vec!["src/mode.py".to_string()],
        ..L4Request::default()
    };
    let out_full = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req,
        &L4Policy {
            now_unix_secs: Some(1_796_000_000),
            ..L4Policy::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(out_full.memory.advisories.len(), 3);
    let full_bytes = out_full.memory.diagnostics.dto_logical_bytes;
    assert!(full_bytes > 300);

    // 1. Tighten max_memory_dto_bytes by 1 byte below full_bytes -> drops whole trailing S_Z_DROP_3.
    let mut pol_tight = L4Policy {
        now_unix_secs: Some(1_796_000_000),
        ..L4Policy::default()
    };
    pol_tight.memory.max_memory_dto_bytes = full_bytes - 1;
    let out_trimmed2 = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req,
        &pol_tight,
        None,
    )
    .unwrap();
    assert!(out_trimmed2.memory.diagnostics.truncated_by_dto_budget);
    assert_eq!(out_trimmed2.memory.advisories.len(), 2);
    for adv in &out_trimmed2.memory.advisories {
        assert_eq!(adv.conflict_partners.len(), 1, "retained advisory must keep full conflict_partners");
        assert!(!adv.links.is_empty(), "retained advisory must keep full links");
        assert!(!adv.anchors.is_empty(), "retained advisory must keep full anchors");
    }

    // 2. Tighten below 2-advisory size -> drops whole S_A_CONF_2 while retained S_A_CONF_1 preserves conflict_partners!
    let two_bytes = out_trimmed2.memory.diagnostics.dto_logical_bytes;
    pol_tight.memory.max_memory_dto_bytes = two_bytes - 1;
    let out_trimmed1 = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req,
        &pol_tight,
        None,
    )
    .unwrap();
    assert!(out_trimmed1.memory.diagnostics.truncated_by_dto_budget);
    assert_eq!(out_trimmed1.memory.advisories.len(), 1);
    let kept = &out_trimmed1.memory.advisories[0];
    assert_eq!(kept.shard_id, "S_A_CONF_1");
    assert_eq!(kept.conflict_partners.len(), 1);
    assert_eq!(kept.conflict_partners[0].partner_id, "S_A_CONF_2");
    assert!(!kept.links.is_empty());
    assert!(!kept.anchors.is_empty());
}
