//! Phase 3-L3 Partitioned Ranking, Bounded Metadata-Only Judgment, Adaptive Shortlist,
//! Structural Authority (`ER-L3-01..06`), 7 Positive Setup Controls (`V20`), and Stored-Docstring
//! Discovery (`DS01`–`DS10`) Verification Suite (`V09`–`V12`).

use priornoesis_graph::{
    CapabilitySupport, DocstringPartition, DocstringScanStatus, DocstringSearchError,
    DocstringSearchLimits, FileCapability, FileId, FileUnresolvedItems, GraphEdgeRef,
    GraphIndexView, GraphNodeRef, GraphViewCapabilities, LexicalPartition, NodeAstFp, NodeId,
    PartitionedSearchError, PartitionedSearchQuota, SearchHit, UnresolvedItemsUnavailableReason,
    HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
};
use priornoesis_judgment::{lint_questions, DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
#[cfg(feature = "lang-python")]
use priornoesis_locate::{HarvestBudgets, RetrievalVocabularyScope};
use priornoesis_locate::{
    build_metadata_only_decision_request, build_shortlist_unverified_synthetic,
    candidate_mandatory_bytes, evaluate_unverified_external_harvest, harvest_verified_with_handle,
    judge_unverified_synthetic, rank_unverified_synthetic, CandidateSource,
    DocstringEvidenceRecord, HarvestChannel, HarvestError, HarvestL3Policy,
    HarvestProvenanceAuthority, HarvestRequest, HarvestViewHandle, JudgeError, JudgmentConfig,
    JudgmentPolicy, JudgmentStatus, LexicalScoreRecord, MatchedSymbol, OmittedPartitionRecord,
    OmittedReason, RankError, RankPolicy, RankTier, RankedCandidate, RetrievalSummaryStatus,
    ScoreComparability, ShortlistError, ShortlistExpansionReason, ShortlistPolicy,
    UnverifiedSyntheticRankCandidate, UnverifiedSyntheticRankInput,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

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

fn unresolved_stub(known_count: u32) -> FileUnresolvedItems {
    FileUnresolvedItems::Unavailable {
        known_count: Some(known_count),
        reason: UnresolvedItemsUnavailableReason::NotPersistedInSnapshotFormat { format_version: 2 },
    }
}

fn synth_cand(
    rel_path: &str,
    source: CandidateSource,
    channels: Vec<HarvestChannel>,
    local_rank: Option<usize>,
    lex_score: Option<(f32, ScoreComparability)>,
    view_gen: &str,
) -> UnverifiedSyntheticRankCandidate {
    UnverifiedSyntheticRankCandidate {
        rel_path: rel_path.to_string(),
        file_id: Some(FileId(1)),
        view_generation_id: view_gen.to_string(),
        source,
        best_channel: None,
        channels,
        matched_symbols: Vec::new(),
        lexical_score: lex_score.map(|(score, comparability)| LexicalScoreRecord {
            score,
            comparability,
        }),
        partition_local_rank: local_rank,
        docstring_evidence: None,
        file_capability: Some(cap_py("ok", 0)),
        unresolved_items: unresolved_stub(0),
        community: None,
    }
}

type MockResponseFn =
    Box<dyn Fn(&DecisionRequest) -> Result<DecisionResponse, JudgmentError> + Send + Sync>;

struct MockBackend {
    calls: AtomicUsize,
    last_requests: Mutex<Vec<DecisionRequest>>,
    response_fn: MockResponseFn,
}

impl MockBackend {
    fn new(
        f: impl Fn(&DecisionRequest) -> Result<DecisionResponse, JudgmentError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            last_requests: Mutex::new(Vec::new()),
            response_fn: Box::new(f),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DecisionBackend for MockBackend {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.last_requests.lock().unwrap().push(req.clone());
        (self.response_fn)(req)
    }
}

struct MockExternalView {
    gen_id: String,
    files: Vec<String>,
    nodes: Vec<GraphNodeRef>,
    search_hits: Vec<SearchHit>,
    caps: GraphViewCapabilities,
}

impl GraphIndexView for MockExternalView {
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
    fn lookup_symbol(&self, ck: &str) -> Option<GraphNodeRef> {
        self.nodes.iter().find(|n| n.canonical_key == ck).cloned()
    }
    fn symbols_in_file(&self, rel_path: &str) -> Vec<GraphNodeRef> {
        let Some(fid) = self.files.iter().position(|p| p == rel_path) else {
            return Vec::new();
        };
        self.nodes
            .iter()
            .filter(|n| n.file_id.0 as usize == fid)
            .cloned()
            .collect()
    }
    fn incoming_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> {
        Vec::new()
    }
    fn outgoing_edges(&self, _: NodeId) -> Vec<GraphEdgeRef> {
        Vec::new()
    }
    fn search_terms(&self, _: &[String], limit: usize) -> Vec<SearchHit> {
        self.search_hits.iter().take(limit).cloned().collect()
    }
    fn file_capability(&self, rp: &str) -> Option<FileCapability> {
        self.files.iter().any(|p| p == rp).then(|| cap_py("ok", 0))
    }
    fn capabilities(&self) -> GraphViewCapabilities {
        self.caps
    }
    fn file_count(&self) -> usize {
        self.files.len()
    }
    fn file_path(&self, fid: FileId) -> Option<String> {
        self.files.get(fid.0 as usize).cloned()
    }
    fn files(&self) -> Vec<String> {
        self.files.clone()
    }
    fn files_with_prefix(&self, prefix: &str, limit: usize) -> Vec<String> {
        self.files
            .iter()
            .filter(|p| p.starts_with(prefix))
            .take(limit)
            .cloned()
            .collect()
    }
    fn node_by_id(&self, nid: NodeId) -> Option<GraphNodeRef> {
        self.nodes.iter().find(|n| n.id == nid).cloned()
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
fn l3_fix03_quota_arithmetic_zero_and_overflow_controls() {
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
    assert!(PartitionedSearchQuota {
        total_limit: 0,
        min_delta_quota: 0,
        min_base_quota: 0,
        per_partition_raw_limit: 16,
        max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
    }
    .validate()
    .is_ok());
}

#[test]
fn l3_fix07_08_pinned_capacity_and_exact_156b_context_overflow_controls() {
    let p_a = synth_cand(
        "src/mod_a.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::FilePath],
        None,
        None,
        "g1",
    );
    let p_b = synth_cand(
        "src/mod_b.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::FilePath],
        None,
        None,
        "g1",
    );
    assert_eq!(candidate_mandatory_bytes(&RankedCandidate {
        rel_path: "src/mod_a.py".to_string(),
        file_id: Some(FileId(1)),
        view_generation_id: "g1".to_string(),
        source: CandidateSource::BaseSnapshot,
        tier: RankTier::ExactFilePath,
        identity_pinned: true,
        best_channel: HarvestChannel::FilePath,
        channels: vec![HarvestChannel::FilePath],
        distinct_eligible_channel_count: 1,
        partition_local_rank: None,
        lexical_score: None,
        docstring_evidence: None,
        matched_symbols: Vec::new(),
        file_capability: None,
        unresolved_items: unresolved_stub(0),
        community: None,
    }), 78);

    let input_2 = UnverifiedSyntheticRankInput {
        view_generation_id: "g1".to_string(),
        requested_pinned_identities: 2,
        candidates: vec![p_a, p_b],
        ..Default::default()
    };
    let ranked_2 = rank_unverified_synthetic(&input_2, &RankPolicy::verified_default()).unwrap();
    let judged_2 = judge_unverified_synthetic(ranked_2, None, &JudgmentPolicy::DisabledOffline).unwrap();
    let err_156 = build_shortlist_unverified_synthetic(
        judged_2,
        &ShortlistPolicy {
            min_shortlist: 1,
            max_shortlist: 4,
            context_byte_budget: 150,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap_err();
    assert_eq!(
        err_156,
        ShortlistError::PinnedContextBudgetExceeded {
            required_bytes: 156,
            context_byte_budget: 150,
        }
    );

    // L3-FIX-07: resolved pinned identities (5) exceed max_shortlist (4) -> fail closed
    let mut five = Vec::new();
    for i in 0..5 {
        five.push(synth_cand(
            &format!("src/p{i}.py"),
            CandidateSource::BaseSnapshot,
            vec![HarvestChannel::FilePath],
            None,
            None,
            "g1",
        ));
    }
    let ranked_5 = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g1".to_string(),
            candidates: five,
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let judged_5 = judge_unverified_synthetic(ranked_5, None, &JudgmentPolicy::DisabledOffline).unwrap();
    assert_eq!(
        build_shortlist_unverified_synthetic(
            judged_5,
            &ShortlistPolicy {
                min_shortlist: 1,
                max_shortlist: 4,
                context_byte_budget: 4096,
                max_symbols_per_shortlist_candidate: 8,
            },
            CapabilitySupport::Unsupported,
        )
        .unwrap_err(),
        ShortlistError::PinnedIdentityCapacityExceeded {
            resolved: 5,
            max_shortlist: 4,
        }
    );
}

#[test]
fn l3_fix09_non_finite_and_negative_lexical_score_rejected() {
    for (rel, bad_sc) in [
        ("a.py", f32::NAN),
        ("b.py", f32::INFINITY),
        ("c.py", -0.01f32),
    ] {
        let input = UnverifiedSyntheticRankInput {
            view_generation_id: "g_bad".to_string(),
            candidates: vec![synth_cand(
                rel,
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(1),
                Some((bad_sc, ScoreComparability::BaseSnapshotBm25)),
                "g_bad",
            )],
            ..Default::default()
        };
        assert_eq!(
            rank_unverified_synthetic(&input, &RankPolicy::verified_default()).unwrap_err(),
            RankError::InvalidLexicalScore {
                rel_path: rel.to_string(),
                bits: bad_sc.to_bits(),
            }
        );
    }
}

#[test]
fn l3_fix10_malformed_empty_and_duplicate_channels_rejected() {
    let empty = UnverifiedSyntheticRankInput {
        view_generation_id: "g_ch".to_string(),
        candidates: vec![synth_cand(
            "x.py",
            CandidateSource::BaseSnapshot,
            vec![],
            None,
            None,
            "g_ch",
        )],
        ..Default::default()
    };
    assert_eq!(
        rank_unverified_synthetic(&empty, &RankPolicy::verified_default()).unwrap_err(),
        RankError::EmptyChannelEvidence {
            rel_path: "x.py".to_string(),
        }
    );

    let dup = UnverifiedSyntheticRankInput {
        view_generation_id: "g_ch".to_string(),
        candidates: vec![synth_cand(
            "y.py",
            CandidateSource::BaseSnapshot,
            vec![HarvestChannel::FilePath, HarvestChannel::FilePath],
            None,
            None,
            "g_ch",
        )],
        ..Default::default()
    };
    assert_eq!(
        rank_unverified_synthetic(&dup, &RankPolicy::verified_default()).unwrap_err(),
        RankError::DuplicateOrInconsistentChannels {
            rel_path: "y.py".to_string(),
        }
    );
}

#[test]
fn l3_fix11_unknown_backend_qids_atomic_batch_rejection() {
    let input = UnverifiedSyntheticRankInput {
        view_generation_id: "v1".to_string(),
        normalized_query: "scheduler".to_string(),
        candidates: vec![
            synth_cand(
                "src/one.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(1),
                Some((2.0, ScoreComparability::BaseSnapshotBm25)),
                "v1",
            ),
            synth_cand(
                "src/two.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(2),
                Some((1.0, ScoreComparability::BaseSnapshotBm25)),
                "v1",
            ),
        ],
        ..Default::default()
    };
    let ranked = rank_unverified_synthetic(&input, &RankPolicy::verified_default()).unwrap();
    let backend = MockBackend::new(|_req| {
        Ok(DecisionResponse::from_value(json!({
            "answers": {
                "c00": { "type": "score", "score": 1.0, "confidence": 0.6 },
                "c01": { "type": "score", "score": 4.0, "confidence": 0.9 },
                "q_c999": { "type": "score", "score": 4.0, "confidence": 1.0 }
            }
        })))
    });
    let judged = judge_unverified_synthetic(
        ranked,
        Some(&backend),
        &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
    )
    .unwrap();
    assert_eq!(backend.call_count(), 1);
    let sent = &backend.last_requests.lock().unwrap()[0];
    let lint_rep = lint_questions(&serde_json::to_value(sent).unwrap());
    assert!(lint_rep.ok && lint_rep.errors.is_empty() && lint_rep.warnings.is_empty());
    assert!(judged.dto.judgment.lint_ok);
    assert!(judged.dto.judgment.fallback_used);
    assert_eq!(
        judged.dto.judgment.status,
        JudgmentStatus::RejectedUnknownIds {
            unknown_qids: vec!["q_c999".to_string()],
        }
    );
    let paths: Vec<&str> = judged.dto.ranked.candidates.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(paths, vec!["src/one.py", "src/two.py"]);
}

#[test]
fn l3_fix12_missing_malformed_and_refused_judgment_fallback() {
    let base_input = UnverifiedSyntheticRankInput {
        view_generation_id: "v1".to_string(),
        normalized_query: "scheduler".to_string(),
        candidates: vec![
            synth_cand(
                "src/one.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(1),
                None,
                "v1",
            ),
            synth_cand(
                "src/two.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(2),
                None,
                "v1",
            ),
        ],
        ..Default::default()
    };
    let policy = JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default());

    for (resp_json, expected_status) in [
        (
            json!({"answers": {"c00": {"type": "score", "score": 2.0, "confidence": 0.8}}}),
            JudgmentStatus::RejectedInvalidPayload,
        ),
        (
            json!({
                "answers": {
                    "c00": {"type": "score", "score": 2.0, "confidence": 0.8},
                    "c01": {"type": "score", "score": 99.0, "confidence": 0.8}
                }
            }),
            JudgmentStatus::RejectedInvalidPayload,
        ),
        (
            json!({
                "answers": {
                    "c00": {"type": "score", "score": 2.0, "confidence": 0.8},
                    "c01": {"type": "refusal", "reason": "insufficient_metadata"}
                }
            }),
            JudgmentStatus::FallbackRefusal {
                refused_qids: vec!["c01".to_string()],
            },
        ),
    ] {
        let ranked = rank_unverified_synthetic(&base_input, &RankPolicy::verified_default()).unwrap();
        let backend = MockBackend::new(move |_| Ok(DecisionResponse::from_value(resp_json.clone())));
        let judged = judge_unverified_synthetic(ranked, Some(&backend), &policy).unwrap();
        assert_eq!(judged.dto.judgment.backend_call_count, 1);
        assert!(judged.dto.judgment.fallback_used);
        assert_eq!(judged.dto.judgment.status, expected_status);
        let order: Vec<&str> = judged.dto.ranked.candidates.iter().map(|c| c.rel_path.as_str()).collect();
        assert_eq!(order, vec!["src/one.py", "src/two.py"]);
    }
}

#[test]
fn l3_fix13_offline_policy_zero_backend_calls_non_adapter() {
    let ranked = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "v_off".to_string(),
            normalized_query: "entry".to_string(),
            candidates: vec![synth_cand(
                "core/entry.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(1),
                None,
                "v_off",
            )],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let backend = MockBackend::new(|_| unreachable!("offline policy must never call decide"));
    let judged = judge_unverified_synthetic(ranked, Some(&backend), &JudgmentPolicy::DisabledOffline).unwrap();
    assert_eq!(backend.call_count(), 0);
    assert_eq!(judged.dto.judgment.backend_call_count, 0);
    assert_eq!(judged.dto.judgment.status, JudgmentStatus::SkippedOfflinePolicy);

    // Also test trivial exact identity short-circuit even under ExplicitAuthorized
    let ranked_triv = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "v_triv".to_string(),
            requested_pinned_identities: 1,
            trivial_exact_identity_eligible: true,
            candidates: vec![synth_cand(
                "core/entry.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::FilePath],
                None,
                None,
                "v_triv",
            )],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let judged_triv = judge_unverified_synthetic(
        ranked_triv,
        Some(&backend),
        &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
    )
    .unwrap();
    assert_eq!(backend.call_count(), 0);
    assert_eq!(judged_triv.dto.judgment.status, JudgmentStatus::SkippedTrivialExactIdentity);
    let sl = build_shortlist_unverified_synthetic(
        judged_triv,
        &ShortlistPolicy::default(),
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert!(sl.diagnostics.trivially_short_circuited);
    assert_eq!(sl.diagnostics.retained_pinned_identities, 1);
}

#[test]
fn l3_fix14_synthetic_entrypoint_unverified_isolation_and_lint() {
    let ranked = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "v_syn".to_string(),
            normalized_query: "token".to_string(),
            candidates: vec![synth_cand(
                "src/a.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(1),
                None,
                "v_syn",
            )],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    assert!(ranked.dto.synthetic_unverified);
    assert_eq!(
        ranked.dto.provenance_authority,
        HarvestProvenanceAuthority::UnverifiedExternalView
    );
    assert_eq!(ranked.dto.freshness_state_kind, None);
    let (req, _, _, _, _, _) =
        build_metadata_only_decision_request(&ranked.dto, &JudgmentConfig::default()).unwrap();
    let lint_rep = lint_questions(&serde_json::to_value(&req).unwrap());
    assert!(lint_rep.ok && lint_rep.errors.is_empty() && lint_rep.warnings.is_empty());
}

#[test]
fn l3_fix15_simultaneous_saturation_and_unsupported_capabilities() {
    let caps = GraphViewCapabilities {
        node_by_id: CapabilitySupport::Supported,
        file_enumeration: CapabilitySupport::Supported,
        short_name_lookup: CapabilitySupport::Unsupported,
        prefix_lookup: CapabilitySupport::Supported,
        ast_fp_prefilter: CapabilitySupport::Unsupported,
        unresolved_items: CapabilitySupport::Unsupported,
        communities: CapabilitySupport::Unsupported,
        source_revision: CapabilitySupport::Unsupported,
    };
    let view = MockExternalView {
        gen_id: "ext-15".to_string(),
        files: vec!["other/f1.py".to_string(), "other/f2.py".to_string()],
        nodes: vec![
            GraphNodeRef {
                id: NodeId(0),
                file_id: FileId(0),
                canonical_key: "other/f1.py::<module>#module".to_string(),
                name: "<module>".to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
            },
            GraphNodeRef {
                id: NodeId(1),
                file_id: FileId(1),
                canonical_key: "other/f2.py::<module>#module".to_string(),
                name: "<module>".to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
            },
        ],
        search_hits: vec![
            SearchHit { node_id: NodeId(0), score: 1.0 },
            SearchHit { node_id: NodeId(1), score: 0.9 },
        ],
        caps,
    };
    let handle = HarvestViewHandle::for_unverified_external_view(&view).unwrap();
    let req = HarvestRequest {
        short_names: vec!["target".to_string()],
        search_terms: vec!["missing_after_cap".to_string()],
        scope_prefix: Some("isolated_none/".to_string()),
        ..Default::default()
    };
    let policy = HarvestL3Policy {
        quota: PartitionedSearchQuota {
            total_limit: 2,
            min_delta_quota: 0,
            min_base_quota: 0,
            per_partition_raw_limit: 2,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        },
        ..Default::default()
    };
    let rank_in = evaluate_unverified_external_harvest(&handle, &req, &policy).unwrap();
    let ranked = rank_unverified_synthetic(&rank_in, &RankPolicy::verified_default()).unwrap();
    let judged = judge_unverified_synthetic(ranked, None, &JudgmentPolicy::DisabledOffline).unwrap();
    let sl = build_shortlist_unverified_synthetic(
        judged,
        &ShortlistPolicy::default(),
        view.capabilities().communities,
    )
    .unwrap();
    assert!(sl.shortlist.is_empty());
    assert_eq!(sl.completeness.summary, RetrievalSummaryStatus::UnavailableCoreCapability);
    assert!(sl.completeness.capability_unavailable);
    assert!(sl.completeness.unverified_external);
    assert!(sl.completeness.hit_cap_possibly_saturated);
    assert!(sl.completeness.scope_filter_applied_post_fetch);
    assert!(sl.completeness.empty_is_not_proof_of_absence);
}

#[test]
fn l3_fix16a_unverified_external_score_isolation_controls() {
    let ranked = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g_ext".to_string(),
            candidates: vec![
                synth_cand(
                    "a_ext.py",
                    CandidateSource::UnverifiedExternal,
                    vec![HarvestChannel::LexicalSearchUnverifiedExternal],
                    None,
                    Some((999.0, ScoreComparability::UnverifiedExternalScore)),
                    "g_ext",
                ),
                synth_cand(
                    "z_base.py",
                    CandidateSource::BaseSnapshot,
                    vec![HarvestChannel::LexicalSearchBase],
                    Some(1),
                    Some((0.1, ScoreComparability::BaseSnapshotBm25)),
                    "g_ext",
                ),
            ],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let order: Vec<&str> = ranked.dto.candidates.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(order, vec!["z_base.py", "a_ext.py"]);

    // Unverified external channel under VerifiedStage0Session authority fails closed
    let err = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g_ver".to_string(),
            simulated_provenance_authority: Some(HarvestProvenanceAuthority::VerifiedStage0Session),
            candidates: vec![synth_cand(
                "a_ext.py",
                CandidateSource::UnverifiedExternal,
                vec![HarvestChannel::LexicalSearchUnverifiedExternal],
                None,
                Some((999.0, ScoreComparability::UnverifiedExternalScore)),
                "g_ver",
            )],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        RankError::UnverifiedScoreOnVerifiedSession {
            rel_path: "a_ext.py".to_string(),
        }
    );
}

#[test]
fn l3_er01_structural_harvest_authority_and_tamper_controls() {
    // ValidatedImmutableSnapshot & UnverifiedExternalView handles MUST fail closed on harvest_verified_with_handle
    let ext = MockExternalView {
        gen_id: "ext-er01".to_string(),
        files: vec!["src/a.py".to_string()],
        nodes: Vec::new(),
        search_hits: Vec::new(),
        caps: GraphViewCapabilities {
            node_by_id: CapabilitySupport::Supported,
            file_enumeration: CapabilitySupport::Supported,
            short_name_lookup: CapabilitySupport::Supported,
            prefix_lookup: CapabilitySupport::Supported,
            ast_fp_prefilter: CapabilitySupport::Unsupported,
            unresolved_items: CapabilitySupport::Unsupported,
            communities: CapabilitySupport::Unsupported,
            source_revision: CapabilitySupport::Unsupported,
        },
    };
    let h_ext = HarvestViewHandle::for_unverified_external_view(&ext).unwrap();
    assert_eq!(
        harvest_verified_with_handle(h_ext, &HarvestRequest::default(), &HarvestL3Policy::default())
            .err(),
        Some(HarvestError::NonSessionAuthorityRejected {
            found: HarvestProvenanceAuthority::UnverifiedExternalView,
        })
    );

    let owned = priornoesis_graph::OwnedCsrView::from_bytes(&{
        let mut ir = priornoesis_graph::GraphIr::default();
        ir.files.insert(
            "a.py".to_string(),
            priornoesis_graph::FileIrSummary {
                rel_path: "a.py".to_string(),
                module_name: "a".to_string(),
                content_blake3: "0".repeat(64),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: priornoesis_graph::IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: cap_py("ok", 0),
            },
        );
        ir.nodes.insert(
            "a.py::<module>#module".to_string(),
            std::sync::Arc::new(priornoesis_graph::IrNode {
                canonical_key: "a.py::<module>#module".to_string(),
                file_path: "a.py".to_string(),
                module_name: "a".to_string(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: "a".to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: priornoesis_graph::NodeIdentityKind::Module,
                identity_stability: priornoesis_graph::IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            })
        );
        let snap = priornoesis_graph::compile_graph_ir_to_csr(
            &ir,
            priornoesis_graph::CsrHeaderMetadata {
                generation_id: 1,
                git_oid_len: 0,
                git_head_oid: [0u8; 32],
                dirty_sig: [0u8; 16],
                built_at_unix: 1_700_000_000,
            },
        )
        .unwrap();
        priornoesis_graph::serialize_framed_snapshot(&snap).unwrap().0
    })
    .unwrap();
    let h_imm = HarvestViewHandle::for_immutable_owned(&owned);
    assert_eq!(
        harvest_verified_with_handle(h_imm, &HarvestRequest::default(), &HarvestL3Policy::default())
            .err(),
        Some(HarvestError::NonSessionAuthorityRejected {
            found: HarvestProvenanceAuthority::ValidatedImmutableSnapshot,
        })
    );

    // Synthetic tamper checks: conflicting Delta+Base channels & missing local rank fail closed
    let conflict = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g".to_string(),
            candidates: vec![synth_cand(
                "x.py",
                CandidateSource::DirtyDelta,
                vec![
                    HarvestChannel::LexicalSearchDelta,
                    HarvestChannel::LexicalSearchBase,
                ],
                Some(1),
                None,
                "g",
            )],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    );
    assert_eq!(
        conflict.unwrap_err(),
        RankError::ConflictingPartitionEvidence {
            rel_path: "x.py".to_string(),
        }
    );

    let missing_lr = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g".to_string(),
            candidates: vec![synth_cand(
                "x.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                None,
                None,
                "g",
            )],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    );
    assert_eq!(
        missing_lr.unwrap_err(),
        RankError::MissingPartitionLocalRank {
            rel_path: "x.py".to_string(),
        }
    );
}

#[test]
fn l3_er03_downstream_lexical_floors_p1_p2_p3_and_budget_stop_controls() {
    // 1. P2 tie group + strict prefix byte-budget stop (`ER-L3-03-P2-TIE-AND-BYTE-STOP`, g_p2p3, budget=350)
    let p2_in = UnverifiedSyntheticRankInput {
        view_generation_id: "g_p2p3".to_string(),
        candidates: vec![
            synth_cand("a_delta1.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(1), None, "g_p2p3"),
            synth_cand("b_base1.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(1), None, "g_p2p3"),
            synth_cand("c_delta2.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(2), None, "g_p2p3"),
            synth_cand(
                "deep/nested/subsystem/component/module/d_base2_long_path.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(2),
                None,
                "g_p2p3",
            ),
            synth_cand("e_delta3.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(3), None, "g_p2p3"),
        ],
        ..Default::default()
    };
    let r_p2 = rank_unverified_synthetic(&p2_in, &RankPolicy::verified_default()).unwrap();
    let j_p2 = judge_unverified_synthetic(r_p2, None, &JudgmentPolicy::DisabledOffline).unwrap();
    let s_p2 = build_shortlist_unverified_synthetic(
        j_p2,
        &ShortlistPolicy {
            min_shortlist: 3,
            max_shortlist: 6,
            context_byte_budget: 350,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert_eq!(s_p2.diagnostics.target_k_before_budget, 4);
    assert_eq!(s_p2.diagnostics.selected_indices_before_budget, vec![0, 1, 2, 3]);
    assert!(s_p2.diagnostics.reasons.contains(&ShortlistExpansionReason::LexicalTopRankTieGroup));
    let paths_p2: Vec<&str> = s_p2.shortlist.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(paths_p2, vec!["a_delta1.py", "b_base1.py", "c_delta2.py"]);
    assert!(!paths_p2.contains(&"e_delta3.py"));
    assert!(s_p2.diagnostics.budget_exhausted);
    assert!(s_p2.diagnostics.shortlist_truncated_by_budget);

    // 2. P3 insertion & byte-budget loss (`ER-L3-03-P3-INSERTION-AND-BYTE-LOSS`, g_p3_loss, budget=340)
    let p3_loss_in = UnverifiedSyntheticRankInput {
        view_generation_id: "g_p3_loss".to_string(),
        candidates: vec![
            synth_cand("d0.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(1), None, "g_p3_loss"),
            synth_cand("d1.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(2), None, "g_p3_loss"),
            synth_cand("d2.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(3), None, "g_p3_loss"),
            synth_cand(
                "services/payments/reconciliation/ledger/base_target_long.py",
                CandidateSource::BaseSnapshot,
                vec![HarvestChannel::LexicalSearchBase],
                Some(1),
                None,
                "g_p3_loss",
            ),
            synth_cand("d3.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(4), None, "g_p3_loss"),
        ],
        ..Default::default()
    };
    let r_p3 = rank_unverified_synthetic(&p3_loss_in, &RankPolicy::verified_default()).unwrap();
    let j_p3 = judge_unverified_synthetic(r_p3, None, &JudgmentPolicy::DisabledOffline).unwrap();
    // Force C2 post-judgment order [d0, d1, d2, base_target_long, d3]
    let mut j_p3_mod = j_p3;
    let cands = &mut j_p3_mod.dto.ranked.candidates;
    cands.sort_by_key(|c| match c.rel_path.as_str() {
        "d0.py" => 0usize,
        "d1.py" => 1,
        "d2.py" => 2,
        "services/payments/reconciliation/ledger/base_target_long.py" => 3,
        _ => 4,
    });
    let s_p3 = build_shortlist_unverified_synthetic(
        j_p3_mod,
        &ShortlistPolicy {
            min_shortlist: 3,
            max_shortlist: 6,
            context_byte_budget: 340,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert_eq!(s_p3.diagnostics.selected_indices_before_budget, vec![0, 1, 2, 3]);
    let paths_p3: Vec<&str> = s_p3.shortlist.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(paths_p3, vec!["d0.py", "d1.py", "d2.py"]);
    assert!(s_p3.diagnostics.budget_exhausted);
    assert!(s_p3.diagnostics.shortlist_partition_representation_lost_to_byte_budget);
    assert!(s_p3.diagnostics.omitted_partitions.contains(&OmittedPartitionRecord {
        partition: LexicalPartition::Base,
        reason: OmittedReason::ContextByteBudgetExhausted,
    }));

    // 3. ER-L3-03-P3-BOTH-PARTITIONS-MISSING (0 slots, 1 slot Delta-first, 2 slots ascending)
    let make_both = || {
        let mut r = rank_unverified_synthetic(
            &UnverifiedSyntheticRankInput {
                view_generation_id: "g_both".to_string(),
                candidates: vec![
                    synth_cand("pin0.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::CanonicalKey], None, None, "g_both"),
                    synth_cand("sn1.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::ShortNameExact], None, None, "g_both"),
                    synth_cand("base1.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(1), None, "g_both"),
                    synth_cand("delta1.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(1), None, "g_both"),
                ],
                ..Default::default()
            },
            &RankPolicy::verified_default(),
        )
        .unwrap();
        // Order deterministically: [pin0, sn1, base1, delta1]
        r.dto.candidates.sort_by_key(|c| match c.rel_path.as_str() {
            "pin0.py" => 0usize,
            "sn1.py" => 1,
            "base1.py" => 2,
            _ => 3,
        });
        judge_unverified_synthetic(r, None, &JudgmentPolicy::DisabledOffline).unwrap()
    };

    let s0 = build_shortlist_unverified_synthetic(
        make_both(),
        &ShortlistPolicy {
            min_shortlist: 2,
            max_shortlist: 2,
            context_byte_budget: 4096,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert_eq!(s0.diagnostics.selected_indices_before_budget, vec![0, 1]);
    assert_eq!(
        s0.diagnostics.omitted_partitions,
        vec![
            OmittedPartitionRecord {
                partition: LexicalPartition::Delta,
                reason: OmittedReason::MaxShortlistReached,
            },
            OmittedPartitionRecord {
                partition: LexicalPartition::Base,
                reason: OmittedReason::MaxShortlistReached,
            },
        ]
    );

    let s1 = build_shortlist_unverified_synthetic(
        make_both(),
        &ShortlistPolicy {
            min_shortlist: 2,
            max_shortlist: 3,
            context_byte_budget: 4096,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert_eq!(s1.diagnostics.selected_indices_before_budget, vec![0, 1, 3]);
    assert_eq!(
        s1.diagnostics.omitted_partitions,
        vec![OmittedPartitionRecord {
            partition: LexicalPartition::Base,
            reason: OmittedReason::MaxShortlistReached,
        }]
    );

    let s2 = build_shortlist_unverified_synthetic(
        make_both(),
        &ShortlistPolicy {
            min_shortlist: 2,
            max_shortlist: 4,
            context_byte_budget: 4096,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert_eq!(s2.diagnostics.selected_indices_before_budget, vec![0, 1, 2, 3]);
    assert!(s2.diagnostics.omitted_partitions.is_empty());

    // 4. P1 overlapping collision groups capped by max_shortlist
    let mk_t2 = |rp: &str, sym: &str, lr: usize| {
        let mut c = synth_cand(
            rp,
            CandidateSource::BaseSnapshot,
            vec![HarvestChannel::ShortNameExact],
            Some(lr),
            None,
            "g_p1",
        );
        c.matched_symbols.push(MatchedSymbol {
            node_id: NodeId(1),
            canonical_key: format!("{rp}::{sym}#function"),
            name: sym.to_string(),
            kind: "function".to_string(),
            start_line: 1,
            end_line: 2,
            ast_fp: NodeAstFp::AbsentOrSuppressed,
        });
        c
    };
    let p1_r = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g_p1".to_string(),
            requested_short_names: vec!["alpha".to_string(), "beta".to_string()],
            candidates: vec![
                mk_t2("a1.py", "alpha", 1),
                mk_t2("b1.py", "beta", 2),
                mk_t2("a2.py", "alpha", 3),
                mk_t2("b2.py", "beta", 4),
                mk_t2("a3.py", "alpha", 5),
                mk_t2("b3.py", "beta", 6),
            ],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let p1_j = judge_unverified_synthetic(p1_r, None, &JudgmentPolicy::DisabledOffline).unwrap();
    let p1_s = build_shortlist_unverified_synthetic(
        p1_j,
        &ShortlistPolicy {
            min_shortlist: 2,
            max_shortlist: 5,
            context_byte_budget: 16384,
            max_symbols_per_shortlist_candidate: 8,
        },
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    let p1_paths: Vec<&str> = p1_s.shortlist.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(p1_paths, vec!["a1.py", "b1.py", "a2.py", "b2.py", "a3.py"]);
    assert!(p1_s.diagnostics.collision_group_truncated_by_max_shortlist);
}

#[test]
fn l3_er05_er06_vocabulary_scope_and_bounded_judge_tree_walk_controls() {
    // 1. Model > 128 bytes rejected
    let cfg_bad_model = JudgmentConfig {
        model: Some("m".repeat(129)),
        ..JudgmentConfig::default()
    };
    assert_eq!(
        cfg_bad_model.validate(),
        Err(JudgeError::BudgetExceeded {
            resource: "model",
            actual: 129,
            limit: 128,
        })
    );

    // 2. Noncontiguous reorder oracle (`ER-L3-06-NONCONTIGUOUS-REORDER`) with oversized rel_path excluded & preserved
    let long_path = "very_long_excluded_path/must_stay_at_pos2_and_exceed_max_candidate_meta_bytes_cleanly/deeply/nested/module.py";
    let input = UnverifiedSyntheticRankInput {
        view_generation_id: "g_er06".to_string(),
        normalized_query: "ledger".to_string(),
        candidates: vec![
            synth_cand("pin0.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::CanonicalKey], None, None, "g_er06"),
            synth_cand("cand_c00.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(1), None, "g_er06"),
            synth_cand(long_path, CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(2), None, "g_er06"),
            synth_cand("cand_c01.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(3), None, "g_er06"),
            synth_cand("cand_c02.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(4), None, "g_er06"),
        ],
        ..Default::default()
    };
    let mut ranked = rank_unverified_synthetic(&input, &RankPolicy::verified_default()).unwrap();
    ranked.dto.candidates.sort_by_key(|c| match c.rel_path.as_str() {
        "pin0.py" => 0usize,
        "cand_c00.py" => 1,
        "cand_c01.py" => 3,
        "cand_c02.py" => 4,
        _ => 2,
    });
    let backend = MockBackend::new(|_| {
        Ok(DecisionResponse::from_value(json!({
            "answers": {
                "c00": {"type": "score", "score": 1.0, "confidence": 0.7},
                "c01": {"type": "score", "score": 4.0, "confidence": 0.9},
                "c02": {"type": "score", "score": 2.0, "confidence": 0.8}
            }
        })))
    });
    let j_pol = JudgmentPolicy::ExplicitAuthorized(JudgmentConfig {
        max_candidate_metadata_bytes: 200,
        ..JudgmentConfig::default()
    });
    let judged = judge_unverified_synthetic(ranked.clone(), Some(&backend), &j_pol).unwrap();
    assert_eq!(judged.dto.judgment.excluded_oversized_path_candidates, 1);
    assert_eq!(judged.dto.judgment.admitted_positions, vec![1, 3, 4]);
    let post_paths: Vec<&str> = judged.dto.ranked.candidates.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(
        post_paths,
        vec!["pin0.py", "cand_c01.py", long_path, "cand_c02.py", "cand_c00.py"]
    );

    // 3. Depth-12 JSON response rejected fail-closed by bounded zero-alloc tree walk
    let mut nested = json!({"type": "score", "score": 3.0, "confidence": 0.8});
    for _ in 0..12 {
        nested = json!({"wrap": nested});
    }
    let deep_backend = MockBackend::new(move |_| Ok(DecisionResponse::from_value(json!({"answers": {"c00": nested}}))));
    let judged_deep = judge_unverified_synthetic(ranked, Some(&deep_backend), &j_pol).unwrap();
    assert!(judged_deep.dto.judgment.fallback_used);
    assert_eq!(judged_deep.dto.judgment.status, JudgmentStatus::RejectedInvalidPayload);
}

// 7 Compile-Checked V20 Positive Setup Controls (exact positive_setup_snippet blocks)
#[test]
fn v20_pos_setup_01_verified_harvest_candidates_read() {
    #[allow(dead_code)]
    fn check_ok(verified: priornoesis_locate::VerifiedHarvest<'_>) -> usize {
        verified.result().candidates.len()
    }
    let _f: fn(priornoesis_locate::VerifiedHarvest<'_>) -> usize = check_ok;
}

#[test]
fn v20_pos_setup_02_verified_harvest_file_id_read() {
    #[allow(dead_code)]
    fn check_ok(verified: priornoesis_locate::VerifiedHarvest<'_>) -> Option<priornoesis_graph::FileId> {
        let cand: &priornoesis_locate::HarvestCandidate = &verified.result().candidates[0];
        let _ = cand.file_id;
        cand.file_id
    }
    let _f: fn(priornoesis_locate::VerifiedHarvest<'_>) -> Option<priornoesis_graph::FileId> = check_ok;
}

#[test]
fn v20_pos_setup_03_verified_harvest_channels_read() {
    #[allow(dead_code)]
    fn check_ok(verified: priornoesis_locate::VerifiedHarvest<'_>) -> bool {
        let cand: &priornoesis_locate::HarvestCandidate = &verified.result().candidates[0];
        cand.channels.contains(&priornoesis_locate::HarvestChannel::CanonicalKey)
    }
    let _f: fn(priornoesis_locate::VerifiedHarvest<'_>) -> bool = check_ok;
}

#[test]
fn v20_pos_setup_04_verified_harvest_result_read_without_private_field() {
    #[allow(dead_code)]
    fn check_ok(verified: priornoesis_locate::VerifiedHarvest<'_>) -> usize {
        verified.result().candidates.len()
    }
    let _f: fn(priornoesis_locate::VerifiedHarvest<'_>) -> usize = check_ok;
}

#[test]
fn v20_pos_setup_05_verified_harvest_source_read() {
    #[allow(dead_code)]
    fn check_ok(verified: priornoesis_locate::VerifiedHarvest<'_>) {
        let cand: &priornoesis_locate::HarvestCandidate = &verified.result().candidates[0];
        let _ = (cand.source, priornoesis_locate::CandidateSource::DirtyDelta);
    }
    let _f: fn(priornoesis_locate::VerifiedHarvest<'_>) = check_ok;
}

#[test]
fn v20_pos_setup_06_verified_harvest_completeness_read() {
    #[allow(dead_code)]
    fn check_ok(verified: priornoesis_locate::VerifiedHarvest<'_>) -> bool {
        let _ = verified.completeness().exhaustive_repository_source_search;
        verified.completeness().exhaustive_repository_source_search
    }
    let _f: fn(priornoesis_locate::VerifiedHarvest<'_>) -> bool = check_ok;
}

#[test]
fn v20_pos_setup_07_judge_verified_accepts_verified_ranked() {
    #[allow(dead_code)]
    fn check_ok<'s>(
        session: &'s priornoesis_locate::Stage0Session,
        ranked: priornoesis_locate::VerifiedRanked<'s>,
        input: &priornoesis_locate::UnverifiedSyntheticRankInput,
        rank_policy: &priornoesis_locate::RankPolicy,
        judge_policy: &priornoesis_locate::JudgmentPolicy,
    ) -> Result<priornoesis_locate::VerifiedJudged<'s>, priornoesis_locate::JudgeError> {
        let _synthetic: priornoesis_locate::UnverifiedSyntheticRanked =
            priornoesis_locate::rank_unverified_synthetic(input, rank_policy).unwrap();
        priornoesis_locate::judge_verified(session, ranked, None, judge_policy)
    }
    let _f: for<'s> fn(
        &'s priornoesis_locate::Stage0Session,
        priornoesis_locate::VerifiedRanked<'s>,
        &priornoesis_locate::UnverifiedSyntheticRankInput,
        &priornoesis_locate::RankPolicy,
        &priornoesis_locate::JudgmentPolicy,
    ) -> Result<priornoesis_locate::VerifiedJudged<'s>, priornoesis_locate::JudgeError> = check_ok;
}

#[test]
fn l3_ds06_07_09_10_docstring_dedup_budgets_unsupported_and_c2_judge_shortlist_controls() {
    // 1. DS06 dedup: dual BM25 + stored docstring beats BM25-only within Tier 5
    let mut dual = synth_cand(
        "src/dual.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::LexicalSearchBase, HarvestChannel::StoredDocstringBase],
        Some(1),
        Some((0.5, ScoreComparability::BaseSnapshotBm25)),
        "g_ds",
    );
    dual.docstring_evidence = Some(DocstringEvidenceRecord {
        partition: DocstringPartition::Base,
        matched_term_count: 1,
        matched_node_count: 1,
        matched_terms: vec!["mirendol".to_string()],
    });
    let bm_only = synth_cand(
        "src/bm25_only.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::LexicalSearchBase],
        Some(1),
        Some((0.9, ScoreComparability::BaseSnapshotBm25)),
        "g_ds",
    );
    let r_ds06 = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g_ds".to_string(),
            candidates: vec![bm_only, dual],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let order06: Vec<&str> = r_ds06.dto.candidates.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(order06, vec!["src/dual.py", "src/bm25_only.py"]);
    assert_eq!(r_ds06.dto.candidates[0].tier, RankTier::VerifiedLexicalOnly);
    assert_eq!(r_ds06.dto.candidates[0].distinct_eligible_channel_count, 2);

    // Fail-closed: fabricated lexical score on Tier 6 docstring-only rejected
    let mut bad_doc_lex = synth_cand(
        "src/bad_doc.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::StoredDocstringBase],
        Some(1),
        Some((0.5, ScoreComparability::BaseSnapshotBm25)),
        "g_ds",
    );
    bad_doc_lex.docstring_evidence = Some(DocstringEvidenceRecord {
        partition: DocstringPartition::Base,
        matched_term_count: 1,
        matched_node_count: 1,
        matched_terms: vec!["mirendol".to_string()],
    });
    assert_eq!(
        rank_unverified_synthetic(
            &UnverifiedSyntheticRankInput {
                view_generation_id: "g_ds".to_string(),
                candidates: vec![bad_doc_lex],
                ..Default::default()
            },
            &RankPolicy::verified_default(),
        )
        .unwrap_err(),
        RankError::FabricatedLexicalScoreOnDocstringOnly {
            rel_path: "src/bad_doc.py".to_string(),
        }
    );

    // 2. DS07 & DS09 on unsupported external view + empty_is_not_proof_of_indexed_absence
    let ext = MockExternalView {
        gen_id: "ext-ds09".to_string(),
        files: vec!["src/a.py".to_string()],
        nodes: vec![],
        search_hits: vec![],
        caps: GraphViewCapabilities {
            node_by_id: CapabilitySupport::Supported,
            file_enumeration: CapabilitySupport::Supported,
            short_name_lookup: CapabilitySupport::Supported,
            prefix_lookup: CapabilitySupport::Supported,
            ast_fp_prefilter: CapabilitySupport::Unsupported,
            unresolved_items: CapabilitySupport::Unsupported,
            communities: CapabilitySupport::Unsupported,
            source_revision: CapabilitySupport::Unsupported,
        },
    };
    let ext_h = HarvestViewHandle::for_unverified_external_view(&ext).unwrap();
    let ev_ext = evaluate_unverified_external_harvest(
        &ext_h,
        &HarvestRequest {
            search_terms: vec!["mirendol".to_string()],
            ..Default::default()
        },
        &HarvestL3Policy::default(),
    )
    .unwrap();
    let comp_ext = ev_ext.completeness.as_ref().unwrap();
    assert_eq!(comp_ext.docstring_coverage.status, DocstringScanStatus::UnsupportedCapability);
    assert!(comp_ext.empty_is_not_proof_of_indexed_absence);
    assert_ne!(comp_ext.summary, RetrievalSummaryStatus::CompleteEmptyWithinObservedScope);

    // Pre-allocation query-term budget exceeded propagates cleanly
    assert_eq!(
        evaluate_unverified_external_harvest(
            &ext_h,
            &HarvestRequest {
                search_terms: vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()],
                ..Default::default()
            },
            &HarvestL3Policy {
                docstring_policy: priornoesis_locate::DocstringDiscoveryPolicy {
                    enabled: true,
                    limits: DocstringSearchLimits {
                        max_query_terms: 2,
                        ..DocstringSearchLimits::default()
                    },
                },
                ..Default::default()
            },
        )
        .unwrap_err(),
        HarvestError::DocstringSearch(DocstringSearchError::BudgetExceeded {
            resource: "max_query_terms",
            actual: 3,
            limit: 2,
        })
    );

    // 3. DS10: End-to-end 8-tier C2 order + metadata-only judgment forbids raw secret docstring phrase
    let secret = "SECRET_RAW_DOCSTRING_PHRASE_MUST_NOT_LEAK_TO_BACKEND";
    let mut doc_two = synth_cand(
        "src/z_doc_two.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::StoredDocstringBase],
        None,
        None,
        "g_ds10",
    );
    doc_two.docstring_evidence = Some(DocstringEvidenceRecord {
        partition: DocstringPartition::Base,
        matched_term_count: 2,
        matched_node_count: 2,
        matched_terms: vec!["alpha".to_string(), secret.to_string()],
    });
    let mut doc_one = synth_cand(
        "src/a_doc_one.py",
        CandidateSource::BaseSnapshot,
        vec![HarvestChannel::StoredDocstringBase],
        None,
        None,
        "g_ds10",
    );
    doc_one.docstring_evidence = Some(DocstringEvidenceRecord {
        partition: DocstringPartition::Base,
        matched_term_count: 1,
        matched_node_count: 1,
        matched_terms: vec!["alpha".to_string()],
    });
    let ds10_r = rank_unverified_synthetic(
        &UnverifiedSyntheticRankInput {
            view_generation_id: "g_ds10".to_string(),
            normalized_query: "alpha".to_string(),
            candidates: vec![
                doc_one,
                doc_two,
                synth_cand("src/b_bm25.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::LexicalSearchBase], Some(1), None, "g_ds10"),
                synth_cand("src/d_bm25.py", CandidateSource::DirtyDelta, vec![HarvestChannel::LexicalSearchDelta], Some(1), None, "g_ds10"),
                synth_cand("src/pin.py", CandidateSource::BaseSnapshot, vec![HarvestChannel::FilePath], None, None, "g_ds10"),
            ],
            ..Default::default()
        },
        &RankPolicy::verified_default(),
    )
    .unwrap();
    let ds10_order: Vec<&str> = ds10_r.dto.candidates.iter().map(|c| c.rel_path.as_str()).collect();
    // Delta < Base alphabetically? No, 'src/b_bm25.py' < 'src/d_bm25.py' on rel_path tie; DS10 expects z_doc_two before a_doc_one in Tier 6!
    assert_eq!(ds10_order[0], "src/pin.py");
    assert_eq!(ds10_order[3], "src/z_doc_two.py");
    assert_eq!(ds10_order[4], "src/a_doc_one.py");
    assert_eq!(ds10_r.dto.candidates[3].tier, RankTier::VerifiedStoredDocstringOnly);
    assert_eq!(ds10_r.dto.candidates[3].partition_local_rank, None);

    let backend10 = MockBackend::new(|req| {
        let mut answers = serde_json::Map::new();
        for qid in req.questions.keys() {
            answers.insert(qid.clone(), json!({"type": "score", "score": 2.0, "confidence": 0.9}));
        }
        Ok(DecisionResponse::from_value(Value::Object(serde_json::Map::from_iter([
            ("answers".to_string(), Value::Object(answers)),
        ]))))
    });
    let j10 = judge_unverified_synthetic(
        ds10_r,
        Some(&backend10),
        &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
    )
    .unwrap();
    let serialized_req = serde_json::to_string(&backend10.last_requests.lock().unwrap()[0]).unwrap();
    assert!(!serialized_req.contains(secret));
    let sl10 = build_shortlist_unverified_synthetic(
        j10,
        &ShortlistPolicy::default(),
        CapabilitySupport::Unsupported,
    )
    .unwrap();
    assert_eq!(sl10.diagnostics.retained_pinned_identities, 1);
    assert_eq!(sl10.diagnostics.resolved_pinned_identities, 1);
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
mod session_harness {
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
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    pub fn init_git_repo(root: &Path) {
        git(root, &["init", "-b", "main"]);
        git(root, &["config", "user.email", "l3-test@example.invalid"]);
        git(root, &["config", "user.name", "L3 Test"]);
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
                built_at_unix: 1_700_000_000,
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
        fs::write(&layout.manifest_file, manifest.to_bounded_json_bytes().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_fix01_02_bidirectional_partition_borrowing_owned_and_mmap() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        // L3-FIX-01: Delta underflows (1 < min_delta 4), Base borrows 3 slots
        let repo = TempDir::new().unwrap();
        let graphs = TempDir::new().unwrap();
        session_harness::init_git_repo(repo.path());
        session_harness::write_files(
            repo.path(),
            &[
                ("src/alpha.py", "def dispatch_token():\n    return 1\n"),
                ("src/beta.py", "def route_token():\n    return 2\n"),
                ("src/delta_b.py", "def verify_token():\n    return 4\n"),
                ("src/epsilon.py", "def emit_token():\n    return 5\n"),
                ("src/gamma.py", "def parse_token():\n    return 3\n"),
                ("src/zeta.py", "def clean_token():\n    return 6\n"),
            ],
        );
        session_harness::commit_all(repo.path(), "base");
        session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
        session_harness::write_files(
            repo.path(),
            &[(
                "src/alpha.py",
                "def dispatch_token():\n    return token_helper() + dispatch_token_fast()\ndef token_helper():\n    return 10\ndef dispatch_token_fast():\n    return 11\n",
            )],
        );
        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let mut pol = LocatePolicy::default();
        pol.shortlist.min_shortlist = 6;
        pol.harvest.quota = PartitionedSearchQuota {
            total_limit: 6,
            min_delta_quota: 4,
            min_base_quota: 2,
            per_partition_raw_limit: 16,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        };
        let sl = locate_from_session(
            &sess,
            &HarvestRequest {
                query: "token".to_string(),
                ..Default::default()
            },
            &pol,
            None,
        )
        .unwrap();
        assert_eq!(sl.completeness.delta_partition.allocated_slots, 1);
        assert_eq!(sl.completeness.base_partition.allocated_slots, 5);
        assert_eq!(sl.shortlist.len(), 6);
        assert_eq!(sl.shortlist[0].rel_path, "src/alpha.py");
        assert_eq!(sl.shortlist[1].rel_path, "src/beta.py");

        // L3-FIX-02: Base underflows (1 < min_base 4), Delta borrows 3 slots
        let repo2 = TempDir::new().unwrap();
        let graphs2 = TempDir::new().unwrap();
        session_harness::init_git_repo(repo2.path());
        session_harness::write_files(
            repo2.path(),
            &[
                ("base/one.py", "def shard_node():\n    return 1\n"),
                ("base/unrelated.py", "def other_work():\n    return 2\n"),
            ],
        );
        session_harness::commit_all(repo2.path(), "base2");
        session_harness::publish_snapshot(repo2.path(), graphs2.path(), 1);
        session_harness::write_files(
            repo2.path(),
            &[
                ("dirty/d1.py", "def shard_a(): return 1\n"),
                ("dirty/d2.py", "def shard_b(): return 2\n"),
                ("dirty/d3.py", "def shard_c(): return 3\n"),
                ("dirty/d4.py", "def shard_d(): return 4\n"),
                ("dirty/d5.py", "def shard_e(): return 5\n"),
            ],
        );
        let sess2 = evaluate_freshness_and_open(
            repo2.path(),
            graphs2.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let mut pol2 = LocatePolicy::default();
        pol2.shortlist.min_shortlist = 6;
        pol2.harvest.quota = PartitionedSearchQuota {
            total_limit: 6,
            min_delta_quota: 2,
            min_base_quota: 4,
            per_partition_raw_limit: 16,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        };
        let sl2 = locate_from_session(
            &sess2,
            &HarvestRequest {
                query: "shard".to_string(),
                ..Default::default()
            },
            &pol2,
            None,
        )
        .unwrap();
        assert_eq!(sl2.completeness.delta_partition.allocated_slots, 5);
        assert_eq!(sl2.completeness.base_partition.allocated_slots, 1);
        assert_eq!(sl2.completeness.summary, RetrievalSummaryStatus::PartialParseOrTopology);
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_fix04_05_preselection_scope_and_deleted_shadow_exclusion_owned_mmap() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let repo = TempDir::new().unwrap();
        let graphs = TempDir::new().unwrap();
        session_harness::init_git_repo(repo.path());
        let mut files = Vec::new();
        let owned_strings: Vec<(String, String)> = (0..12)
            .map(|i| {
                (
                    format!("vendor/noise_{i:02}.py"),
                    "def ledger_entry_noise():\n    return ledger_entry_noise()\n".to_string(),
                )
            })
            .collect();
        for (p, s) in &owned_strings {
            files.push((p.as_str(), s.as_str()));
        }
        files.push(("app/core/ledger.py", "def ledger(): return 42\n"));
        files.push(("app/core/deleted_ledger.py", "def ledger_gone(): return 0\n"));
        session_harness::write_files(repo.path(), &files);
        session_harness::commit_all(repo.path(), "base");
        session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
        std::fs::remove_file(repo.path().join("app/core/deleted_ledger.py")).unwrap();

        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let mut pol = LocatePolicy::default();
        pol.shortlist.min_shortlist = 6;
        pol.harvest.quota = PartitionedSearchQuota {
            total_limit: 2,
            min_delta_quota: 0,
            min_base_quota: 2,
            per_partition_raw_limit: 2,
            max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
        };
        let sl = locate_from_session(
            &sess,
            &HarvestRequest {
                query: "ledger".to_string(),
                scope_prefix: Some("app/core/".to_string()),
                ..Default::default()
            },
            &pol,
            None,
        )
        .unwrap();
        assert!(!sl.completeness.scope_filter_applied_post_fetch);
        assert_eq!(sl.shortlist.len(), 1);
        assert_eq!(sl.shortlist[0].rel_path, "app/core/ledger.py");
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_fix06_06b_downstream_wide_limit_lexical_floor_precedence_owned_mmap() {
    use priornoesis_locate::{
        evaluate_freshness_and_open, harvest_verified_from_session, rank_verified, FreshnessPolicy,
        OpenViewMode, SearchTermMode,
    };
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let repo = TempDir::new().unwrap();
        let graphs = TempDir::new().unwrap();
        session_harness::init_git_repo(repo.path());
        session_harness::write_files(
            repo.path(),
            &[
                ("pin/p1.py", "def p1(): return 1\n"),
                ("pin/p2.py", "def p2(): return 2\n"),
                ("base/b1.py", "def worker_queue(): return 1\n"),
                ("base/b2.py", "def worker_queue_2(): return 2\n"),
            ],
        );
        session_harness::commit_all(repo.path(), "base");
        session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
        session_harness::write_files(
            repo.path(),
            &[
                ("dirty/d1.py", "def worker_queue_d1(): return 1\n"),
                ("dirty/d2.py", "def worker_queue_d2(): return 2\n"),
            ],
        );
        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let pol = HarvestL3Policy {
            quota: PartitionedSearchQuota {
                total_limit: 6,
                min_delta_quota: 2,
                min_base_quota: 2,
                per_partition_raw_limit: 16,
                max_corpus_files_scanned: HARD_MAX_BASE_CORPUS_FILES_FOR_OVERLAY,
            },
            ..Default::default()
        };

        // L3-FIX-06: wide_limit=4 (R=2 => 1 Delta + 1 Base)
        let hv4 = harvest_verified_from_session(
            &sess,
            &HarvestRequest {
                search_terms: vec!["worker".to_string(), "queue".to_string()],
                search_term_mode: SearchTermMode::OverrideQuery,
                file_paths: vec!["pin/p1.py".to_string(), "pin/p2.py".to_string()],
                budgets: HarvestBudgets {
                    wide_limit: 4,
                    ..HarvestBudgets::default()
                },
                ..Default::default()
            },
            &pol,
        )
        .unwrap();
        assert!(hv4.completeness().partition_floor_reduced_by_pinned_precedence);
        let rk4 = rank_verified(&sess, hv4, &RankPolicy::verified_default()).unwrap();
        let p4: Vec<&str> = rk4.result().candidates.iter().map(|c| c.rel_path.as_str()).collect();
        assert_eq!(p4, vec!["pin/p1.py", "pin/p2.py", "base/b1.py", "dirty/d1.py"]);

        // L3-FIX-06B: wide_limit=3 (R=1 => Delta-first: dirty/d1.py)
        let hv3 = harvest_verified_from_session(
            &sess,
            &HarvestRequest {
                search_terms: vec!["worker".to_string(), "queue".to_string()],
                search_term_mode: SearchTermMode::OverrideQuery,
                file_paths: vec!["pin/p1.py".to_string(), "pin/p2.py".to_string()],
                budgets: HarvestBudgets {
                    wide_limit: 3,
                    ..HarvestBudgets::default()
                },
                ..Default::default()
            },
            &pol,
        )
        .unwrap();
        let rk3 = rank_verified(&sess, hv3, &RankPolicy::verified_default()).unwrap();
        let p3: Vec<&str> = rk3.result().candidates.iter().map(|c| c.rel_path.as_str()).collect();
        assert_eq!(p3, vec!["pin/p1.py", "pin/p2.py", "dirty/d1.py"]);
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_fix10_13_session_dedup_offline_and_trivial_shortcircuit_owned_mmap() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let repo = TempDir::new().unwrap();
        let graphs = TempDir::new().unwrap();
        session_harness::init_git_repo(repo.path());
        session_harness::write_files(
            repo.path(),
            &[
                ("pkg/multi.py", "def reconcile(): return 1\n"),
                ("pkg/single.py", "def reconcile(): return 2\n"),
            ],
        );
        session_harness::commit_all(repo.path(), "base");
        session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let backend = MockBackend::new(|_| unreachable!("must not call backend"));
        let sl_off = locate_from_session(
            &sess,
            &HarvestRequest {
                short_names: vec!["reconcile".to_string()],
                symbol_prefixes: vec!["reconcil".to_string()],
                path_prefixes: vec!["pkg/mu".to_string()],
                query: "reconcile".to_string(),
                ..Default::default()
            },
            &LocatePolicy::default(),
            Some(&backend),
        )
        .unwrap();
        assert_eq!(sl_off.shortlist[0].rel_path, "pkg/multi.py");
        assert_eq!(sl_off.shortlist[1].rel_path, "pkg/single.py");
        assert_eq!(sl_off.judgment.status, JudgmentStatus::SkippedOfflinePolicy);
        assert_eq!(backend.call_count(), 0);

        let auth_pol = LocatePolicy {
            judgment: JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
            ..LocatePolicy::default()
        };
        let sl_triv = locate_from_session(
            &sess,
            &HarvestRequest {
                file_paths: vec!["pkg/multi.py".to_string()],
                ..Default::default()
            },
            &auth_pol,
            Some(&backend),
        )
        .unwrap();
        assert!(sl_triv.diagnostics.trivially_short_circuited);
        assert_eq!(backend.call_count(), 0);
        assert_eq!(sl_triv.shortlist.len(), 1);
        assert_eq!(sl_triv.shortlist[0].rel_path, "pkg/multi.py");
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_fix14_stale_or_mismatched_session_rejected_owned_and_mmap() {
    use priornoesis_locate::{
        evaluate_freshness_and_open, harvest_verified_from_session, judge_verified, rank_verified,
        FreshnessPolicy, OpenViewMode,
    };
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let repo_a = TempDir::new().unwrap();
        let graphs_a = TempDir::new().unwrap();
        session_harness::init_git_repo(repo_a.path());
        session_harness::write_files(repo_a.path(), &[("a.py", "def f(): return 1\n")]);
        session_harness::commit_all(repo_a.path(), "a");
        session_harness::publish_snapshot(repo_a.path(), graphs_a.path(), 1);

        let repo_b = TempDir::new().unwrap();
        let graphs_b = TempDir::new().unwrap();
        session_harness::init_git_repo(repo_b.path());
        session_harness::write_files(repo_b.path(), &[("a.py", "def f(): return 2\n")]);
        session_harness::commit_all(repo_b.path(), "b");
        session_harness::publish_snapshot(repo_b.path(), graphs_b.path(), 1);

        let pol = FreshnessPolicy {
            open_mode,
            ..FreshnessPolicy::default()
        };
        let sess_a = evaluate_freshness_and_open(repo_a.path(), graphs_a.path(), &pol);
        let sess_b = evaluate_freshness_and_open(repo_b.path(), graphs_b.path(), &pol);
        let hv_a =
            harvest_verified_from_session(&sess_a, &HarvestRequest::default(), &HarvestL3Policy::default())
                .unwrap();
        assert!(matches!(
            rank_verified(&sess_b, hv_a, &RankPolicy::verified_default()),
            Err(RankError::StaleOrMismatchedSession { .. })
        ));

        let hv_a2 =
            harvest_verified_from_session(&sess_a, &HarvestRequest::default(), &HarvestL3Policy::default())
                .unwrap();
        let rk_a2 = rank_verified(&sess_a, hv_a2, &RankPolicy::verified_default()).unwrap();
        assert!(matches!(
            judge_verified(&sess_b, rk_a2, None, &JudgmentPolicy::DisabledOffline),
            Err(JudgeError::StaleOrMismatchedSession { .. })
        ));
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_fix16b_deterministic_tie_break_collision_expansion_and_trim_owned_mmap() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    session_harness::init_git_repo(repo.path());
    session_harness::write_files(
        repo.path(),
        &[
            ("m/01.py", "def process(): return 1\n"),
            ("m/02.py", "def process(): return 2\n"),
            ("m/03.py", "def process(): return 3\n"),
            ("m/04.py", "def process(): return 4\n"),
            ("m/05.py", "def process(): return 5\n"),
            ("m/06.py", "def process(): return 6\n"),
            ("m/07.py", "def process(): return 7\n"),
            ("m/08.py", "def process(): return 8\n"),
        ],
    );
    session_harness::commit_all(repo.path(), "base");
    session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

    let req = HarvestRequest {
        short_names: vec!["process".to_string()],
        budgets: HarvestBudgets {
            wide_limit: 12,
            ..HarvestBudgets::default()
        },
        ..Default::default()
    };
    let pol = LocatePolicy {
        shortlist: ShortlistPolicy {
            min_shortlist: 4,
            max_shortlist: 10,
            context_byte_budget: 1200,
            max_symbols_per_shortlist_candidate: 8,
        },
        ..LocatePolicy::default()
    };

    let sess_own = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let sess_mmap = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Mmap,
            ..FreshnessPolicy::default()
        },
    );
    let first_json = serde_json::to_string(&locate_from_session(&sess_own, &req, &pol, None).unwrap()).unwrap();
    let mmap_sl = locate_from_session(&sess_mmap, &req, &pol, None).unwrap();
    assert_eq!(first_json, serde_json::to_string(&mmap_sl).unwrap());
    assert!(mmap_sl
        .diagnostics
        .reasons
        .contains(&ShortlistExpansionReason::AmbiguousShortNameCollision));
    assert_eq!(mmap_sl.diagnostics.target_k_before_budget, 8);
    assert!(mmap_sl.diagnostics.optional_metadata_trimmed);
    for _ in 0..5 {
        let replay = serde_json::to_string(&locate_from_session(&sess_own, &req, &pol, None).unwrap()).unwrap();
        assert_eq!(first_json, replay);
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_ds01_02_03_04_05_08_production_session_docstring_pipeline_owned_and_mmap() {
    use priornoesis_locate::{
        evaluate_freshness_and_open, harvest_from_session, locate_from_session, FreshnessPolicy,
        LocatePolicy, OpenViewMode,
    };
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        // DS01 + DS02 + L2 DTO untouched check
        let repo = TempDir::new().unwrap();
        let graphs = TempDir::new().unwrap();
        session_harness::init_git_repo(repo.path());
        session_harness::write_files(
            repo.path(),
            &[
                ("src/alpha.py", "def compute_ledger(x):\n    \"\"\"Aggregates daily settlement totals.\"\"\"\n    return x + 1\n"),
                ("src/body_only.py", "def apply_schedule():\n    token = \"mirendol\"\n    return token\n"),
                ("src/comment_only.py", "# mirendol comment outside docstring\ndef helper():\n    return 1\n"),
                ("src/gamma.py", "def rotate_keys(ring):\n    \"\"\"Applies the mirendol schedule to the ring.\"\"\"\n    return ring\n"),
            ],
        );
        session_harness::commit_all(repo.path(), "base");
        session_harness::publish_snapshot(repo.path(), graphs.path(), 1);

        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let req_mirendol = HarvestRequest {
            query: "mirendol".to_string(),
            ..Default::default()
        };
        // L2 public DTO & behavior remains unchanged (does NOT emit StoredDocstring* channel)
        let l2_res = harvest_from_session(&sess, &req_mirendol).unwrap();
        assert!(l2_res.candidates.is_empty());

        let sl1 = locate_from_session(&sess, &req_mirendol, &LocatePolicy::default(), None).unwrap();
        assert_eq!(sl1.shortlist.len(), 1);
        assert_eq!(sl1.shortlist[0].rel_path, "src/gamma.py");
        assert_eq!(sl1.shortlist[0].tier, RankTier::VerifiedStoredDocstringOnly);
        assert_eq!(sl1.shortlist[0].partition_local_rank, None);
        assert_eq!(
            sl1.shortlist[0].channels,
            vec![HarvestChannel::StoredDocstringBase]
        );
        assert_eq!(
            sl1.completeness.docstring_coverage.status,
            DocstringScanStatus::CompleteScan
        );
        assert_eq!(
            sl1.completeness.vocabulary_scope,
            RetrievalVocabularyScope::IndexedPathSymbolAndBoundedStoredDocstrings
        );
        assert!(!sl1.completeness.exhaustive_repository_source_search);

        // DS03 dirty modify switches gamma from mirendol -> veldrin cleanly
        session_harness::write_files(
            repo.path(),
            &[(
                "src/gamma.py",
                "def rotate_keys(ring):\n    \"\"\"Applies the veldrin schedule to the ring.\"\"\"\n    return ring\n",
            )],
        );
        let sess_dirty = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let sl_old = locate_from_session(&sess_dirty, &req_mirendol, &LocatePolicy::default(), None).unwrap();
        assert!(sl_old.shortlist.is_empty());
        assert!(sl_old.completeness.empty_is_not_proof_of_source_absence);

        let sl_new = locate_from_session(
            &sess_dirty,
            &HarvestRequest {
                query: "veldrin".to_string(),
                ..Default::default()
            },
            &LocatePolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(sl_new.shortlist.len(), 1);
        assert_eq!(sl_new.shortlist[0].rel_path, "src/gamma.py");
        assert_eq!(sl_new.shortlist[0].source, CandidateSource::DirtyDelta);
        assert_eq!(
            sl_new.shortlist[0].channels,
            vec![HarvestChannel::StoredDocstringDelta]
        );

        // DS04 delete src/gamma.py -> never resurrects
        std::fs::remove_file(repo.path().join("src/gamma.py")).unwrap();
        let sess_del = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let sl_del = locate_from_session(&sess_del, &req_mirendol, &LocatePolicy::default(), None).unwrap();
        assert!(sl_del.shortlist.is_empty());
    }
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn l3_tier1a_rust_ts_partitioned_rank_judge_shortlist_controls() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    session_harness::init_git_repo(repo.path());
    session_harness::write_files(
        repo.path(),
        &[
            ("src/lib.rs", "pub fn router_dispatch() -> usize { 1 }\n"),
            ("src/index.ts", "export function clientAdapter(): number { return 2; }\n"),
        ],
    );
    session_harness::commit_all(repo.path(), "base");
    session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let sl = locate_from_session(
        &sess,
        &HarvestRequest {
            query: "router".to_string(),
            ..Default::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(sl.shortlist.len(), 1);
    assert_eq!(sl.shortlist[0].rel_path, "src/lib.rs");
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn l3_ds_tier1a_rust_ts_session_docstring_pipeline_controls() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    session_harness::init_git_repo(repo.path());
    session_harness::write_files(
        repo.path(),
        &[
            ("src/lib.rs", "/// Applies the mirendol quorum protocol.\npub fn apply_quorum() -> bool { true }\n"),
            ("src/index.ts", "/** Validates mirendol pipeline. */\nexport function validatePipeline(): boolean { return true; }\n"),
        ],
    );
    session_harness::commit_all(repo.path(), "base");
    session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Mmap,
            ..FreshnessPolicy::default()
        },
    );
    let sl = locate_from_session(
        &sess,
        &HarvestRequest {
            query: "mirendol".to_string(),
            ..Default::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();
    let paths: Vec<&str> = sl.shortlist.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(paths, vec!["src/index.ts", "src/lib.rs"]);
}

#[cfg(all(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
#[test]
fn l3_all_features_multilang_shortlist_excluding_frozen_go() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    session_harness::init_git_repo(repo.path());
    session_harness::write_files(
        repo.path(),
        &[
            ("src/Ring.java", "public class Ring { public void mirendolSync() {} }\n"),
            ("src/py_ring.py", "def mirendol_py(): return 1\n"),
        ],
    );
    session_harness::commit_all(repo.path(), "base");
    session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let sl = locate_from_session(
        &sess,
        &HarvestRequest {
            query: "mirendol".to_string(),
            ..Default::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();
    assert_eq!(sl.shortlist.len(), 2);
}

#[cfg(all(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
#[test]
fn l3_ds09_all_features_unsupported_adapter_docstring_honesty() {
    use priornoesis_locate::{evaluate_freshness_and_open, locate_from_session, FreshnessPolicy, LocatePolicy, OpenViewMode};
    use tempfile::TempDir;

    let repo = TempDir::new().unwrap();
    let graphs = TempDir::new().unwrap();
    session_harness::init_git_repo(repo.path());
    session_harness::write_files(
        repo.path(),
        &[
            ("src/ring.c", "/**\n * Applies the mirendol schedule in C.\n */\nvoid rotate_keys_c(void) {}\n"),
            ("scripts/ring.sh", "# Applies mirendol in bash\nrotate_keys_sh() { return 0; }\n"),
        ],
    );
    session_harness::commit_all(repo.path(), "base");
    session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
    let sess = evaluate_freshness_and_open(
        repo.path(),
        graphs.path(),
        &FreshnessPolicy {
            open_mode: OpenViewMode::Owned,
            ..FreshnessPolicy::default()
        },
    );
    let sl = locate_from_session(
        &sess,
        &HarvestRequest {
            query: "mirendol".to_string(),
            ..Default::default()
        },
        &LocatePolicy::default(),
        None,
    )
    .unwrap();
    assert!(sl.shortlist.is_empty());
    assert!(!sl.completeness.exhaustive_repository_source_search);
    assert!(sl.completeness.empty_is_not_proof_of_source_absence);
}

#[test]
fn l3_succ_cand01_non_adapter_direct_identity_retention_controls() {
    use priornoesis_locate::{locate_unverified_external, HarvestBudgets, LocateError, LocatePolicy};

    let caps = GraphViewCapabilities {
        node_by_id: CapabilitySupport::Supported,
        file_enumeration: CapabilitySupport::Supported,
        short_name_lookup: CapabilitySupport::Supported,
        prefix_lookup: CapabilitySupport::Supported,
        ast_fp_prefilter: CapabilitySupport::Unsupported,
        unresolved_items: CapabilitySupport::Unsupported,
        communities: CapabilitySupport::Unsupported,
        source_revision: CapabilitySupport::Unsupported,
    };
    let node_a = GraphNodeRef {
        id: NodeId(0),
        file_id: FileId(0),
        canonical_key: "src/alpha.py::fn_a#function".to_string(),
        name: "fn_a".to_string(),
        kind: "function".to_string(),
        start_line: 1,
        end_line: 2,
    };
    let node_a2 = GraphNodeRef {
        id: NodeId(1),
        file_id: FileId(0),
        canonical_key: "src/alpha.py::fn_a2#function".to_string(),
        name: "fn_a2".to_string(),
        kind: "function".to_string(),
        start_line: 3,
        end_line: 4,
    };
    let node_b = GraphNodeRef {
        id: NodeId(2),
        file_id: FileId(1),
        canonical_key: "src/beta.py::fn_b#function".to_string(),
        name: "fn_b".to_string(),
        kind: "function".to_string(),
        start_line: 1,
        end_line: 2,
    };
    let view = MockExternalView {
        gen_id: "ext-cand01".to_string(),
        files: vec!["src/alpha.py".to_string(), "src/beta.py".to_string()],
        nodes: vec![node_a, node_a2, node_b],
        search_hits: Vec::new(),
        caps,
    };
    let handle = HarvestViewHandle::for_unverified_external_view(&view).unwrap();
    let l3_pol = HarvestL3Policy::default();
    let loc_pol = LocatePolicy::default();

    // A: 2 distinct FilePath with max_unique_files_considered=1 -> fail closed
    let req_a = HarvestRequest {
        file_paths: vec!["src/alpha.py".to_string(), "src/beta.py".to_string()],
        budgets: HarvestBudgets {
            max_unique_files_considered: 1,
            wide_limit: 8,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        evaluate_unverified_external_harvest(&handle, &req_a, &l3_pol).unwrap_err(),
        HarvestError::BudgetExceeded {
            resource: "max_unique_files_considered",
            actual: 2,
            limit: 1,
        }
    );
    assert!(matches!(
        locate_unverified_external(&handle, &req_a, &loc_pol, None).unwrap_err(),
        LocateError::Harvest(HarvestError::BudgetExceeded {
            resource: "max_unique_files_considered",
            actual: 2,
            limit: 1,
        })
    ));

    // B: 2 distinct CanonicalKey in different files with cap=1 -> fail closed
    let req_b = HarvestRequest {
        canonical_keys: vec![
            "src/alpha.py::fn_a#function".to_string(),
            "src/beta.py::fn_b#function".to_string(),
        ],
        budgets: HarvestBudgets {
            max_unique_files_considered: 1,
            wide_limit: 8,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        evaluate_unverified_external_harvest(&handle, &req_b, &l3_pol).unwrap_err(),
        HarvestError::BudgetExceeded {
            resource: "max_unique_files_considered",
            actual: 2,
            limit: 1,
        }
    );

    // C: Mixed CanonicalKey + FilePath in different files with cap=1 -> fail closed
    let req_c = HarvestRequest {
        canonical_keys: vec!["src/alpha.py::fn_a#function".to_string()],
        file_paths: vec!["src/beta.py".to_string()],
        budgets: HarvestBudgets {
            max_unique_files_considered: 1,
            wide_limit: 8,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        evaluate_unverified_external_harvest(&handle, &req_c, &l3_pol).unwrap_err(),
        HarvestError::BudgetExceeded {
            resource: "max_unique_files_considered",
            actual: 2,
            limit: 1,
        }
    );

    // D: Multiple direct requests resolving to SAME file under cap=1 -> clean deduplication
    let req_d = HarvestRequest {
        canonical_keys: vec![
            "src/alpha.py::fn_a#function".to_string(),
            "src/alpha.py::fn_a2#function".to_string(),
        ],
        file_paths: vec!["src/alpha.py".to_string()],
        budgets: HarvestBudgets {
            max_unique_files_considered: 1,
            wide_limit: 8,
            ..Default::default()
        },
        ..Default::default()
    };
    let sl_d = locate_unverified_external(&handle, &req_d, &loc_pol, None).unwrap();
    assert_eq!(sl_d.diagnostics.requested_pinned_identities, 3);
    assert_eq!(sl_d.diagnostics.resolved_pinned_identities, 1);
    assert_eq!(sl_d.diagnostics.retained_pinned_identities, 1);
    assert_eq!(sl_d.diagnostics.missing_absent_or_shadowed, 0);
    assert_eq!(sl_d.diagnostics.missing_out_of_scope, 0);
    assert_eq!(sl_d.shortlist.len(), 1);
    assert_eq!(sl_d.shortlist[0].rel_path, "src/alpha.py");

    // E: cap=0 with resolved pin -> BudgetExceeded(1 > 0); cap=0 with missing pin only -> Ok(0)
    let req_e_hit = HarvestRequest {
        file_paths: vec!["src/alpha.py".to_string()],
        budgets: HarvestBudgets {
            max_unique_files_considered: 0,
            wide_limit: 4,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        evaluate_unverified_external_harvest(&handle, &req_e_hit, &l3_pol).unwrap_err(),
        HarvestError::BudgetExceeded {
            resource: "max_unique_files_considered",
            actual: 1,
            limit: 0,
        }
    );
    let req_e_miss = HarvestRequest {
        file_paths: vec!["src/missing.py".to_string()],
        budgets: HarvestBudgets {
            max_unique_files_considered: 0,
            wide_limit: 4,
            ..Default::default()
        },
        ..Default::default()
    };
    let sl_e_miss = locate_unverified_external(&handle, &req_e_miss, &loc_pol, None).unwrap();
    assert_eq!(sl_e_miss.shortlist.len(), 0);
    assert_eq!(sl_e_miss.diagnostics.requested_pinned_identities, 1);
    assert_eq!(sl_e_miss.diagnostics.resolved_pinned_identities, 0);
    assert_eq!(sl_e_miss.diagnostics.missing_absent_or_shadowed, 1);
}

#[cfg(feature = "lang-python")]
#[test]
fn l3_succ_cand01_verified_session_direct_identity_retention_controls() {
    use priornoesis_locate::{
        evaluate_freshness_and_open, harvest_from_session, harvest_verified_from_session,
        locate_from_session, FreshnessPolicy, HarvestBudgets, LocateError, LocatePolicy,
        OpenViewMode,
    };
    use tempfile::TempDir;

    for open_mode in [OpenViewMode::Owned, OpenViewMode::Mmap] {
        let repo = TempDir::new().unwrap();
        let graphs = TempDir::new().unwrap();
        session_harness::init_git_repo(repo.path());
        session_harness::write_files(
            repo.path(),
            &[
                ("src/in/keep.py", "def fn_a():\n    return 1\n\ndef fn_a2():\n    return 2\n"),
                ("src/in/beta.py", "def fn_b():\n    return 3\n"),
                ("src/in/deleted.py", "def gone():\n    return 4\n"),
                ("src/out/other.py", "def outside():\n    return 5\n"),
            ],
        );
        session_harness::commit_all(repo.path(), "base");
        session_harness::publish_snapshot(repo.path(), graphs.path(), 1);
        std::fs::remove_file(repo.path().join("src/in/deleted.py")).unwrap();

        let sess = evaluate_freshness_and_open(
            repo.path(),
            graphs.path(),
            &FreshnessPolicy {
                open_mode,
                ..FreshnessPolicy::default()
            },
        );
        let l3_pol = HarvestL3Policy::default();
        let loc_pol = LocatePolicy {
            shortlist: ShortlistPolicy {
                min_shortlist: 4,
                max_shortlist: 10,
                context_byte_budget: 4096,
                max_symbols_per_shortlist_candidate: 8,
            },
            ..LocatePolicy::default()
        };

        // A & G: Two distinct in-scope FilePaths with max_unique_files_considered=1 -> BudgetExceeded; L2 harvest_from_session remains unchanged
        let req_a = HarvestRequest {
            file_paths: vec!["src/in/keep.py".to_string(), "src/in/beta.py".to_string()],
            budgets: HarvestBudgets {
                max_unique_files_considered: 1,
                wide_limit: 8,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        assert_eq!(
            harvest_verified_from_session(&sess, &req_a, &l3_pol)
                .err()
                .unwrap(),
            HarvestError::BudgetExceeded {
                resource: "max_unique_files_considered",
                actual: 2,
                limit: 1,
            }
        );
        assert!(matches!(
            locate_from_session(&sess, &req_a, &loc_pol, None).unwrap_err(),
            LocateError::Harvest(HarvestError::BudgetExceeded {
                resource: "max_unique_files_considered",
                actual: 2,
                limit: 1,
            })
        ));
        let l2_kept = harvest_from_session(&sess, &req_a).unwrap();
        assert_eq!(l2_kept.candidates.len(), 1);

        // B: Two distinct CanonicalKeys in different files with cap=1 -> fail closed
        let req_b = HarvestRequest {
            canonical_keys: vec![
                "src/in/keep.py::fn_a#function".to_string(),
                "src/in/beta.py::fn_b#function".to_string(),
            ],
            budgets: HarvestBudgets {
                max_unique_files_considered: 1,
                wide_limit: 8,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        assert!(matches!(
            harvest_verified_from_session(&sess, &req_b, &l3_pol)
                .err()
                .unwrap(),
            HarvestError::BudgetExceeded {
                resource: "max_unique_files_considered",
                actual: 2,
                limit: 1,
            }
        ));

        // C: Mixed CanonicalKey + FilePath resolving to different files with cap=1 -> fail closed
        let req_c = HarvestRequest {
            canonical_keys: vec!["src/in/keep.py::fn_a#function".to_string()],
            file_paths: vec!["src/in/beta.py".to_string()],
            budgets: HarvestBudgets {
                max_unique_files_considered: 1,
                wide_limit: 8,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        assert!(matches!(
            locate_from_session(&sess, &req_c, &loc_pol, None).unwrap_err(),
            LocateError::Harvest(HarvestError::BudgetExceeded {
                resource: "max_unique_files_considered",
                actual: 2,
                limit: 1,
            })
        ));

        // D: Multiple direct requests resolving to SAME file under cap=1 -> valid dedup + request vs resolved distinct counts
        let req_d = HarvestRequest {
            canonical_keys: vec![
                "src/in/keep.py::fn_a#function".to_string(),
                "src/in/keep.py::fn_a2#function".to_string(),
            ],
            file_paths: vec!["src/in/keep.py".to_string()],
            budgets: HarvestBudgets {
                max_unique_files_considered: 1,
                wide_limit: 8,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        let sl_d = locate_from_session(&sess, &req_d, &loc_pol, None).unwrap();
        assert_eq!(sl_d.diagnostics.requested_pinned_identities, 3);
        assert_eq!(sl_d.diagnostics.resolved_pinned_identities, 1);
        assert_eq!(sl_d.diagnostics.retained_pinned_identities, 1);
        assert_eq!(sl_d.diagnostics.missing_absent_or_shadowed, 0);
        assert_eq!(sl_d.diagnostics.missing_out_of_scope, 0);
        assert_eq!(sl_d.shortlist.len(), 1);
        assert_eq!(sl_d.shortlist[0].rel_path, "src/in/keep.py");

        // F: Missing + out-of-scope + deleted-shadowed + 1 valid in-scope under cap=1 -> Ok with exact accounting
        let req_f = HarvestRequest {
            scope_prefix: Some("src/in/".to_string()),
            file_paths: vec![
                "src/in/keep.py".to_string(),
                "src/in/absent.py".to_string(),
                "src/out/other.py".to_string(),
                "src/in/deleted.py".to_string(),
            ],
            budgets: HarvestBudgets {
                max_unique_files_considered: 1,
                wide_limit: 8,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        let sl_f = locate_from_session(&sess, &req_f, &loc_pol, None).unwrap();
        assert_eq!(sl_f.diagnostics.requested_pinned_identities, 4);
        assert_eq!(sl_f.diagnostics.resolved_pinned_identities, 1);
        assert_eq!(sl_f.diagnostics.retained_pinned_identities, 1);
        assert_eq!(sl_f.diagnostics.missing_absent_or_shadowed, 2);
        assert_eq!(sl_f.diagnostics.missing_out_of_scope, 1);
        assert!(!sl_f.diagnostics.trivially_short_circuited);
        assert_eq!(sl_f.shortlist.len(), 1);
        assert_eq!(sl_f.shortlist[0].rel_path, "src/in/keep.py");

        // E & G: cap=0 with resolved pin fails closed; sufficient unique cap still enforces wide_limit/shortlist/context pinned errors
        let req_e = HarvestRequest {
            file_paths: vec!["src/in/keep.py".to_string()],
            budgets: HarvestBudgets {
                max_unique_files_considered: 0,
                wide_limit: 4,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        assert_eq!(
            harvest_verified_from_session(&sess, &req_e, &l3_pol)
                .err()
                .unwrap(),
            HarvestError::BudgetExceeded {
                resource: "max_unique_files_considered",
                actual: 1,
                limit: 0,
            }
        );
        let req_g_wide = HarvestRequest {
            file_paths: vec!["src/in/keep.py".to_string(), "src/in/beta.py".to_string()],
            budgets: HarvestBudgets {
                max_unique_files_considered: 8,
                wide_limit: 1,
                ..HarvestBudgets::default()
            },
            ..Default::default()
        };
        assert_eq!(
            harvest_verified_from_session(&sess, &req_g_wide, &l3_pol)
                .err()
                .unwrap(),
            HarvestError::PinnedIdentityExceedsWideLimit {
                resolved: 2,
                wide_limit: 1,
            }
        );
    }
}
