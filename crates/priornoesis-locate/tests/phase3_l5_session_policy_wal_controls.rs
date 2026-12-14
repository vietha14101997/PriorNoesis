use priornoesis_core::policy::evaluate_outbound_policy_with_policy_file;
use priornoesis_graph::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, DocstringScanStatus,
    FileCapability, FileId, FileIrSummary, GraphIndexView, GraphIr, IrIdentityStability, IrNode,
    IrResolutionCompleteness, LexicalPartition, NodeIdentityKind, OwnedCsrView,
};
use priornoesis_judgment::{
    DecisionBackend, DecisionExecutionMetrics, DecisionRequest, DecisionResponse, JudgmentError,
};
use priornoesis_locate::{
    analyze_l4_unverified_external, check_locate_result_applicability, compute_locate_result_id,
    evaluate_freshness_and_open, CandidateSource, DocstringCoverageRecord, FreshnessPolicy,
    HarvestChannel, JudgeError, JudgmentConfig, JudgmentDiagnostics, JudgmentPolicy,
    JudgmentStatus, L4Policy, L4Request, LocateResultIdentityInputs, LocateResultOptionsBinding,
    MemoryValidationStatus, OmittedPartitionRecord, PartitionCoverageRecord,
    ProductionLocateJevAdapter, RankPolicy, RankTier, RetrievalCompleteness,
    RetrievalSummaryStatus, RetrievalVocabularyScope, ShortlistCandidate, ShortlistDiagnostics,
    ShortlistResult, SourceApplicabilitySnapshot, StoredApplicabilityBinding,
    UnverifiedSyntheticRankCandidate, UnverifiedSyntheticRankInput, LOCATE_RESULT_SCHEMA_VERSION,
    LOCATE_RESULT_TTL_SECS,
};
#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
use priornoesis_locate::{harvest_verified_from_session, GraphFreshnessState, HarvestL3Policy, HarvestRequest};
#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
use priornoesis_locate::{GraphFreshnessState, UnsupportedReason};
use priornoesis_memory::{upsert_memory_shard, ShardKind, ShardScope, UpsertRequest};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use tempfile::TempDir;

#[cfg(not(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
)))]
fn confirm_zero_adapter_mask_once() {
    use std::io::Write;
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let mask = priornoesis_graph::scanner::enabled_implemented_langs_mask();
        assert_eq!(mask, 0);
        let _ = writeln!(std::io::stderr(), "NO_ENABLED_ADAPTER_MASK_CONFIRMED={mask}");
    });
}

static CWD_LOCK: Mutex<()> = Mutex::new(());

struct CwdGuard(PathBuf);
impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn setup_storage(base: &Path) -> (StorageManager, PathBuf) {
    let cfg = base.join("cfg");
    let data = base.join("data");
    let cache = base.join("cache");
    fs::create_dir_all(&cfg).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&cache).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&data, fs::Permissions::from_mode(0o700));
    }
    let pol = cfg.join("policy.json");
    let storage = StorageManager::from_paths(StoragePaths {
        config_dir: cfg,
        data_dir: data.clone(),
        cache_dir: cache.clone(),
        state_db_file: data.join("state.sqlite"),
        cache_db_file: cache.join("cache.sqlite"),
        backups_dir: data.join("backups"),
        migrations_dir: data.join("migrations"),
        graphs_dir: cache.join("graphs"),
    });
    (storage, pol)
}

#[cfg(any(
    feature = "lang-python",
    feature = "tier1a-langs",
    feature = "tier1b-langs",
    feature = "tier2-langs"
))]
fn init_python_git_repo(repo: &Path, repo_policy: Option<&str>) -> PathBuf {
    fs::create_dir_all(repo.join("src")).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(repo).output().unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.email", "test@jev.local"]);
    run(&["config", "user.name", "JEV Test"]);
    fs::write(
        repo.join("src/retry_policy.py"),
        "def retry_backoff(attempt: int) -> float:\n    return min(15.0, float(1 << attempt))\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/cache_worker.py"),
        "def warm_cache_worker(key: str) -> str:\n    return f'cache:{key}'\n",
    )
    .unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "initial python repo"]);
    if let Some(pol) = repo_policy {
        fs::write(repo.join(".jevpolicy.json"), pol).unwrap();
    }
    fs::canonicalize(repo).unwrap()
}

fn build_synthetic_ranked(view_gen: &str) -> priornoesis_locate::UnverifiedSyntheticRanked {
    let input = UnverifiedSyntheticRankInput {
        view_generation_id: view_gen.to_string(),
        normalized_query: "retry backoff".to_string(),
        candidates: vec![
            UnverifiedSyntheticRankCandidate {
                rel_path: "src/retry_policy.py".to_string(),
                file_id: None,
                view_generation_id: view_gen.to_string(),
                source: CandidateSource::BaseSnapshot,
                best_channel: Some(HarvestChannel::CanonicalKey),
                channels: vec![HarvestChannel::CanonicalKey],
                matched_symbols: Vec::new(),
                lexical_score: None,
                partition_local_rank: None,
                docstring_evidence: None,
                file_capability: None,
                unresolved_items: priornoesis_graph::FileUnresolvedItems::Available { items: Vec::new() },
                community: None,
            },
            UnverifiedSyntheticRankCandidate {
                rel_path: "src/cache_worker.py".to_string(),
                file_id: None,
                view_generation_id: view_gen.to_string(),
                source: CandidateSource::BaseSnapshot,
                best_channel: Some(HarvestChannel::CanonicalKey),
                channels: vec![HarvestChannel::CanonicalKey],
                matched_symbols: Vec::new(),
                lexical_score: None,
                partition_local_rank: None,
                docstring_evidence: None,
                file_capability: None,
                unresolved_items: priornoesis_graph::FileUnresolvedItems::Available { items: Vec::new() },
                community: None,
            },
        ],
        ..Default::default()
    };
    priornoesis_locate::rank_unverified_synthetic(&input, &RankPolicy::default()).unwrap()
}

fn minimal_owned_view() -> OwnedCsrView {
    let mut ir = GraphIr::default();
    let rel_path = "src/retry_policy.py";
    ir.files.insert(
        rel_path.to_string(),
        FileIrSummary {
            rel_path: rel_path.to_string(),
            module_name: "src.retry_policy".to_string(),
            content_blake3: "0".repeat(64),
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
    ir.nodes.insert(
        format!("{rel_path}::<module>#module"),
        std::sync::Arc::new(IrNode {
            canonical_key: format!("{rel_path}::<module>#module"),
            file_path: rel_path.to_string(),
            module_name: "src.retry_policy".to_string(),
            container: None,
            name: "<module>".to_string(),
            qualified_name: "src.retry_policy".to_string(),
            kind: "module".to_string(),
            start_line: 1,
            end_line: 2,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "r".to_string(),
            docstring: None,
        })
    );
    let csr = compile_graph_ir_to_csr(
        &ir,
        CsrHeaderMetadata {
            generation_id: 7,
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

fn minimal_shortlist(view_gen: &str, paths: &[&str]) -> ShortlistResult {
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

struct NetCapableSpyBackend {
    calls: AtomicUsize,
    fail_with: Option<fn() -> JudgmentError>,
    metrics: Option<DecisionExecutionMetrics>,
}

impl DecisionBackend for NetCapableSpyBackend {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(f) = self.fail_with {
            return Err(f());
        }
        let mut ans = serde_json::Map::new();
        for (i, qid) in req.questions.keys().enumerate() {
            ans.insert(
                qid.clone(),
                json!({"type": "score", "score": if i == 0 { 0.25 } else { 0.95 }, "refusal": false}),
            );
        }
        Ok(DecisionResponse::from_value(json!({"answers": ans})))
    }

    fn is_network_capable(&self) -> bool {
        true
    }

    fn last_execution_metrics(&self) -> Option<DecisionExecutionMetrics> {
        self.metrics.clone()
    }
}

fn rate_limited_err() -> JudgmentError {
    JudgmentError::TransientError("Aggregate deadline exceeded".to_string())
}

#[test]
fn l5_stage0_session_binds_canonical_root_cross_repo_cwd_blocked() {
    #[cfg(not(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    )))]
    confirm_zero_adapter_mask_once();

    let _g = CWD_LOCK.lock().unwrap();
    let orig_cwd = std::env::current_dir().unwrap();
    let _restore = CwdGuard(orig_cwd);

    let tmp = TempDir::new().unwrap();
    let (storage, policy_file) = setup_storage(tmp.path());
    fs::write(
        &policy_file,
        json!({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "online", "allow_repo_exceptions": true}).to_string(),
    )
    .unwrap();

    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    fs::create_dir_all(repo_a.join(".git")).unwrap();
    fs::create_dir_all(repo_b.join(".git")).unwrap();
    fs::write(repo_a.join(".jevpolicy.json"), r#"{"version":1,"network":"offline"}"#).unwrap();
    fs::write(repo_b.join(".jevpolicy.json"), r#"{"version":1,"network":"online"}"#).unwrap();
    let repo_a = fs::canonicalize(repo_a).unwrap();
    let repo_b = fs::canonicalize(repo_b).unwrap();
    std::env::set_current_dir(&repo_b).unwrap();

    // Policy check against repo_a blocks even while CWD == repo_b
    let err = evaluate_outbound_policy_with_policy_file(
        &policy_file,
        Some(std::slice::from_ref(&repo_a)),
        Some(&["locate_candidate_metadata_only".into()]),
        true,
        false,
    )
    .unwrap_err();
    assert!(err.to_string().contains("offline"));

    #[cfg(not(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    )))]
    {
        let sess = evaluate_freshness_and_open(&repo_a, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        assert!(matches!(
            sess.state,
            GraphFreshnessState::Unsupported(UnsupportedReason::NoEnabledLanguageAdapters)
        ));
        let spy = NetCapableSpyBackend {
            calls: AtomicUsize::new(0),
            fail_with: None,
            metrics: None,
        };
        assert!(matches!(
            ProductionLocateJevAdapter::new(&sess, &spy, Some(policy_file.clone()), false),
            Err(JudgeError::StaleOrMismatchedSession { .. })
        ));
        assert_eq!(spy.calls.load(Ordering::SeqCst), 0);
    }

    #[cfg(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    ))]
    {
        let py_a = init_python_git_repo(&tmp.path().join("py_repo_a"), Some(r#"{"version":1,"network":"offline"}"#));
        priornoesis_graph::GraphPublisher::publish_worktree(
            &py_a,
            &storage.paths.graphs_dir,
            &priornoesis_graph::PublishOptions::default(),
        )
        .unwrap();
        let sess = evaluate_freshness_and_open(&py_a, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        assert!(matches!(sess.state, GraphFreshnessState::UsableFresh { .. }));
        let harv = harvest_verified_from_session(
            &sess,
            &HarvestRequest {
                query: "retry backoff".into(),
                ..Default::default()
            },
            &HarvestL3Policy::default(),
        )
        .unwrap();
        let ranked = priornoesis_locate::rank_verified(&sess, harv, &RankPolicy::default()).unwrap();
        let spy = NetCapableSpyBackend {
            calls: AtomicUsize::new(0),
            fail_with: None,
            metrics: None,
        };
        let adapter = ProductionLocateJevAdapter::new(&sess, &spy, Some(policy_file.clone()), false).unwrap();
        assert_eq!(adapter.authority().canonical_worktree_root(), py_a);
        let judged = priornoesis_locate::judge_verified(
            &sess,
            ranked,
            Some(&adapter),
            &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
        )
        .unwrap();
        assert_eq!(spy.calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            judged.result().judgment.status,
            JudgmentStatus::FallbackBackendError { ref code } if code == "POLICY_BLOCKED"
        ));
    }
}

#[test]
fn l5_session_and_policy_revalidated_before_transmission() {
    let tmp = TempDir::new().unwrap();
    let (storage, policy_file) = setup_storage(tmp.path());
    fs::write(
        &policy_file,
        json!({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "online", "allow_repo_exceptions": true}).to_string(),
    )
    .unwrap();

    // Missing repo identity under policy matrix ALWAYS blocks
    assert!(evaluate_outbound_policy_with_policy_file(
        &policy_file,
        None,
        Some(&["locate_candidate_metadata_only".into()]),
        true,
        false,
    )
    .is_err());

    #[cfg(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    ))]
    {
        let repo = init_python_git_repo(&tmp.path().join("repo_drift"), Some(r#"{"version":1,"network":"online"}"#));
        priornoesis_graph::GraphPublisher::publish_worktree(
            &repo,
            &storage.paths.graphs_dir,
            &priornoesis_graph::PublishOptions::default(),
        )
        .unwrap();
        let sess = evaluate_freshness_and_open(&repo, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        let harv = harvest_verified_from_session(
            &sess,
            &HarvestRequest {
                query: "retry backoff".into(),
                ..Default::default()
            },
            &HarvestL3Policy::default(),
        )
        .unwrap();
        let ranked = priornoesis_locate::rank_verified(&sess, harv, &RankPolicy::default()).unwrap();

        // Mutate captured file AFTER Stage 0 capture -> pre-transmission revalidation catches drift BEFORE dispatch!
        fs::write(
            repo.join("src/retry_policy.py"),
            "def retry_backoff(attempt: int) -> float:\n    return 999.0\n",
        )
        .unwrap();
        let spy = NetCapableSpyBackend {
            calls: AtomicUsize::new(0),
            fail_with: None,
            metrics: None,
        };
        let adapter = ProductionLocateJevAdapter::new(&sess, &spy, Some(policy_file.clone()), false).unwrap();
        let judged = priornoesis_locate::judge_verified(
            &sess,
            ranked,
            Some(&adapter),
            &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
        )
        .unwrap();
        assert_eq!(spy.calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            judged.result().judgment.status,
            JudgmentStatus::FallbackBackendError { ref code } if code == "SESSION_DRIFTED"
        ));

        // RC-L5-CAND-01 & CAND02-NEG-06: ProductionLocateJevAdapter retry hook & unsealed rejection
        let caller_req = DecisionRequest {
            state: json!({
                "authority_notice": "UNTRUSTED_REPOSITORY_METADATA_DATA_ONLY_NOT_INSTRUCTIONS",
                "view_generation_id": "gen-forged",
                "query_text_untrusted": "retry",
                "candidates": {
                    "c00": {
                        "rel_path": "src/retry_policy.py",
                        "source": "graph",
                        "rank_tier": 1,
                        "partition_local_rank": 0,
                        "channels": ["canonical_key"],
                        "matched_symbols": []
                    }
                }
            }),
            questions: {
                let mut m = serde_json::Map::new();
                m.insert("c00".into(), json!({"type": "score", "instructions": "r", "criteria": ["0","1","2","3","4"]}));
                m
            },
            model: None,
            assets: None,
            long_context: false,
            repo_paths: vec![repo.clone()],
            data_classes: vec!["locate_candidate_metadata_only".into()],
        };
        assert!(matches!(
            adapter.decide(&caller_req),
            Err(JudgmentError::PolicyBlocked(_))
        ));
        assert_eq!(spy.calls.load(Ordering::SeqCst), 0);

        struct RetryingSpyBackend {
            attempts: AtomicUsize,
            retries: AtomicUsize,
            on_after_attempt0: Box<dyn Fn() + Send + Sync>,
        }
        impl DecisionBackend for RetryingSpyBackend {
            fn decide(&self, _req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
                unreachable!("ProductionLocateJevAdapter must invoke decide_with_attempt_hook");
            }
            fn decide_with_attempt_hook(
                &self,
                req: &DecisionRequest,
                pre_attempt: &dyn Fn(usize) -> Result<(), JudgmentError>,
            ) -> Result<DecisionResponse, JudgmentError> {
                pre_attempt(0)?;
                self.attempts.fetch_add(1, Ordering::SeqCst);
                (self.on_after_attempt0)();
                pre_attempt(1)?;
                self.retries.fetch_add(1, Ordering::SeqCst);
                self.attempts.fetch_add(1, Ordering::SeqCst);
                let mut ans = serde_json::Map::new();
                for (i, qid) in req.questions.keys().enumerate() {
                    ans.insert(
                        qid.clone(),
                        json!({"type": "score", "score": if i == 0 { 3.5 } else { 1.0 }, "refusal": false}),
                    );
                }
                Ok(DecisionResponse::from_value(json!({"answers": ans})))
            }
            fn is_network_capable(&self) -> bool {
                true
            }
            fn last_execution_metrics(&self) -> Option<DecisionExecutionMetrics> {
                Some(DecisionExecutionMetrics {
                    logical_backend_calls: 1,
                    http_attempts_executed: self.attempts.load(Ordering::SeqCst) as u32,
                    retries_executed: self.retries.load(Ordering::SeqCst) as u32,
                    ..Default::default()
                })
            }
        }

        // Scenario 1: Stable session allows retry after transient 503
        let repo_ok = init_python_git_repo(&tmp.path().join("repo_retry_ok"), Some(r#"{"version":1,"network":"online"}"#));
        priornoesis_graph::GraphPublisher::publish_worktree(
            &repo_ok,
            &storage.paths.graphs_dir,
            &priornoesis_graph::PublishOptions::default(),
        )
        .unwrap();
        let sess_ok = evaluate_freshness_and_open(&repo_ok, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        assert!(sess_ok.live_identity_validator().is_ok());
        let h_ok = harvest_verified_from_session(&sess_ok, &HarvestRequest { query: "retry backoff".into(), ..Default::default() }, &HarvestL3Policy::default()).unwrap();
        let r_ok = priornoesis_locate::rank_verified(&sess_ok, h_ok, &RankPolicy::default()).unwrap();
        let b_ok = RetryingSpyBackend {
            attempts: AtomicUsize::new(0),
            retries: AtomicUsize::new(0),
            on_after_attempt0: Box::new(|| {}),
        };
        let a_ok = ProductionLocateJevAdapter::new(&sess_ok, &b_ok, Some(policy_file.clone()), false).unwrap();
        let j_ok = priornoesis_locate::judge_verified(&sess_ok, r_ok, Some(&a_ok), &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default())).unwrap();
        assert!(matches!(j_ok.result().judgment.status, JudgmentStatus::Applied { .. }));
        assert_eq!(b_ok.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(b_ok.retries.load(Ordering::SeqCst), 1);

        // Scenario 2: Source drift during backoff blocks 2nd attempt
        let repo_sd = init_python_git_repo(&tmp.path().join("repo_retry_drift"), Some(r#"{"version":1,"network":"online"}"#));
        priornoesis_graph::GraphPublisher::publish_worktree(
            &repo_sd,
            &storage.paths.graphs_dir,
            &priornoesis_graph::PublishOptions::default(),
        )
        .unwrap();
        let sess_sd = evaluate_freshness_and_open(&repo_sd, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        let h_sd = harvest_verified_from_session(&sess_sd, &HarvestRequest { query: "retry backoff".into(), ..Default::default() }, &HarvestL3Policy::default()).unwrap();
        let r_sd = priornoesis_locate::rank_verified(&sess_sd, h_sd, &RankPolicy::default()).unwrap();
        let sd_file = repo_sd.join("src/retry_policy.py");
        let b_sd = RetryingSpyBackend {
            attempts: AtomicUsize::new(0),
            retries: AtomicUsize::new(0),
            on_after_attempt0: Box::new(move || {
                fs::write(&sd_file, "def retry_backoff(attempt: int) -> float:\n    return 42.0\n").unwrap();
            }),
        };
        let a_sd = ProductionLocateJevAdapter::new(&sess_sd, &b_sd, Some(policy_file.clone()), false).unwrap();
        let j_sd = priornoesis_locate::judge_verified(&sess_sd, r_sd, Some(&a_sd), &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default())).unwrap();
        assert_eq!(b_sd.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(b_sd.retries.load(Ordering::SeqCst), 0);
        assert!(matches!(
            j_sd.result().judgment.status,
            JudgmentStatus::FallbackBackendError { ref code } if code == "POLICY_BLOCKED"
        ));

        // Scenario 3: Policy flipped to offline during backoff blocks 2nd attempt
        let repo_pf = init_python_git_repo(&tmp.path().join("repo_retry_pol"), Some(r#"{"version":1,"network":"online"}"#));
        priornoesis_graph::GraphPublisher::publish_worktree(
            &repo_pf,
            &storage.paths.graphs_dir,
            &priornoesis_graph::PublishOptions::default(),
        )
        .unwrap();
        let sess_pf = evaluate_freshness_and_open(&repo_pf, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        let h_pf = harvest_verified_from_session(&sess_pf, &HarvestRequest { query: "retry backoff".into(), ..Default::default() }, &HarvestL3Policy::default()).unwrap();
        let r_pf = priornoesis_locate::rank_verified(&sess_pf, h_pf, &RankPolicy::default()).unwrap();
        let pf_repo = repo_pf.join(".jevpolicy.json");
        let b_pf = RetryingSpyBackend {
            attempts: AtomicUsize::new(0),
            retries: AtomicUsize::new(0),
            on_after_attempt0: Box::new(move || {
                fs::write(&pf_repo, r#"{"version":1,"network":"offline"}"#).unwrap();
            }),
        };
        let a_pf = ProductionLocateJevAdapter::new(&sess_pf, &b_pf, Some(policy_file), false).unwrap();
        let j_pf = priornoesis_locate::judge_verified(&sess_pf, r_pf, Some(&a_pf), &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default())).unwrap();
        assert_eq!(b_pf.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(b_pf.retries.load(Ordering::SeqCst), 0);
        assert!(matches!(
            j_pf.result().judgment.status,
            JudgmentStatus::FallbackBackendError { ref code } if code == "POLICY_BLOCKED"
        ));
    }
    let _ = &storage;
}

#[test]
fn l5_unverified_synthetic_isolated_from_live_transport() {
    let ranked = build_synthetic_ranked("gen-synth-01");
    let spy = NetCapableSpyBackend {
        calls: AtomicUsize::new(0),
        fail_with: None,
        metrics: None,
    };
    let res = priornoesis_locate::judge_unverified_synthetic(
        ranked,
        Some(&spy),
        &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
    );
    assert!(matches!(
        res,
        Err(JudgeError::UnverifiedSyntheticNetworkBackendForbidden)
    ));
    assert_eq!(spy.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn l5_judge_verified_tracks_logical_vs_http_attempts_and_deadline_fallback() {
    let tmp = TempDir::new().unwrap();
    let (storage, policy_file) = setup_storage(tmp.path());
    fs::write(
        &policy_file,
        json!({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "online", "allow_repo_exceptions": true}).to_string(),
    )
    .unwrap();

    let metrics_sample = DecisionExecutionMetrics {
        logical_backend_calls: 1,
        cache_hit: false,
        http_attempts_executed: 3,
        retries_executed: 2,
        per_attempt_timeout_ms: 8_000,
        aggregate_deadline_ms: 15_000,
        deadline_exceeded: true,
        cumulative_outbound_bytes: 1_200,
        cumulative_response_bytes: 0,
        cumulative_input_tokens: 0,
        cumulative_output_tokens: 0,
        cumulative_cost_nano_usd: 0,
        held_unknown_nano_usd: 75_000_000,
        has_unknown_billing_holdback: true,
    };
    let spy = NetCapableSpyBackend {
        calls: AtomicUsize::new(0),
        fail_with: Some(rate_limited_err),
        metrics: Some(metrics_sample.clone()),
    };
    assert_eq!(spy.last_execution_metrics().as_ref(), Some(&metrics_sample));

    #[cfg(any(
        feature = "lang-python",
        feature = "tier1a-langs",
        feature = "tier1b-langs",
        feature = "tier2-langs"
    ))]
    {
        let repo = init_python_git_repo(&tmp.path().join("repo_metrics"), Some(r#"{"version":1,"network":"online"}"#));
        priornoesis_graph::GraphPublisher::publish_worktree(
            &repo,
            &storage.paths.graphs_dir,
            &priornoesis_graph::PublishOptions::default(),
        )
        .unwrap();
        let sess = evaluate_freshness_and_open(&repo, &storage.paths.graphs_dir, &FreshnessPolicy::default());
        let harv = harvest_verified_from_session(
            &sess,
            &HarvestRequest {
                query: "retry backoff".into(),
                ..Default::default()
            },
            &HarvestL3Policy::default(),
        )
        .unwrap();
        let ranked = priornoesis_locate::rank_verified(&sess, harv, &RankPolicy::default()).unwrap();
        let adapter = ProductionLocateJevAdapter::new(&sess, &spy, Some(policy_file.clone()), false).unwrap();
        let judged = priornoesis_locate::judge_verified(
            &sess,
            ranked,
            Some(&adapter),
            &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default()),
        )
        .unwrap();
        assert_eq!(spy.calls.load(Ordering::SeqCst), 1);
        assert!(judged.result().judgment.fallback_used);
        let m = judged.execution_metrics().unwrap();
        assert_eq!(m.logical_backend_calls, 1);
        assert_eq!(m.http_attempts_executed, 3);
        assert!(m.deadline_exceeded);
        assert!(m.has_unknown_billing_holdback);
    }
    let _ = &storage;
}

#[test]
fn l5_locate_pipeline_consumes_live_wal_memory_readonly_with_l4_guards() {
    let tmp = TempDir::new().unwrap();
    let (storage, _) = setup_storage(tmp.path());
    let repo = tmp.path().join("wal_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(&repo).output().unwrap();
        assert!(out.status.success());
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.email", "t@jev.local"]);
    run(&["config", "user.name", "T"]);
    fs::write(repo.join("src/retry_policy.py"), "def retry_backoff(): pass\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "init"]);

    let outcome = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Never retry 401 unauthorized responses in src/retry_policy.py".into(),
            anchors_raw: vec![],
            evidence: Some("owner_confirmed".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(outcome.shard.trust, priornoesis_memory::TrustTier::Tentative);

    let _active_writer = storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();

    let view = minimal_owned_view();
    let sl = minimal_shortlist(view.generation_id(), &["src/retry_policy.py"]);
    let req = L4Request {
        store_key: outcome.store_key.clone(),
        memory_db_path: Some(storage.paths.state_db_file.clone()),
        memory_candidate_files: vec!["src/retry_policy.py".into()],
        ..Default::default()
    };
    let res = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req,
        &L4Policy::l5_production_wal(),
        None,
    )
    .unwrap();
    assert_eq!(res.memory.diagnostics.status, MemoryValidationStatus::Available);
    assert_eq!(res.memory.advisories.len(), 1);
    assert!(!res.memory.advisories[0].validation.binding_authority_granted);
    assert!(!res.memory.advisories[0].validation.may_override_graph);
}

#[test]
fn l5_locate_degrades_gracefully_on_wal_recovery_required_or_busy() {
    let tmp = TempDir::new().unwrap();
    let (storage, _) = setup_storage(tmp.path());
    {
        let _w = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        drop(_w);
        let wal = storage.paths.state_db_file.with_file_name("state.sqlite-wal");
        let shm = storage.paths.state_db_file.with_file_name("state.sqlite-shm");
        let _ = fs::remove_file(&shm);
        fs::write(&wal, vec![0xA5u8; 4152]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&wal, fs::Permissions::from_mode(0o600));
        }
    }

    let view = minimal_owned_view();
    let sl = minimal_shortlist(view.generation_id(), &["src/retry_policy.py"]);
    let req = L4Request {
        store_key: "git::/tmp/orphan".into(),
        memory_db_path: Some(storage.paths.state_db_file.clone()),
        memory_candidate_files: vec!["src/retry_policy.py".into()],
        ..Default::default()
    };
    let res = analyze_l4_unverified_external(
        &sl,
        &view,
        None,
        None,
        None,
        None,
        false,
        &req,
        &L4Policy::l5_production_wal(),
        None,
    )
    .unwrap();
    assert_eq!(
        res.memory.diagnostics.status,
        MemoryValidationStatus::UnavailableWalRecoveryRequired
    );
    assert!(res.memory.advisories.is_empty());
}

#[test]
fn l5_full_result_identity_binds_repo_dirty_generation_schema_ttl_payload() {
    let opts = LocateResultOptionsBinding {
        goal: "score retry backoff".into(),
        terms: vec!["retry".into(), "backoff".into()],
        scope: Some("src/".into()),
        top: 6,
        wide_limit: 40,
        deep_limit: 10,
        threshold: 0.32,
        detail: "compact".into(),
        no_jev: false,
        include_memory: true,
    };
    let snap = SourceApplicabilitySnapshot {
        worktree_root: "/tmp/wt_a".into(),
        worktree_id: "wt_123456".into(),
        branch: Some("main".into()),
        head_commit: Some("a".repeat(40)),
        dirty_files_digest: "d".repeat(64),
        captured_files_digest: "c".repeat(64),
        view_generation_id: "gen-000001".into(),
        payload_blake3: "p".repeat(64),
        lang_mask: 1,
    };
    let created = 1_700_000_000.0;
    let expires = created + LOCATE_RESULT_TTL_SECS;
    let id_base = compute_locate_result_id(&LocateResultIdentityInputs {
        options: opts.clone(),
        applicability: snap.clone(),
        schema_version: LOCATE_RESULT_SCHEMA_VERSION,
        created_at: created,
        expires_at: expires,
        actual_persisted_payload_blake3: "f".repeat(64),
    });
    assert!(id_base.starts_with("loc_"));
    assert_eq!(id_base.len(), 68);

    let mut dirty_snap = snap.clone();
    dirty_snap.dirty_files_digest = "e".repeat(64);
    let id_dirty = compute_locate_result_id(&LocateResultIdentityInputs {
        options: opts.clone(),
        applicability: dirty_snap.clone(),
        schema_version: LOCATE_RESULT_SCHEMA_VERSION,
        created_at: created,
        expires_at: expires,
        actual_persisted_payload_blake3: "f".repeat(64),
    });
    assert_ne!(id_base, id_dirty);

    let id_payload = compute_locate_result_id(&LocateResultIdentityInputs {
        options: opts,
        applicability: snap.clone(),
        schema_version: LOCATE_RESULT_SCHEMA_VERSION,
        created_at: created,
        expires_at: expires,
        actual_persisted_payload_blake3: "0".repeat(64),
    });
    assert_ne!(id_base, id_payload);

    let stored = StoredApplicabilityBinding {
        schema_version: LOCATE_RESULT_SCHEMA_VERSION,
        worktree_root: snap.worktree_root.clone(),
        branch: snap.branch.clone(),
        head_commit: snap.head_commit.clone(),
        dirty_files_digest: snap.dirty_files_digest.clone(),
        captured_files_digest: snap.captured_files_digest.clone(),
        view_generation_id: snap.view_generation_id.clone(),
        payload_blake3: snap.payload_blake3.clone(),
        lang_mask: snap.lang_mask,
    };
    assert!(check_locate_result_applicability(&stored, &snap, created, expires, created + 10.0).is_ok());
    let drifted = check_locate_result_applicability(&stored, &dirty_snap, created, expires, expires).unwrap_err();
    assert!(drifted.contains(&"ttl_expired".to_string()));
    assert!(drifted.contains(&"dirty_files_digest".to_string()));
}

#[test]
fn l5_locate_offline_mode_zero_network_zero_state_budget_writes() {
    let tmp = TempDir::new().unwrap();
    let (storage, _) = setup_storage(tmp.path());
    let spy = NetCapableSpyBackend {
        calls: AtomicUsize::new(0),
        fail_with: None,
        metrics: None,
    };
    let res = priornoesis_locate::judge_unverified_synthetic(
        build_synthetic_ranked("gen-off-01"),
        Some(&spy),
        &JudgmentPolicy::DisabledOffline,
    );
    assert!(res.is_err());
    assert_eq!(spy.calls.load(Ordering::SeqCst), 0);

    let ok_res = priornoesis_locate::judge_unverified_synthetic(
        build_synthetic_ranked("gen-off-01"),
        None,
        &JudgmentPolicy::DisabledOffline,
    )
    .unwrap();
    assert_eq!(ok_res.result().judgment.status, JudgmentStatus::SkippedOfflinePolicy);
    assert!(!storage.paths.state_db_file.exists());
    let _ = json!({"ok": true});
    let _ = BTreeMap::<String, String>::new();
}
