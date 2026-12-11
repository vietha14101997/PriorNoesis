#![cfg(all(
    feature = "compact-test-support",
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]
//! Stage 1B S2D dirty-overlay controls. The legacy comparator in this file is
//! an independent copy of the accepted pre-S2D pipeline; it does not call the
//! modified `compile_dirty_overlay` implementation.

use priornoesis_graph::compact_ir::CompactGraphStore;
use priornoesis_graph::resource::{ResourceBudgetConfig, ResourceGovernor};
use priornoesis_graph::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, CsrGraphSnapshot, CsrHeaderMetadata,
    DeltaViewError, DirtyChangeSet, DirtyFileChange, GraphIndexView, OverlayBudgets,
};
use std::collections::BTreeMap;

fn meta() -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id: 0,
        git_oid_len: 0,
        git_head_oid: [0; 32],
        dirty_sig: [0; 16],
        built_at_unix: 0,
    }
}

fn upsert(path: &str, text: &str) -> DirtyFileChange {
    DirtyFileChange::Modified {
        rel_path: path.to_string(),
        new_bytes: text.as_bytes().to_vec(),
    }
}

fn small_python() -> Vec<DirtyFileChange> {
    vec![
        upsert(
            "pkg/alpha.py",
            "import pkg.beta\n\ndef caller():\n    return pkg.beta.beta_value()\n",
        ),
        upsert("pkg/beta.py", "def beta_value():\n    return 7\n"),
    ]
}

fn multifile_python() -> Vec<DirtyFileChange> {
    vec![
        upsert(
            "shop/order.py",
            "from shop.payment import charge_card\n\nclass OrderService:\n    def checkout(self):\n        return charge_card()\n",
        ),
        upsert(
            "shop/payment.py",
            "def charge_card():\n    return 'card charged'\n\ndef refund_card():\n    return 'card refund'\n",
        ),
        upsert(
            "shop/customer.py",
            "class CustomerProfile:\n    def displayName(self):\n        return 'Ada'\n",
        ),
        upsert(
            "shop/unicode_α.py",
            "def unicodeNameValue():\n    return 'alpha'\n",
        ),
        upsert(
            "shop/report.py",
            "from shop.customer import CustomerProfile\n\ndef buildReport():\n    return CustomerProfile().displayName()\n",
        ),
    ]
}

fn mixed_tier1a() -> Vec<DirtyFileChange> {
    vec![
        upsert("py/mod.py", "def py_value():\n    return 1\n"),
        upsert(
            "ts/mod.ts",
            "export function tsValue(): number { return 2; }\n",
        ),
        upsert("js/mod.js", "export function jsValue() { return 3; }\n"),
        upsert("rust/lib.rs", "pub fn rust_value() -> i32 { 4 }\n"),
    ]
}

fn rename_delete() -> Vec<DirtyFileChange> {
    vec![
        DirtyFileChange::Modified {
            rel_path: "pkg/kept.py".into(),
            new_bytes: b"def kept_value():\n    return 11\n".to_vec(),
        },
        DirtyFileChange::Renamed {
            old_rel_path: "pkg/old_name.py".into(),
            new_rel_path: "pkg/new_name.py".into(),
            new_bytes: b"def renamed_value():\n    return 12\n".to_vec(),
        },
        DirtyFileChange::Deleted {
            rel_path: "pkg/removed.py".into(),
        },
    ]
}

fn dense_index() -> Vec<DirtyFileChange> {
    vec![
        upsert(
            "dense/sharedAlpha.py",
            "def sharedAlphaValue():\n    return 'shared alpha shared'\n\ndef alphaBetaGamma():\n    return sharedAlphaValue()\n",
        ),
        upsert(
            "dense/sharedBeta.py",
            "def sharedBetaValue():\n    return 'shared beta shared'\n\ndef betaGammaDelta():\n    return sharedBetaValue()\n",
        ),
        upsert(
            "dense/unicodeΩ.py",
            "def omegaUnicodeName():\n    return 'omega shared alpha'\n",
        ),
        upsert(
            "dense/camelHTTP.py",
            "def parseHTTPResponseCode():\n    return 200\n\ndef sharedAlphaHTTP():\n    return parseHTTPResponseCode()\n",
        ),
    ]
}

fn many_small_files() -> Vec<DirtyFileChange> {
    let mut changes = Vec::new();
    for i in 0..48 {
        let body = if i == 0 {
            "def value_0():\n    return 0\n".to_string()
        } else {
            format!(
                "from many.mod_{} import value_{}\n\ndef value_{}():\n    return value_{}() + 1\n",
                i - 1,
                i - 1,
                i,
                i - 1
            )
        };
        changes.push(upsert(&format!("many/mod_{i}.py"), &body));
    }
    changes
}

fn workload(name: &str) -> Vec<DirtyFileChange> {
    match name {
        "overlay_small_python" => small_python(),
        "overlay_multifile_python" => multifile_python(),
        "overlay_mixed_tier1a" => mixed_tier1a(),
        "overlay_rename_delete" => rename_delete(),
        "overlay_dense_index" => dense_index(),
        "overlay_many_small_files" => many_small_files(),
        other => panic!("unknown workload {other}"),
    }
}

fn compile_legacy_snapshot_independent(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
) -> Result<CsrGraphSnapshot, DeltaViewError> {
    budgets.validate()?;
    let mut total_manifest_bytes = 0usize;
    for bytes in manifests.values() {
        if bytes.len() > budgets.max_single_manifest_bytes {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_single_manifest_bytes",
                actual: bytes.len(),
                limit: budgets.max_single_manifest_bytes,
            });
        }
        total_manifest_bytes = total_manifest_bytes.saturating_add(bytes.len());
        if total_manifest_bytes > budgets.max_total_manifest_bytes {
            return Err(DeltaViewError::BudgetExceeded {
                resource: "max_total_manifest_bytes",
                actual: total_manifest_bytes,
                limit: budgets.max_total_manifest_bytes,
            });
        }
    }
    let sources = changes.upserted_sources();
    let builder = priornoesis_graph::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, manifests,
    )
    .map_err(|e| DeltaViewError::CsrBuild(e.to_string()))?;
    let ir = builder.into_graph();
    if ir.nodes.len() > budgets.max_delta_nodes {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            actual: ir.nodes.len(),
            limit: budgets.max_delta_nodes,
        });
    }
    if ir.edges.len() > budgets.max_delta_edges {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_edges",
            actual: ir.edges.len(),
            limit: budgets.max_delta_edges,
        });
    }
    let snap = compile_graph_ir_to_csr(&ir, meta())?;
    if snap.string_arena.len() > budgets.max_delta_string_arena_bytes as usize {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_string_arena_bytes",
            actual: snap.string_arena.len(),
            limit: budgets.max_delta_string_arena_bytes as usize,
        });
    }
    if snap.posting_file_ids.len() as u64 > budgets.max_delta_postings {
        return Err(DeltaViewError::BudgetExceeded {
            resource: "max_delta_postings",
            actual: snap.posting_file_ids.len(),
            limit: budgets.max_delta_postings as usize,
        });
    }
    Ok(snap)
}

fn compile_legacy_bytes_independent(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
) -> Vec<u8> {
    let snap = compile_legacy_snapshot_independent(changes, manifests, budgets).unwrap();
    serialize_framed_snapshot(&snap).unwrap().0
}

fn compile_candidate_bytes_for_test(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
) -> Result<Vec<u8>, DeltaViewError> {
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut observed = None;
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
        changes,
        manifests,
        budgets,
        &mut gov,
        |bytes| observed = Some(bytes.to_vec()),
    )?;
    drop(view);
    observed.ok_or_else(|| {
        DeltaViewError::CsrBuild("candidate frame observer did not observe output".to_string())
    })
}

fn compile_legacy_bytes_result_independent(
    changes: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
) -> Result<Vec<u8>, DeltaViewError> {
    let snap = compile_legacy_snapshot_independent(changes, manifests, budgets)?;
    Ok(serialize_framed_snapshot(&snap)?.0)
}

fn unlimited_config() -> ResourceBudgetConfig {
    ResourceBudgetConfig {
        max_working_buffer_bytes: u64::MAX,
        max_managed_allocation_bytes: u64::MAX,
        max_disk_bytes: u64::MAX,
        ..ResourceBudgetConfig::default()
    }
}

#[test]
fn s2d_exact_legacy_framed_bytes_parity_six_authorized_workloads() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    for name in [
        "overlay_small_python",
        "overlay_multifile_python",
        "overlay_mixed_tier1a",
        "overlay_rename_delete",
        "overlay_dense_index",
        "overlay_many_small_files",
    ] {
        let dirty = DirtyChangeSet::from_changes(workload(name), &budgets).unwrap();
        let legacy = compile_legacy_bytes_independent(&dirty, &manifests, &budgets);
        let mut gov = ResourceGovernor::new(unlimited_config());
        let mut exact = false;
        let _view =
            priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
                &dirty,
                &manifests,
                &budgets,
                &mut gov,
                |candidate| exact = candidate == legacy.as_slice(),
            )
            .unwrap();
        assert!(exact, "exact framed-byte mismatch in {name}");
    }
}

#[test]
fn s2d_empty_and_deletion_only_deltas_match_legacy_and_keep_zero_communities() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    for changes in [
        Vec::new(),
        vec![DirtyFileChange::Deleted {
            rel_path: "pkg/removed.py".into(),
        }],
    ] {
        let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
        let legacy = compile_legacy_bytes_independent(&dirty, &manifests, &budgets);
        let mut gov = ResourceGovernor::new(unlimited_config());
        let mut exact = false;
        let view =
            priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
                &dirty,
                &manifests,
                &budgets,
                &mut gov,
                |candidate| exact = candidate == legacy.as_slice(),
            )
            .unwrap();
        assert!(exact);
        assert!(view.community_names().is_empty());
        for file in view.files() {
            assert_eq!(view.file_community_id(&file), Some(0));
            for node in view.symbols_in_file(&file) {
                assert_eq!(view.node_community_id(node.id), Some(0));
            }
        }
    }
}

#[test]
fn s2d_serialization_envelope_checked_arithmetic_covers_actual_double_buffer() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    for name in [
        "overlay_small_python",
        "overlay_multifile_python",
        "overlay_mixed_tier1a",
        "overlay_rename_delete",
        "overlay_dense_index",
        "overlay_many_small_files",
    ] {
        let dirty = DirtyChangeSet::from_changes(workload(name), &budgets).unwrap();
        let mut gov = ResourceGovernor::new(unlimited_config());
        let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
        let mut frame_len = 0u64;
        let _view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
            &dirty,
            &manifests,
            &budgets,
            &mut gov,
            &mut trace,
            |bytes| frame_len = bytes.len() as u64,
        )
        .unwrap();
        assert_eq!(trace.serialization_frame_bytes, frame_len);
        let actual_double_buffer = frame_len
            .checked_mul(2)
            .and_then(|v| v.checked_sub(128))
            .expect("frame arithmetic must not wrap");
        assert!(
            trace.serialization_scratch_upper_bytes >= actual_double_buffer,
            "serialization envelope {} smaller than actual double-buffer {} in {name}",
            trace.serialization_scratch_upper_bytes,
            actual_double_buffer
        );
        assert!(trace.csr_output_upper_bytes >= trace.csr_retained_output_bytes);
        assert!(trace.retained_view_bytes == frame_len);
    }
}

#[test]
fn s2d_adversarial_guard_lifecycle_interleaves_views_failures_and_reuse() {
    fn compile_view(
        dirty: &DirtyChangeSet,
        budgets: &OverlayBudgets,
        gov: &mut ResourceGovernor,
    ) -> Result<priornoesis_graph::OwnedCsrView, DeltaViewError> {
        let manifests = BTreeMap::new();
        priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
            dirty,
            &manifests,
            budgets,
            gov,
            |_| {},
        )
    }

    let budgets = OverlayBudgets::default();
    let small_dirty = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let dense_dirty = DirtyChangeSet::from_changes(dense_index(), &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());

    let view_a = compile_view(&small_dirty, &budgets, &mut gov).unwrap();
    let bytes_a = view_a.retained_reservation_bytes_for_test();
    assert!(bytes_a > 0);
    let after_a = gov.ledger_snapshot();
    assert_eq!(after_a.persistent_graph_bytes, bytes_a);
    assert_eq!(after_a.transient_working_bytes, 0);

    let mut failing_budgets = budgets;
    failing_budgets.max_delta_string_arena_bytes = 1;
    let err = match compile_view(&small_dirty, &failing_budgets, &mut gov) {
        Ok(_) => panic!("induced post-CSR budget failure unexpectedly succeeded"),
        Err(e) => e,
    };
    assert!(matches!(err, DeltaViewError::BudgetExceeded { .. }));
    let after_failure = gov.ledger_snapshot();
    assert_eq!(
        after_failure.persistent_graph_bytes, bytes_a,
        "induced failure must not release the live retained view"
    );
    assert_eq!(after_failure.transient_working_bytes, 0);

    let view_b = compile_view(&dense_dirty, &budgets, &mut gov).unwrap();
    let bytes_b = view_b.retained_reservation_bytes_for_test();
    assert!(bytes_b > 0);
    let after_b = gov.ledger_snapshot();
    assert_eq!(after_b.persistent_graph_bytes, bytes_a + bytes_b);
    assert_eq!(after_b.transient_working_bytes, 0);

    drop(view_b);
    let after_drop_b = gov.ledger_snapshot();
    assert_eq!(after_drop_b.persistent_graph_bytes, bytes_a);
    drop(view_a);
    let after_drop_a = gov.ledger_snapshot();
    assert_eq!(after_drop_a.persistent_graph_bytes, 0);
    assert_eq!(after_drop_a.managed_total_bytes, 0);

    let view_c = compile_view(&small_dirty, &budgets, &mut gov).unwrap();
    assert_eq!(
        view_c.retained_reservation_bytes_for_test(),
        bytes_a,
        "governor reuse after complete drop must not carry hidden residue"
    );
    assert_eq!(gov.ledger_snapshot().persistent_graph_bytes, bytes_a);
    drop(view_c);
    let final_ledger = gov.ledger_snapshot();
    assert_eq!(final_ledger.transient_working_bytes, 0);
    assert_eq!(final_ledger.persistent_graph_bytes, 0);
    assert_eq!(final_ledger.managed_total_bytes, 0);
}

#[test]
fn s2d_production_compact_compiler_rejects_zero_community_assignment() {
    let budgets = OverlayBudgets::default();
    let dirty = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let sources = dirty.upserted_sources();
    let builder = priornoesis_graph::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources,
        &BTreeMap::new(),
    )
    .unwrap();
    let ir = builder.into_graph();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let projection = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let handoff = projection.into_handoff(&store);
    let zero =
        priornoesis_graph::leiden::overlay_zero_community_assignment_for_test(&store, &mut gov)
            .unwrap();
    let err = priornoesis_graph::compile_compact_store_to_csr_with_handoff(
        &store,
        meta(),
        &zero,
        &handoff,
        &mut gov,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("community_count == 0"),
        "unexpected error: {err}"
    );
}

#[test]
fn s2d_returned_view_retains_governed_capacity_until_drop() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    let dirty = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut serialized_len = 0usize;
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
        &dirty,
        &manifests,
        &budgets,
        &mut gov,
        |bytes| serialized_len = bytes.len(),
    )
    .unwrap();
    let during = gov.ledger_snapshot();
    assert_eq!(
        view.retained_reservation_bytes_for_test(),
        serialized_len as u64
    );
    assert_eq!(during.persistent_graph_bytes, serialized_len as u64);
    assert!(during.managed_total_bytes >= serialized_len as u64);
    drop(view);
    let after_view = gov.ledger_snapshot();
    assert_eq!(after_view.persistent_graph_bytes, 0);
    assert_eq!(after_view.transient_working_bytes, 0);
    assert_eq!(after_view.managed_total_bytes, 0);
}

#[test]
fn s2d_finite_resource_admission_rejects_before_materialization_and_cleans_up() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    let dirty = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let mut gov = ResourceGovernor::new(ResourceBudgetConfig {
        max_working_buffer_bytes: 1,
        max_managed_allocation_bytes: u64::MAX,
        max_disk_bytes: u64::MAX,
        ..ResourceBudgetConfig::default()
    });
    let err =
        match priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
            &dirty,
            &manifests,
            &budgets,
            &mut gov,
            |_| {},
        ) {
            Ok(_) => panic!("finite admission unexpectedly succeeded"),
            Err(e) => e,
        };
    assert!(
        matches!(err, DeltaViewError::ResourceBudget(_)),
        "unexpected error: {err}"
    );
    let after = gov.ledger_snapshot();
    assert_eq!(after.transient_working_bytes, 0);
    assert_eq!(after.persistent_graph_bytes, 0);
    assert_eq!(after.managed_total_bytes, 0);
}

#[test]
fn s2d_nonempty_overlay_zero_communities_are_explicitly_zero() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    let dirty = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
        &dirty,
        &manifests,
        &budgets,
        &mut gov,
        |_| {},
    )
    .unwrap();
    assert!(view.community_names().is_empty());
    assert!(view.file_count() > 0);
    assert!(view.node_count() > 0);
    for file in view.files() {
        assert_eq!(view.file_community_id(&file), Some(0));
        for node in view.symbols_in_file(&file) {
            assert_eq!(view.node_community_id(node.id), Some(0));
        }
    }
}

#[test]
fn s2d_manifest_inputs_exact_parity() {
    let budgets = OverlayBudgets::default();
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "tsconfig.json".to_string(),
        br#"{"compilerOptions":{"target":"es2020"}}"#.to_vec(),
    );
    let dirty = DirtyChangeSet::from_changes(mixed_tier1a(), &budgets).unwrap();
    let legacy = compile_legacy_bytes_independent(&dirty, &manifests, &budgets);
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut exact = false;
    let _view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
        &dirty,
        &manifests,
        &budgets,
        &mut gov,
        |candidate| exact = candidate == legacy.as_slice(),
    )
    .unwrap();
    assert!(exact);
}

#[test]
fn s2d_failure_after_output_reservation_releases_all_managed_capacity() {
    let mut budgets = OverlayBudgets::default();
    budgets.max_delta_string_arena_bytes = 1;
    let manifests = BTreeMap::new();
    let dirty = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let err =
        match priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
            &dirty,
            &manifests,
            &budgets,
            &mut gov,
            |_| {},
        ) {
            Ok(_) => panic!("post-CSR string-arena budget unexpectedly succeeded"),
            Err(e) => e,
        };
    assert!(matches!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_string_arena_bytes",
            ..
        }
    ));
    let after = gov.ledger_snapshot();
    assert_eq!(after.transient_working_bytes, 0);
    assert_eq!(after.persistent_graph_bytes, 0);
    assert_eq!(after.managed_total_bytes, 0);
}

#[test]
fn s2d_permuted_order_partial_parse_and_unsupported_inputs_match_legacy() {
    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();

    let canonical_changes = multifile_python();
    let mut permuted_changes = canonical_changes.clone();
    permuted_changes.reverse();
    let canonical = DirtyChangeSet::from_changes(canonical_changes, &budgets).unwrap();
    let permuted = DirtyChangeSet::from_changes(permuted_changes, &budgets).unwrap();
    let legacy_canonical = compile_legacy_bytes_independent(&canonical, &manifests, &budgets);
    let legacy_permuted = compile_legacy_bytes_independent(&permuted, &manifests, &budgets);
    let candidate_canonical =
        compile_candidate_bytes_for_test(&canonical, &manifests, &budgets).unwrap();
    let candidate_permuted =
        compile_candidate_bytes_for_test(&permuted, &manifests, &budgets).unwrap();
    assert_eq!(legacy_canonical, legacy_permuted);
    assert_eq!(candidate_canonical, candidate_permuted);
    assert_eq!(legacy_permuted, candidate_permuted);

    for (label, changes) in [
        (
            "unsupported-extension input",
            vec![
                upsert(
                    "docs/readme.txt",
                    "plain text is not a supported source language
",
                ),
                upsert(
                    "pkg/valid.py",
                    "def valid_value():
    return 3
",
                ),
            ],
        ),
        (
            "partial-parse input",
            vec![upsert(
                "pkg/broken.py",
                "def broken(:
    return 'parse error recovery'
",
            )],
        ),
        (
            "unicode-path input",
            vec![upsert(
                "unicode/Ωmega/naïve_module.py",
                "def unicodePathValue():
    return 'omega'
",
            )],
        ),
    ] {
        let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
        let legacy = compile_legacy_bytes_result_independent(&dirty, &manifests, &budgets);
        let candidate = compile_candidate_bytes_for_test(&dirty, &manifests, &budgets);
        match (legacy, candidate) {
            (Ok(legacy_bytes), Ok(candidate_bytes)) => {
                assert_eq!(
                    legacy_bytes, candidate_bytes,
                    "exact byte mismatch for {label}"
                )
            }
            (Err(legacy_err), Err(candidate_err)) => {
                assert_eq!(
                    legacy_err, candidate_err,
                    "exact error mismatch for {label}"
                )
            }
            (legacy, candidate) => panic!(
                "legacy/candidate success shape differed for {label}: legacy_ok={} candidate_ok={}",
                legacy.is_ok(),
                candidate.is_ok()
            ),
        }
    }
}

#[test]
fn s2d_budget_error_identity_fields_and_precedence_match_legacy() {
    fn fields(err: &DeltaViewError) -> (&'static str, usize, usize) {
        match err {
            DeltaViewError::BudgetExceeded {
                resource,
                actual,
                limit,
            } => (*resource, *actual, *limit),
            other => panic!("expected structured budget error, got {other}"),
        }
    }

    let cases: [(&str, fn(&mut OverlayBudgets), &str); 8] = [
        (
            "single-manifest cap",
            |b| b.max_single_manifest_bytes = 1,
            "max_single_manifest_bytes",
        ),
        (
            "total-manifest cap",
            |b| b.max_total_manifest_bytes = 3,
            "max_total_manifest_bytes",
        ),
        ("node cap", |b| b.max_delta_nodes = 1, "max_delta_nodes"),
        ("edge cap", |b| b.max_delta_edges = 0, "max_delta_edges"),
        (
            "node-before-edge precedence",
            |b| {
                b.max_delta_nodes = 1;
                b.max_delta_edges = 0;
            },
            "max_delta_nodes",
        ),
        (
            "string-arena cap",
            |b| b.max_delta_string_arena_bytes = 1,
            "max_delta_string_arena_bytes",
        ),
        (
            "posting cap",
            |b| b.max_delta_postings = 1,
            "max_delta_postings",
        ),
        (
            "string-before-posting precedence",
            |b| {
                b.max_delta_string_arena_bytes = 1;
                b.max_delta_postings = 1;
            },
            "max_delta_string_arena_bytes",
        ),
    ];

    for (label, mutate, expected_resource) in cases {
        let mut budgets = OverlayBudgets::default();
        mutate(&mut budgets);
        let mut manifests = BTreeMap::new();
        if expected_resource == "max_single_manifest_bytes" {
            manifests.insert("a.json".to_string(), vec![1, 2]);
        } else if expected_resource == "max_total_manifest_bytes" {
            manifests.insert("a.json".to_string(), vec![1, 2]);
            manifests.insert("b.json".to_string(), vec![3, 4]);
        }
        let dirty = DirtyChangeSet::from_changes(many_small_files(), &budgets).unwrap();
        let legacy_err = match compile_legacy_snapshot_independent(&dirty, &manifests, &budgets) {
            Ok(_) => panic!("legacy {label} unexpectedly succeeded"),
            Err(e) => e,
        };
        let candidate_err = match compile_candidate_bytes_for_test(&dirty, &manifests, &budgets) {
            Ok(_) => panic!("candidate {label} unexpectedly succeeded"),
            Err(e) => e,
        };
        assert_eq!(
            legacy_err, candidate_err,
            "exact typed structured error mismatch for {label}"
        );
        let (resource, actual, limit) = fields(&candidate_err);
        assert_eq!(resource, expected_resource, "wrong resource for {label}");
        assert!(
            actual > limit,
            "structured fields do not demonstrate the exceeded budget for {label}: actual={actual} limit={limit}"
        );
    }
}
