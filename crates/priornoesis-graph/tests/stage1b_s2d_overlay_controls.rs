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
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

// Capture requested bytes only during the target-thread validation interval.
// The aligned copy's exact size and alignment distinguish it from the ordinary
// frame Vec. The observer stops measurement before the frame is dropped.
#[derive(Clone, Copy)]
struct ValidationAllocations {
    frame_len: usize,
    entered: bool,
    live: isize,
    peak: isize,
}

thread_local! {
    static VALIDATION_ALLOCATIONS: Cell<Option<ValidationAllocations>> = const { Cell::new(None) };
}

fn record_validation_allocation(layout: Layout, previous: usize, requested: usize) {
    let _ = VALIDATION_ALLOCATIONS.try_with(|capture| {
        if let Some(mut sample) = capture.get() {
            if !sample.entered && previous == 0 && requested == sample.frame_len && layout.align() == 16 {
                sample.entered = true;
            }
            if sample.entered {
                sample.live += requested as isize - previous as isize;
                sample.peak = sample.peak.max(sample.live);
            }
            capture.set(Some(sample));
        }
    });
}

struct ValidationMeasuringAllocator;

unsafe impl GlobalAlloc for ValidationMeasuringAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: use exactly the caller's GlobalAlloc layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_validation_allocation(layout, 0, layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: forward the allocator caller's original pointer and sizes.
        let ptr = unsafe { System.realloc(ptr, layout, size) };
        if !ptr.is_null() {
            record_validation_allocation(layout, layout.size(), size);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forward the allocator caller's original pointer and layout.
        unsafe { System.dealloc(ptr, layout) };
        record_validation_allocation(layout, layout.size(), 0);
    }
}

#[global_allocator]
static VALIDATION_MEASURING_ALLOCATOR: ValidationMeasuringAllocator = ValidationMeasuringAllocator;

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
        assert_eq!(trace.retained_view_bytes, frame_len.next_multiple_of(16) + 24);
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
        serialized_len.next_multiple_of(16) as u64 + 24
    );
    assert_eq!(during.persistent_graph_bytes, serialized_len.next_multiple_of(16) as u64 + 24);
    assert!(during.managed_total_bytes >= serialized_len.next_multiple_of(16) as u64 + 24);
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

// ---------------------------------------------------------------------------
// S2D-REMEDIATION-01 regression controls for the three REVIEW-01
// counterexamples. These tests are additive; all pre-existing controls above
// are preserved unchanged.
// ---------------------------------------------------------------------------

fn py_path_exact_len(len: usize, tag: &str) -> String {
    let prefix = format!("lp{tag}_");
    let suffix = ".py";
    assert!(len > prefix.len() + suffix.len());
    let fill = len - prefix.len() - suffix.len();
    format!("{}{}{}", prefix, "a".repeat(fill), suffix)
}

fn dense_defs_source(n: usize) -> Vec<u8> {
    let mut s = String::new();
    for i in 0..n {
        s.push_str(&format!("def f{i}():\n pass\n"));
    }
    s.into_bytes()
}

fn finite_working_config(limit: u64) -> ResourceBudgetConfig {
    ResourceBudgetConfig {
        max_working_buffer_bytes: limit,
        max_managed_allocation_bytes: u64::MAX,
        max_disk_bytes: u64::MAX,
        ..ResourceBudgetConfig::default()
    }
}

fn compile_with_trace_and_trace(
    dirty: &DirtyChangeSet,
    manifests: &BTreeMap<String, Vec<u8>>,
    budgets: &OverlayBudgets,
    gov: &mut ResourceGovernor,
    trace: &mut priornoesis_graph::delta_view::DirtyOverlayResourceTrace,
) -> Result<priornoesis_graph::OwnedCsrView, DeltaViewError> {
    priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
        dirty,
        manifests,
        budgets,
        gov,
        trace,
        |_| {},
    )
}

fn expect_compile_err(
    result: Result<priornoesis_graph::OwnedCsrView, DeltaViewError>,
) -> DeltaViewError {
    match result {
        Ok(_) => panic!("compile unexpectedly succeeded"),
        Err(e) => e,
    }
}

fn assert_ledger_zero(gov: &ResourceGovernor) {
    let snap = gov.ledger_snapshot();
    assert_eq!(snap.transient_working_bytes, 0, "transient residue");
    assert_eq!(snap.persistent_graph_bytes, 0, "persistent residue");
    assert_eq!(snap.managed_total_bytes, 0, "managed residue");
}

#[test]
fn s2d_remediation_r1_long_paths_reject_at_clone_boundary_finite_1000() {
    let budgets = OverlayBudgets::default();
    let lengths = [300usize, 600, 1200];
    let mut changes = Vec::new();
    for (idx, len) in lengths.iter().enumerate() {
        changes.push(DirtyFileChange::Added {
            rel_path: py_path_exact_len(*len, &idx.to_string()),
            new_bytes: b"pass\n".to_vec(),
        });
    }
    // Accepted: no arbitrary path-length limit was introduced.
    let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
    let cloned = dirty.upserted_sources();
    let cloned_key_bytes: u64 = cloned.keys().map(|k| k.len() as u64).sum();
    let cloned_content_bytes: u64 = cloned.values().map(|v| v.len() as u64).sum();
    assert_eq!(cloned_key_bytes, 2100);
    assert_eq!(cloned_content_bytes, 15);

    let mut manifests = BTreeMap::new();
    manifests.insert(format!("{}{}", "m".repeat(508), ".json"), b"{}".to_vec());
    manifests.insert(format!("{}{}", "n".repeat(1020), ".json"), b"{}".to_vec());

    // Under an adequate (unlimited) governor the long paths compile.
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let view = compile_with_trace_and_trace(&dirty, &manifests, &budgets, &mut gov, &mut trace).unwrap();
    assert_eq!(view.file_count(), 3);
    drop(view);
    assert!(
        trace.source_clone_admission_bytes >= cloned_key_bytes + cloned_content_bytes,
        "clone admission {} must cover actual cloned key+content {}",
        trace.source_clone_admission_bytes,
        cloned_key_bytes + cloned_content_bytes
    );

    // Finite 1,000-byte governor: must reject at the clone boundary, before
    // the clone, not later at the legacy-IR envelope.
    let mut finite_gov = ResourceGovernor::new(finite_working_config(1000));
    let mut finite_trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &manifests,
        &budgets,
        &mut finite_gov,
        &mut finite_trace,
    ));
    let msg = err.to_string();
    assert!(
        msg.contains("dirty-source-clone"),
        "expected clone-boundary rejection, got: {msg}"
    );
    assert!(
        finite_trace.source_clone_admission_bytes >= cloned_key_bytes + cloned_content_bytes,
        "finite trace clone admission {} must cover actual cloned bytes {}",
        finite_trace.source_clone_admission_bytes,
        cloned_key_bytes + cloned_content_bytes
    );
    assert_ledger_zero(&finite_gov);
}

#[test]
fn s2d_remediation_r1_unicode_rename_delete_permuted_and_manifest_key_accounting() {
    let budgets = OverlayBudgets::default();

    // Unicode multi-byte path: accounted bytes are UTF-8 bytes, not chars.
    let unicode_path = "pkg/ΩΩΩ_μέγεθος.py".to_string();
    assert!(unicode_path.len() > unicode_path.chars().count());
    let unicode_changes = vec![DirtyFileChange::Added {
        rel_path: unicode_path.clone(),
        new_bytes: b"def unicode_value():\n    return 1\n".to_vec(),
    }];
    let dirty = DirtyChangeSet::from_changes(unicode_changes, &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let view = compile_with_trace_and_trace(&dirty, &BTreeMap::new(), &budgets, &mut gov, &mut trace).unwrap();
    drop(view);
    let content_bytes: u64 = dirty
        .upserted_sources()
        .values()
        .map(|v| v.len() as u64)
        .sum();
    assert!(
        trace.source_clone_admission_bytes
            >= unicode_path.len() as u64 + content_bytes,
        "unicode clone admission {} must cover {} path bytes + {} content",
        trace.source_clone_admission_bytes,
        unicode_path.len(),
        content_bytes
    );

    // Permuted input order: canonical changeset and identical clone admission.
    let forward = rename_delete();
    let mut reversed = forward.clone();
    reversed.reverse();
    let dirty_forward = DirtyChangeSet::from_changes(forward, &budgets).unwrap();
    let dirty_reversed = DirtyChangeSet::from_changes(reversed, &budgets).unwrap();
    assert_eq!(dirty_forward, dirty_reversed);
    let mut gov_a = ResourceGovernor::new(unlimited_config());
    let mut trace_a = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    drop(
        compile_with_trace_and_trace(&dirty_forward, &BTreeMap::new(), &budgets, &mut gov_a, &mut trace_a)
            .unwrap(),
    );
    let mut gov_b = ResourceGovernor::new(unlimited_config());
    let mut trace_b = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    drop(
        compile_with_trace_and_trace(&dirty_reversed, &BTreeMap::new(), &budgets, &mut gov_b, &mut trace_b)
            .unwrap(),
    );
    assert_eq!(
        trace_a.source_clone_admission_bytes,
        trace_b.source_clone_admission_bytes,
        "permuted order must not change clone admission"
    );
    // Rename + deletion path bytes (shadowed copies) are included: admission
    // covers shadowed bytes plus upserted key+content bytes.
    let shadowed_bytes: u64 = dirty_forward
        .shadowed_paths()
        .iter()
        .map(|p| p.len() as u64)
        .sum();
    let upserted = dirty_forward.upserted_sources();
    let upsert_bytes: u64 = upserted.keys().map(|k| k.len() as u64).sum::<u64>()
        + upserted.values().map(|v| v.len() as u64).sum::<u64>();
    assert!(
        trace_a.source_clone_admission_bytes >= shadowed_bytes + upsert_bytes,
        "rename/delete admission {} must cover shadowed {} + upserted {}",
        trace_a.source_clone_admission_bytes,
        shadowed_bytes,
        upsert_bytes
    );
    assert!(dirty_forward.tombstone_paths().contains("pkg/old_name.py"));
    assert!(dirty_forward.tombstone_paths().contains("pkg/removed.py"));

    // Long manifest keys (513 and 1,025 bytes) are accounted in the legacy
    // envelope: adding them strictly increases the admitted envelope by at
    // least their key+value bytes.
    let small = DirtyChangeSet::from_changes(small_python(), &budgets).unwrap();
    let mut gov_plain = ResourceGovernor::new(unlimited_config());
    let mut trace_plain = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    drop(
        compile_with_trace_and_trace(&small, &BTreeMap::new(), &budgets, &mut gov_plain, &mut trace_plain)
            .unwrap(),
    );
    let mut manifests = BTreeMap::new();
    manifests.insert(format!("{}{}", "m".repeat(508), ".json"), b"{}".to_vec());
    manifests.insert(format!("{}{}", "n".repeat(1020), ".json"), b"{}".to_vec());
    let mut gov_long = ResourceGovernor::new(unlimited_config());
    let mut trace_long = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    drop(
        compile_with_trace_and_trace(&small, &manifests, &budgets, &mut gov_long, &mut trace_long)
            .unwrap(),
    );
    let manifest_key_value_bytes = 513 + 1025 + 2 + 2;
    assert!(
        trace_long.legacy_ir_envelope_bytes
            >= trace_plain.legacy_ir_envelope_bytes + manifest_key_value_bytes,
        "long manifest keys must increase legacy envelope: plain={} long={}",
        trace_plain.legacy_ir_envelope_bytes,
        trace_long.legacy_ir_envelope_bytes
    );
}

#[test]
fn s2d_remediation_r2_dense3000_node_cap1_envelope_and_postbuild_precedence() {
    let mut budgets = OverlayBudgets::default();
    budgets.max_delta_nodes = 1;
    budgets.max_delta_edges = 1;
    let dirty = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "dense.py".to_string(),
            new_bytes: dense_defs_source(3000),
        }],
        &budgets,
    )
    .unwrap();

    // Adequately funded (unlimited governor): post-build node check fires
    // first (node-before-edge), with exact structured error fields.
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
    ));
    assert_eq!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            actual: 3001,
            limit: 1,
        }
    );
    assert_ledger_zero(&gov);

    // The pre-construction envelope covers the old same-model cost with
    // actual cardinalities (fixed + variable on the old input proxy +
    // actual nodes/edges/files at the old per-record allowances).
    let s = dirty.aggregate_source_bytes() as u64;
    let old_input = s + 128;
    let same_model_actual = 1024 * 1024
        + 24 * old_input
        + 3001 * (std::mem::size_of::<priornoesis_graph::IrNode>() as u64 + 160)
        + 1 * (std::mem::size_of::<priornoesis_graph::FileIrSummary>() as u64 + 256);
    assert!(
        trace.legacy_ir_envelope_bytes >= same_model_actual,
        "legacy envelope {} must cover same-model actual {}",
        trace.legacy_ir_envelope_bytes,
        same_model_actual
    );

    // Finite governor one byte below clone+legacy: rejection must occur at
    // the legacy envelope admission, before builder construction.
    let limit = trace.source_clone_admission_bytes + trace.legacy_ir_envelope_bytes - 1;
    let mut finite_gov = ResourceGovernor::new(finite_working_config(limit));
    let mut finite_trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut finite_gov,
        &mut finite_trace,
    ));
    assert!(
        err.to_string().contains("legacy-dirty-ir-envelope"),
        "expected legacy-envelope rejection before builder, got: {err}"
    );
    assert_eq!(
        finite_trace.source_clone_admission_bytes,
        trace.source_clone_admission_bytes
    );
    assert_eq!(
        finite_trace.legacy_ir_envelope_bytes,
        trace.legacy_ir_envelope_bytes
    );
    assert_ledger_zero(&finite_gov);
}

#[test]
fn s2d_remediation_r2_cyclic_edges_edge_cap1_envelope_and_postbuild_error() {
    let mut budgets = OverlayBudgets::default();
    budgets.max_delta_nodes = 48;
    budgets.max_delta_edges = 1;
    let mut cross = BTreeMap::new();
    for i in 0..24usize {
        let mut text = String::new();
        for d in 1..=4 {
            text.push_str(&format!("import m{:02}\n", (i + d) % 24));
        }
        let target = (i + 1) % 24;
        text.push_str(&format!("def f{i}():\n return m{target:02}.f{target}()\n"));
        cross.insert(format!("m{i:02}.py"), text.into_bytes());
    }
    let mut changes = Vec::new();
    for (path, bytes) in &cross {
        changes.push(DirtyFileChange::Added {
            rel_path: path.clone(),
            new_bytes: bytes.clone(),
        });
    }
    let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();

    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
    ));
    assert_eq!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_edges",
            actual: 120,
            limit: 1,
        }
    );
    assert_ledger_zero(&gov);

    let s = dirty.aggregate_source_bytes() as u64;
    let old_input = s + 24 * 128;
    let same_model_actual = 1024 * 1024
        + 24 * old_input
        + 48 * (std::mem::size_of::<priornoesis_graph::IrNode>() as u64 + 160)
        + 120 * (std::mem::size_of::<priornoesis_graph::IrEdge>() as u64 + 160)
        + 24 * (std::mem::size_of::<priornoesis_graph::FileIrSummary>() as u64 + 256);
    assert!(
        trace.legacy_ir_envelope_bytes >= same_model_actual,
        "legacy envelope {} must cover same-model actual {}",
        trace.legacy_ir_envelope_bytes,
        same_model_actual
    );

    let limit = trace.source_clone_admission_bytes + trace.legacy_ir_envelope_bytes - 1;
    let mut finite_gov = ResourceGovernor::new(finite_working_config(limit));
    let mut finite_trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut finite_gov,
        &mut finite_trace,
    ));
    assert!(
        err.to_string().contains("legacy-dirty-ir-envelope"),
        "expected legacy-envelope rejection before builder, got: {err}"
    );
    assert_ledger_zero(&finite_gov);
}

fn remediation_owned_string_bytes(ir: &priornoesis_graph::GraphIr) -> u64 {
    use priornoesis_graph::UnresolvedRefReason;
    let mut total = 0u64;
    let mut add = |s: &str| total += s.len() as u64;
    for (key, f) in &ir.files {
        add(key);
        add(&f.rel_path);
        add(&f.module_name);
        add(&f.content_blake3);
        add(&f.body_fp);
        add(&f.resolution_fp);
        add(&f.capability.language);
        add(&f.capability.parse_status);
        add(&f.capability.symbol_resolution);
        add(&f.capability.call_graph);
    }
    for (key, node) in &ir.nodes {
        add(key);
        let n = node.as_ref();
        add(&n.canonical_key);
        add(&n.file_path);
        add(&n.module_name);
        if let Some(s) = &n.container {
            add(s);
        }
        add(&n.name);
        add(&n.qualified_name);
        add(&n.kind);
        if let Some(s) = &n.ast_v2_fp {
            add(s);
        }
        add(&n.resolution_fp);
        if let Some(s) = &n.docstring {
            add(s);
        }
    }
    for edge in &ir.edges {
        let e = edge.as_ref();
        add(&e.src);
        add(&e.dst);
        add(&e.provenance.site_file);
        for ev in &e.provenance.evidence {
            add(ev);
        }
    }
    for u in &ir.unresolved_references {
        let u = u.as_ref();
        add(&u.file);
        if let Some(s) = &u.enclosing_symbol {
            add(s);
        }
        add(&u.raw_target);
        match &u.reason {
            UnresolvedRefReason::AmbiguousTarget { candidates }
            | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                for c in candidates {
                    add(c);
                }
            }
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => add(detail),
            _ => {}
        }
    }
    for (k, vals) in &ir.dependencies.forward_deps {
        add(k);
        for v in vals {
            add(v);
        }
    }
    for (k, vals) in &ir.dependencies.reverse_deps {
        add(k);
        for v in vals {
            add(v);
        }
    }
    for (k, vals) in &ir.dependencies.unresolved_module_waiters {
        add(k);
        for v in vals {
            add(v);
        }
    }
    total
}

#[test]
fn s2d_remediation_r2_longpath30_final_ir_floor_covered() {
    let mut budgets = OverlayBudgets::default();
    budgets.max_delta_nodes = 1;
    budgets.max_delta_edges = 1;
    let mut changes = Vec::new();
    let mut sources = BTreeMap::new();
    for i in 0..30 {
        let path = py_path_exact_len(6000 + i, &format!("cap{i}"));
        sources.insert(path.clone(), b"pass\n".to_vec());
        changes.push(DirtyFileChange::Added {
            rel_path: path,
            new_bytes: b"pass\n".to_vec(),
        });
    }
    let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();

    // Independent final-IR storage floor from the real builder output.
    let builder =
        priornoesis_graph::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
            &sources,
            &BTreeMap::new(),
        )
        .unwrap();
    let ir = builder.into_graph();
    let strings = remediation_owned_string_bytes(&ir);
    let floor = (ir.nodes.len() as u64)
        * (std::mem::size_of::<priornoesis_graph::IrNode>()
            + std::mem::size_of::<String>()
            + std::mem::size_of::<usize>()) as u64
        + (ir.edges.len() as u64)
            * (std::mem::size_of::<priornoesis_graph::IrEdge>() + std::mem::size_of::<usize>())
                as u64
        + (ir.files.len() as u64)
            * (std::mem::size_of::<priornoesis_graph::FileIrSummary>()
                + std::mem::size_of::<String>()) as u64
        + strings;
    assert_eq!(ir.nodes.len(), 30);
    assert_eq!(ir.files.len(), 30);

    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
    ));
    assert_eq!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            actual: 30,
            limit: 1,
        }
    );
    assert!(
        trace.legacy_ir_envelope_bytes >= floor,
        "legacy envelope {} must cover final-IR floor {}",
        trace.legacy_ir_envelope_bytes,
        floor
    );
    assert!(
        trace.source_clone_admission_bytes + trace.legacy_ir_envelope_bytes >= floor,
        "total pre-builder admission must cover final-IR floor {floor}"
    );
}

#[test]
fn s2d_remediation_r3_real_701_node_snapshot_succeeds_under_adequate_budget() {
    let budgets = OverlayBudgets::default();
    let source = dense_defs_source(700);
    let dirty = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "dense_r3.py".to_string(),
            new_bytes: source.clone(),
        }],
        &budgets,
    )
    .unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let mut frame_len = 0u64;
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
        |bytes| frame_len = bytes.len() as u64,
    )
    .unwrap();
    assert_eq!(view.node_count(), 701);
    assert_eq!(trace.serialization_frame_bytes, frame_len);
    let payload_len = frame_len - 128;
    let payload_capacity_bound = payload_len.next_power_of_two();
    // Predicted envelope covers payload capacity plus frame and view copies.
    assert!(
        trace.serialization_scratch_upper_bytes >= payload_capacity_bound + frame_len,
        "scratch {} must cover capacity bound {}",
        trace.serialization_scratch_upper_bytes,
        payload_capacity_bound + frame_len
    );
    assert!(
        trace.serialization_scratch_upper_bytes >= 2 * frame_len - 128,
        "scratch {} must cover actual payload+frame {}",
        trace.serialization_scratch_upper_bytes,
        2 * frame_len - 128
    );
    drop(view);
    assert_ledger_zero(&gov);

    // Independent archived-size accounting on the legacy snapshot for the
    // same source: archived contents (52-byte nodes) plus root/padding must
    // bound the actual payload, and the old native+4096 claim must not be
    // relied upon (it is exceeded by this fixture).
    use rkyv::Archive;
    let legacy_snap = compile_legacy_snapshot_independent(&dirty, &BTreeMap::new(), &budgets).unwrap();
    assert_eq!(legacy_snap.nodes.len(), 701);
    let archived_node_bytes =
        (legacy_snap.nodes.len() as u64) * (std::mem::size_of::<<priornoesis_graph::NodeRecord as Archive>::Archived>() as u64);
    assert_eq!(archived_node_bytes, 701 * 52);
    let native_node_bytes =
        (legacy_snap.nodes.len() as u64) * (std::mem::size_of::<priornoesis_graph::NodeRecord>() as u64);
    assert_eq!(native_node_bytes, 701 * 44);
    let (frame, _) = serialize_framed_snapshot(&legacy_snap).unwrap();
    assert_eq!(frame.len() as u64, frame_len);
    assert_eq!(frame.len() as u64 - 128, payload_len);
}

// ---------------------------------------------------------------------------
// S2D-REMEDIATION-02 regression controls (D-R1-1, D-R2-1, D-R3-1).
// Additive only; the remediation-01 controls above are preserved.
// ---------------------------------------------------------------------------

fn btree_block_formula_in_test(entries: u64, entry_size: u64) -> u64 {
    // Independent recomputation of the measured std B-tree block bound:
    // leaf = 16 + 11*entry, internal = leaf + 96, minimum fill 5.
    if entries == 0 {
        return 0;
    }
    let leaf = 16 + 11 * entry_size;
    let internal = leaf + 96;
    let mut leaves = if entries <= 11 { 1 } else { entries.div_ceil(5) };
    let mut total = leaves * leaf;
    while leaves > 1 {
        leaves = leaves.div_ceil(5);
        total += leaves * internal;
    }
    total
}

#[test]
fn s2d_remediation02_d_r1_tiny_clone_first_block_and_300byte_governor() {
    let budgets = OverlayBudgets::default();
    // Historical D-R1-1 shape: one-entry map, 1-byte content.
    let dirty = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "a.py".to_string(),
            new_bytes: vec![b'x'],
        }],
        &budgets,
    )
    .unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    drop(compile_with_trace_and_trace(&dirty, &BTreeMap::new(), &budgets, &mut gov, &mut trace).unwrap());
    // Exact block-formula expectation: content 1 + key 4 + shadowed 4
    // + one 544-byte map leaf + one 280-byte set leaf = 833.
    assert_eq!(trace.source_clone_admission_bytes, 833);
    assert!(trace.source_clone_admission_bytes >= 549, "must cover measured 549-byte clone");

    // The historical 300-byte governor must now reject at the clone boundary.
    let mut finite_gov = ResourceGovernor::new(finite_working_config(300));
    let mut finite_trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut finite_gov,
        &mut finite_trace,
    ));
    assert!(
        err.to_string().contains("dirty-source-clone"),
        "expected clone-boundary rejection at 300 bytes, got: {err}"
    );
    assert_eq!(finite_trace.source_clone_admission_bytes, 833);
    assert_ledger_zero(&finite_gov);

    // Multi-entry shape sweep: admission covers contents plus the full
    // measured container-block structure at every count, including the
    // split boundary at 12 entries and the 256-entry budget maximum.
    let mut sweep_budgets = OverlayBudgets::default();
    sweep_budgets.max_overlay_files = 256;
    sweep_budgets.max_dirty_ops = 512;
    for n in [1usize, 2, 4, 8, 11, 12, 32, 64, 256] {
        let mut changes = Vec::new();
        let mut key_bytes = 0u64;
        for i in 0..n {
            let key = format!("k{i:03}.py");
            key_bytes += key.len() as u64;
            changes.push(DirtyFileChange::Added {
                rel_path: key,
                new_bytes: vec![b'x'],
            });
        }
        let cs = DirtyChangeSet::from_changes(changes, &sweep_budgets).unwrap();
        let mut g = ResourceGovernor::new(unlimited_config());
        let mut t = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
        drop(compile_with_trace_and_trace(&cs, &BTreeMap::new(), &sweep_budgets, &mut g, &mut t).unwrap());
        let expected = (n as u64)
            + 2 * key_bytes
            + btree_block_formula_in_test(n as u64, 48)
            + btree_block_formula_in_test(n as u64, 24);
        assert_eq!(
            t.source_clone_admission_bytes, expected,
            "clone admission formula mismatch at n={n}"
        );
        // Lower bound independent of the formula constants: contents plus
        // at least one full first leaf block (544) for the cloned map.
        assert!(t.source_clone_admission_bytes >= key_bytes + n as u64 + 544);
        assert_ledger_zero(&g);
    }
}

#[test]
fn s2d_remediation02_d_r2_wildcard_product_envelope_and_rejection() {
    let mut budgets = OverlayBudgets::default();
    budgets.max_delta_edges = 1;
    let mut t_src = String::new();
    for i in 0..600 {
        t_src.push_str(&format!("def x{i}():pass\n"));
    }
    let mut w_src = String::new();
    for _ in 0..600 {
        w_src.push_str("from t import*\n");
    }
    let dirty = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Added {
                rel_path: "t.py".to_string(),
                new_bytes: t_src.into_bytes(),
            },
            DirtyFileChange::Added {
                rel_path: "w.py".to_string(),
                new_bytes: w_src.into_bytes(),
            },
        ],
        &budgets,
    )
    .unwrap();
    assert_eq!(dirty.aggregate_source_bytes(), 18490);

    // Adequately funded: exact post-build edge error, envelope covers the
    // actual edge records at the per-edge allowance and exceeds the
    // historical falsified admission (122,433,074 = clone + old envelope).
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
    ));
    assert_eq!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_edges",
            actual: 360600,
            limit: 1,
        }
    );
    assert_ledger_zero(&gov);
    let per_edge = std::mem::size_of::<priornoesis_graph::IrEdge>() as u64
        + std::mem::size_of::<usize>() as u64
        + 160;
    assert!(
        trace.legacy_ir_envelope_bytes >= 360600 * per_edge,
        "legacy envelope {} must cover actual edges at per-edge allowance {}",
        trace.legacy_ir_envelope_bytes,
        360600 * per_edge
    );
    assert!(
        trace.source_clone_admission_bytes + trace.legacy_ir_envelope_bytes > 122_433_074,
        "total admission must exceed the falsified historical limit"
    );

    // At the historical exact limit the compile must now reject at the
    // legacy envelope admission, before builder construction.
    let mut finite_gov = ResourceGovernor::new(finite_working_config(122_433_074));
    let mut finite_trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut finite_gov,
        &mut finite_trace,
    ));
    assert!(
        err.to_string().contains("legacy-dirty-ir-envelope"),
        "expected pre-construction legacy rejection at historical limit, got: {err}"
    );
    assert_ledger_zero(&finite_gov);

    // Node-before-edge precedence is preserved on the same fixture.
    let mut both_tiny = budgets;
    both_tiny.max_delta_nodes = 1;
    let mut gov2 = ResourceGovernor::new(unlimited_config());
    let mut trace2 = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty,
        &BTreeMap::new(),
        &both_tiny,
        &mut gov2,
        &mut trace2,
    ));
    assert_eq!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_nodes",
            actual: 602,
            limit: 1,
        }
    );

    // Scaled-down product shape (60 exports x 60 wildcard imports):
    // edges = 60 * 61 = 3660, error exact, envelope covers actual edges.
    let mut t_small = String::new();
    for i in 0..60 {
        t_small.push_str(&format!("def x{i}():pass\n"));
    }
    let w_small = "from t import*\n".repeat(60);
    let dirty_small = DirtyChangeSet::from_changes(
        vec![
            DirtyFileChange::Added {
                rel_path: "t.py".to_string(),
                new_bytes: t_small.into_bytes(),
            },
            DirtyFileChange::Added {
                rel_path: "w.py".to_string(),
                new_bytes: w_small.into_bytes(),
            },
        ],
        &budgets,
    )
    .unwrap();
    let mut gov3 = ResourceGovernor::new(unlimited_config());
    let mut trace3 = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let err = expect_compile_err(compile_with_trace_and_trace(
        &dirty_small,
        &BTreeMap::new(),
        &budgets,
        &mut gov3,
        &mut trace3,
    ));
    assert_eq!(
        err,
        DeltaViewError::BudgetExceeded {
            resource: "max_delta_edges",
            actual: 3660,
            limit: 1,
        }
    );
    assert!(trace3.legacy_ir_envelope_bytes >= 3660 * per_edge);
}

#[test]
fn s2d_remediation02_d_r3_tiny_snapshots_include_first_use_arena() {
    let budgets = OverlayBudgets::default();
    // The empty snapshot still allocates the first owned arena block.
    let empty = DirtyChangeSet::from_changes(Vec::new(), &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let mut frame_len = 0u64;
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
        &empty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
        |bytes| frame_len = bytes.len() as u64,
    )
    .unwrap();
    drop(view);
    assert_eq!(frame_len, 504);
    // Owned arena block for the empty snapshot is 64 bytes (request 0);
    // exact scratch envelope for the compiled empty snapshot is 1944
    // (capacity + realloc + 2*frame_upper + arena + validation terms).
    assert!(
        trace.serialization_scratch_upper_bytes >= 64 + 512 + 504,
        "empty scratch {} must cover owned arena+capacity+frame",
        trace.serialization_scratch_upper_bytes
    );
    assert_eq!(trace.serialization_scratch_upper_bytes, 1944);

    // One-function snapshot: historical scratch upper 3,206, arena adds 2,048.
    let one = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "one.py".to_string(),
            new_bytes: b"def f():\n    return 1\n".to_vec(),
        }],
        &budgets,
    )
    .unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let mut one_frame_len = 0u64;
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
        &one,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
        |bytes| one_frame_len = bytes.len() as u64,
    )
    .unwrap();
    assert_eq!(view.node_count(), 2);
    drop(view);
    // Owned arena: edges here are 0, so the arena block is 64 bytes.
    // Scratch must decompose into arena + payload capacity + frame +
    // view frame (the second frame term) with validation workspace held.
    let one_payload = one_frame_len - 128;
    assert!(
        trace.serialization_scratch_upper_bytes
            >= 64 + one_payload.next_power_of_two() + 2 * one_frame_len,
        "one-function scratch {} must cover arena+capacity+frame+view {}",
        trace.serialization_scratch_upper_bytes,
        64 + one_payload.next_power_of_two() + 2 * one_frame_len
    );
    assert_ledger_zero(&gov);
}

// ---------------------------------------------------------------------------
// S2D-REMEDIATION-03 regression controls (R2 usability, R3-C validation).
// ---------------------------------------------------------------------------

#[test]
fn s2d_remediation03_plain_python_admitted_under_default_budget() {
    // Practical usability criterion from REMEDIATION-03: a plain
    // non-wildcard Python file must not be rejected under the default
    // 128 MiB working-buffer governor solely due to envelope inflation.
    // 32 compact function definitions, zero wildcard stars, zero edges.
    let mut source = String::new();
    for i in 0..32 {
        source.push_str(&format!("def f{i}():\n    return {i}\n"));
    }
    assert!(!source.contains('*'));
    let budgets = OverlayBudgets::default();
    let dirty = DirtyChangeSet::from_changes(
        vec![DirtyFileChange::Added {
            rel_path: "plain.py".to_string(),
            new_bytes: source.into_bytes(),
        }],
        &budgets,
    )
    .unwrap();
    let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let view = compile_with_trace_and_trace(&dirty, &BTreeMap::new(), &budgets, &mut gov, &mut trace)
        .unwrap();
    assert_eq!(view.node_count(), 33);
    assert_eq!(view.edge_count(), 0);
    drop(view);
    assert!(
        trace.legacy_ir_envelope_bytes < 134_217_728,
        "plain-file legacy envelope {} must stay under the default 128 MiB budget",
        trace.legacy_ir_envelope_bytes
    );
    assert_ledger_zero(&gov);
}

#[test]
fn s2d_validation_workspace_covered_in_scratch_cyclic_edges() {
    // The same named cyclic fixture exercises 120 edges. Adjacency validation
    // now searches the checked lists in place. Both frame copies, module flags,
    // and retained metadata must remain covered through validation.
    let budgets = OverlayBudgets::default();
    let mut changes = Vec::new();
    for i in 0..24usize {
        let mut text = String::new();
        for d in 1..=4 {
            text.push_str(&format!("import m{:02}\n", (i + d) % 24));
        }
        let target = (i + 1) % 24;
        text.push_str(&format!("def f{i}():\n return m{target:02}.f{target}()\n"));
        changes.push(DirtyFileChange::Added {
            rel_path: format!("m{i:02}.py"),
            new_bytes: text.into_bytes(),
        });
    }
    let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
    let mut gov = ResourceGovernor::new(unlimited_config());
    let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
    let mut frame_len = 0u64;
    let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
        &dirty,
        &BTreeMap::new(),
        &budgets,
        &mut gov,
        &mut trace,
        |bytes| frame_len = bytes.len() as u64,
    )
    .unwrap();
    assert_eq!(view.edge_count(), 120);
    drop(view);
    assert!(trace.validation_held_transient_bytes >= 2 * frame_len + 24 + 24);
    assert!(trace.serialization_scratch_upper_bytes >= trace.validation_held_transient_bytes);
    assert_ledger_zero(&gov);
}

#[test]
fn s2d_validation_long_and_unicode_paths_preserve_frames_and_reservations() {
    for (path_bytes, unicode, calls) in [(250, false, false), (1500, false, false),
        (1500, false, true), (1500, true, false)]
    {
        let prefix = if unicode { "é".repeat((path_bytes - 4) / 2) }
            else { "x".repeat(path_bytes - 4) };
        let a = format!("{prefix}a.py");
        let b = format!("{prefix}b.py");
        assert_eq!(a.len(), path_bytes);
        let source = if calls { b"def f():\n    pass\ndef g():\n    f()\n    f()\n    f()\n".to_vec() }
            else { b"pass\n".to_vec() };
        let budgets = OverlayBudgets::default();
        let dirty = DirtyChangeSet::from_changes(vec![
            DirtyFileChange::Added { rel_path: a, new_bytes: source },
            DirtyFileChange::Added { rel_path: b, new_bytes: b"pass\n".to_vec() },
        ], &budgets).unwrap();
        let manifests = BTreeMap::new();
        let legacy = compile_legacy_bytes_independent(&dirty, &manifests, &budgets);
        let mut gov = ResourceGovernor::new(unlimited_config());
        let mut trace = priornoesis_graph::delta_view::DirtyOverlayResourceTrace::default();
        assert!(!legacy.len().next_multiple_of(16).is_power_of_two());
        VALIDATION_ALLOCATIONS.with(|state| state.set(Some(ValidationAllocations {
            frame_len: legacy.len().next_multiple_of(16), entered: false, live: 0, peak: 0,
        })));
        let mut allocations = None;
        let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_and_trace_for_test(
            &dirty, &manifests, &budgets, &mut gov, &mut trace,
            |bytes| {
                allocations = VALIDATION_ALLOCATIONS.with(Cell::take);
                assert_eq!(bytes, legacy);
            },
        ).unwrap();
        let allocations = allocations.unwrap();
        assert!(allocations.entered);
        assert_eq!(allocations.live, legacy.len().next_multiple_of(16) as isize + 24);
        let integrated_peak = legacy.len() as u64 + u64::try_from(allocations.peak).unwrap();
        assert_eq!(view.edge_count(), if calls { 3 } else { 0 });
        assert!(trace.validation_held_transient_bytes >= 2 * legacy.len() as u64 + 26);
        assert!(trace.validation_held_transient_bytes >= integrated_peak);
        assert_eq!(gov.ledger_snapshot().persistent_graph_bytes, legacy.len().next_multiple_of(16) as u64 + 24);
        println!("validation path_bytes={path_bytes} unicode={unicode} calls={calls} frame={} held={} retained={} requested_interval_peak={integrated_peak}",
            legacy.len(), trace.validation_held_transient_bytes, trace.retained_view_bytes);
        drop(view);
        assert_ledger_zero(&gov);
    }
}

#[test]
fn s2d_validation_dense_adjacency_symmetry_and_precedence() {
    use priornoesis_graph::csr::SnapshotValidationError;

    let budgets = OverlayBudgets::default();
    let dirty = DirtyChangeSet::from_changes(vec![DirtyFileChange::Added {
        rel_path: "calls.py".to_string(),
        new_bytes: b"def f():\n    pass\ndef g():\n    f()\n".to_vec(),
    }], &budgets).unwrap();
    let mut snapshot = compile_legacy_snapshot_independent(&dirty, &BTreeMap::new(), &budgets).unwrap();
    assert_eq!(snapshot.out_edges.len(), 1);
    let outgoing = snapshot.out_edges[0];
    let incoming = snapshot.in_edges[0];
    let source = incoming.target_node as usize;
    let destination = outgoing.target_node as usize;
    for count in [12, 260, 2525, 133030, 251000] {
        snapshot.out_edges = (0..count).map(|source_line| {
            priornoesis_graph::csr::CompactEdge { source_line, ..outgoing }
        }).collect();
        snapshot.in_edges = (0..count).map(|source_line| {
            priornoesis_graph::csr::CompactEdge { source_line, ..incoming }
        }).collect();
        for (index, offset) in snapshot.out_offsets.iter_mut().enumerate() {
            *offset = if index <= source { 0 } else { count };
        }
        for (index, offset) in snapshot.in_offsets.iter_mut().enumerate() {
            *offset = if index <= destination { 0 } else { count };
        }
        let (bytes, _) = serialize_framed_snapshot(&snapshot).unwrap();
        let view = priornoesis_graph::OwnedCsrView::from_bytes(&bytes).unwrap();
        assert_eq!(view.edge_count(), count as usize);
        println!("validation dense edges={count} aligned_frame={}", bytes.len());
    }

    snapshot.out_edges.last_mut().unwrap().source_line += 1;
    let (bytes, _) = serialize_framed_snapshot(&snapshot).unwrap();
    assert!(matches!(priornoesis_graph::OwnedCsrView::from_bytes(&bytes),
        Err(SnapshotValidationError::EdgeMultisetMismatch)));

    snapshot.in_edges[1] = snapshot.in_edges[0];
    let (bytes, _) = serialize_framed_snapshot(&snapshot).unwrap();
    assert_eq!(priornoesis_graph::OwnedCsrView::from_bytes(&bytes).err(),
        Some(SnapshotValidationError::InvalidEdge {
            array: "in_edges", index: 1, reason: "unsorted or duplicate edge 5-tuple".to_owned(),
        }));
}

#[test]
fn s2d_validation_synchronized_views_hold_distinct_reservations() {
    use std::sync::{Barrier, atomic::{AtomicU64, Ordering}};

    let budgets = OverlayBudgets::default();
    let manifests = BTreeMap::new();
    let gov = ResourceGovernor::new(unlimited_config());
    let ready = Barrier::new(2);
    let observed = [AtomicU64::new(0), AtomicU64::new(0)];
    std::thread::scope(|scope| {
        for (size, changes) in [small_python(), dense_index()].into_iter().enumerate() {
            let mut thread_gov = gov.clone();
            let manifests = &manifests;
            let ready = &ready;
            let observed = &observed;
            scope.spawn(move || {
                let dirty = DirtyChangeSet::from_changes(changes, &budgets).unwrap();
                let legacy = compile_legacy_bytes_independent(&dirty, manifests, &budgets);
                let view = priornoesis_graph::delta_view::compile_dirty_overlay_with_frame_observer_for_test(
                    &dirty, manifests, &budgets, &mut thread_gov,
                    |bytes| assert_eq!(bytes, legacy),
                ).unwrap();
                observed[size].store(view.retained_reservation_bytes_for_test(), Ordering::Relaxed);
                ready.wait();
                let held = thread_gov.ledger_snapshot();
                let retained = observed.iter().map(|value| value.load(Ordering::Relaxed)).sum::<u64>();
                assert_eq!(held.persistent_graph_bytes, retained);
                assert_eq!(held.transient_working_bytes, 0);
                ready.wait();
                drop(view);
            });
        }
    });
    assert_ledger_zero(&gov);
}
