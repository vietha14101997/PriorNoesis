use priornoesis_graph::compact_ir::CompactGraphStore;
use priornoesis_graph::ir::GraphIr;
use priornoesis_graph::resource::{ResourceBudgetConfig, ResourceGovernor};
use priornoesis_graph::{
    CsrHeaderMetadata, compile_compact_store_to_csr_with_handoff,
    compile_graph_ir_to_csr_with_communities,
};
use std::collections::BTreeMap;

fn governor() -> ResourceGovernor {
    ResourceGovernor::new(ResourceBudgetConfig::default())
}

fn meta() -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id: 7,
        git_oid_len: 0,
        git_head_oid: [0; 32],
        dirty_sig: [0; 16],
        built_at_unix: 1_700_000_000,
    }
}

fn python_fixture() -> GraphIr {
    let sources = BTreeMap::from([
        (
            "pkg/a.py".to_string(),
            b"import pkg.b\nimport definitely_missing_module_xyz\ndef caller():\n    return pkg.b.callee()\n".to_vec(),
        ),
        (
            "pkg/b.py".to_string(),
            b"def callee():\n    return 1\n".to_vec(),
        ),
    ]);
    priornoesis_graph::PythonGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

#[test]
fn s2c_direct_compact_matches_legacy_python_fixture() {
    let ir = python_fixture();
    let legacy_ca = priornoesis_graph::leiden::detect_communities(
        &ir,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let legacy = compile_graph_ir_to_csr_with_communities(&ir, meta(), Some(&legacy_ca)).unwrap();

    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let compact_ca = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap();
    let handoff = proj.into_handoff(&store);
    let direct =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &compact_ca, &handoff, &mut gov)
            .unwrap();

    assert_eq!(direct.snapshot(), &legacy);
}

fn mixed_workspace_fixture() -> GraphIr {
    let sources = BTreeMap::from([
        (
            "py/a.py".to_string(),
            b"def py_fn():\n    return 1\n".to_vec(),
        ),
        (
            "ts/a.ts".to_string(),
            b"export function tsFn(): number { return 1; }\n".to_vec(),
        ),
        (
            "js/a.js".to_string(),
            b"export function jsFn() { return 1; }\n".to_vec(),
        ),
        (
            "rust/lib.rs".to_string(),
            b"pub fn rust_fn() -> i32 { 1 }\n".to_vec(),
        ),
        (
            "go/main.go".to_string(),
            b"package main\nfunc GoFn() int { return 1 }\n".to_vec(),
        ),
        (
            "java/p/A.java".to_string(),
            b"package p;\npublic class A { public int a() { return 1; } }\n".to_vec(),
        ),
        (
            "cs/A.cs".to_string(),
            b"public class A { public int X() { return 1; } }\n".to_vec(),
        ),
        (
            "sh/a.sh".to_string(),
            b"#!/bin/bash\nsh_fn() { return 0; }\n".to_vec(),
        ),
        (
            "c/a.c".to_string(),
            b"int c_fn(void) { return 1; }\n".to_vec(),
        ),
        (
            "cpp/a.cpp".to_string(),
            b"int cpp_fn() { return 1; }\n".to_vec(),
        ),
        (
            "kotlin/A.kt".to_string(),
            b"package p\nfun ktFn(): Int = 1\n".to_vec(),
        ),
        (
            "swift/a.swift".to_string(),
            b"func swiftFn() -> Int { return 1 }\n".to_vec(),
        ),
    ]);
    priornoesis_graph::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources,
        &BTreeMap::new(),
    )
    .unwrap()
    .into_graph()
}

#[cfg(feature = "lang-go")]
fn go_receiver_fixture() -> GraphIr {
    let sources = BTreeMap::from([
        (
            "go/p/a.go".to_string(),
            b"package p\ntype S struct{}\n".to_vec(),
        ),
        (
            "go/p/b.go".to_string(),
            b"package p\nfunc (s S) M() int { return 1 }\nfunc Calling() int { return S{}.M() }\n"
                .to_vec(),
        ),
        (
            "go/p/helper.go".to_string(),
            b"package p\nfunc helper() int { return 1 }\n".to_vec(),
        ),
        (
            "go/p/a_test.go".to_string(),
            b"package p\nimport \"testing\"\nfunc TestA(t *testing.T) {}\n".to_vec(),
        ),
        (
            "go/p/ext_test.go".to_string(),
            b"package p_test\nimport \"testing\"\nfunc TestExternal(t *testing.T) {}\n".to_vec(),
        ),
    ]);
    priornoesis_graph::GoGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

fn assert_direct_parity(ir: &GraphIr, label: &str) {
    let legacy_ca = priornoesis_graph::leiden::detect_communities(
        ir,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap_or_else(|e| panic!("{label}: legacy detect failed: {e}"));
    let legacy = compile_graph_ir_to_csr_with_communities(ir, meta(), Some(&legacy_ca))
        .unwrap_or_else(|e| panic!("{label}: legacy compile failed: {e}"));

    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov_cnv)
        .unwrap_or_else(|e| panic!("{label}: conversion failed: {e}"));
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov)
        .unwrap_or_else(|e| panic!("{label}: projection failed: {e}"));
    let compact_ca = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap_or_else(|e| panic!("{label}: compact detect failed: {e}"));
    let handoff = proj.into_handoff(&store);
    let direct =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &compact_ca, &handoff, &mut gov)
            .unwrap_or_else(|e| panic!("{label}: direct compile failed: {e}"));

    assert_eq!(direct.snapshot(), &legacy, "{label}: snapshot mismatch");
    let (legacy_bytes, _) = priornoesis_graph::serialize_framed_snapshot(&legacy).unwrap();
    let (direct_bytes, _) =
        priornoesis_graph::serialize_framed_snapshot(direct.snapshot()).unwrap();
    assert_eq!(
        direct_bytes, legacy_bytes,
        "{label}: framed bytes differ despite snapshot equality"
    );
    if !label.contains("prefix pathological") {
        priornoesis_graph::validate_framed_snapshot(&direct_bytes, None)
            .unwrap_or_else(|e| panic!("{label}: six-stage validation failed: {e}"));
    }
}

#[test]
fn s2c_direct_compact_matches_legacy_mixed_workspace() {
    let ir = mixed_workspace_fixture();
    assert_direct_parity(&ir, "mixed workspace");
}

#[cfg(feature = "lang-go")]
#[test]
fn s2c_direct_compact_matches_legacy_go_receiver() {
    let ir = go_receiver_fixture();
    assert_direct_parity(&ir, "go receiver");
}

fn summary(rel_path: &str, module_name: &str) -> priornoesis_graph::ir::FileIrSummary {
    priornoesis_graph::ir::FileIrSummary {
        rel_path: rel_path.into(),
        module_name: module_name.into(),
        content_blake3: "00".repeat(32),
        body_fp: "11".repeat(16),
        resolution_fp: "22".repeat(16),
        resolution_completeness: priornoesis_graph::ir::IrResolutionCompleteness::Complete,
        has_wildcard_import: false,
        parse_error_count: 0,
        capability: priornoesis_graph::FileCapability {
            language: "python".into(),
            analysis_tier: 1,
            parse_status: "ok".into(),
            symbol_resolution: "ast_v2_local".into(),
            call_graph: "python_ast_v2_cross_file".into(),
            unresolved_references: 0,
        },
    }
}

fn node(
    canonical_key: &str,
    file_path: &str,
    module_name: &str,
    name: &str,
    kind: &str,
    module: bool,
) -> priornoesis_graph::ir::IrNode {
    priornoesis_graph::ir::IrNode {
        canonical_key: canonical_key.into(),
        file_path: file_path.into(),
        module_name: module_name.into(),
        container: None,
        name: name.into(),
        qualified_name: name.into(),
        kind: kind.into(),
        start_line: 1,
        end_line: 1,
        identity_kind: if module {
            priornoesis_graph::ir::NodeIdentityKind::Module
        } else {
            priornoesis_graph::ir::NodeIdentityKind::Symbol
        },
        identity_stability: priornoesis_graph::ir::IrIdentityStability::DurableCanonical,
        has_parse_error: false,
        ast_v2_fp: Some("ab".repeat(32)),
        resolution_fp: "22".repeat(16),
        docstring: None,
    }
}

fn insert_module_and_symbol(ir: &mut GraphIr, path: &str, module_name: &str, symbol: &str) {
    ir.files.insert(path.into(), summary(path, module_name));
    let mk = format!("{path}::<module>#module");
    ir.nodes.insert(
        mk.clone(),
        std::sync::Arc::new(node(&mk, path, module_name, "<module>", "module", true)),
    );
    let sk = format!("{path}::{symbol}#function");
    ir.nodes.insert(
        sk.clone(),
        std::sync::Arc::new(node(&sk, path, module_name, symbol, "function", false)),
    );
}

fn edge(src: &str, dst: &str, path: &str, line: u32) -> priornoesis_graph::ir::IrEdge {
    priornoesis_graph::ir::IrEdge::new(
        src,
        dst,
        priornoesis_graph::RelationKind::Calls,
        priornoesis_graph::ir::EdgeProvenanceKind::LexicalDirectCall,
        path,
        line,
        vec![],
    )
}

#[test]
fn s2c_direct_compact_matches_empty_and_isolated_graphs() {
    let empty = GraphIr::default();
    assert_direct_parity(&empty, "empty");

    let mut isolated = GraphIr::default();
    isolated.files.insert("a.py".into(), summary("a.py", "a"));
    let mk = "a.py::<module>#module";
    isolated.nodes.insert(
        mk.into(),
        std::sync::Arc::new(node(mk, "a.py", "a", "<module>", "module", true)),
    );
    assert_direct_parity(&isolated, "isolated module");
}

#[test]
fn s2c_direct_compact_matches_utf8_prefix_duplicate_and_multi_edge_cases() {
    let mut ir = GraphIr::default();
    insert_module_and_symbol(&mut ir, "a.py", "a", "fé");
    insert_module_and_symbol(&mut ir, "a.py::b.py", "ab", "ζ");
    let a = "a.py::fé#function";
    let b = "a.py::b.py::ζ#function";
    // Same endpoints with differing lines plus an exact logical duplicate. CSR
    // parity requires legacy duplicate collapsing by endpoint/relation/confidence/line.
    let e1 = edge(a, b, "a.py", 7);
    ir.edges.insert(std::sync::Arc::new(e1.clone()));
    ir.edges.insert(std::sync::Arc::new(e1));
    ir.edges.insert(std::sync::Arc::new(edge(a, b, "a.py", 8)));
    ir.edges
        .insert(std::sync::Arc::new(edge(b, a, "a.py::b.py", 3)));
    assert_direct_parity(&ir, "utf8 prefix pathological duplicate edges");
}

fn compact_materials(
    ir: &GraphIr,
) -> (
    CompactGraphStore,
    priornoesis_graph::CompactCommunityAssignment,
    priornoesis_graph::CompactLeidenHandoff,
    ResourceGovernor,
) {
    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let assignment = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap();
    let handoff = proj.into_handoff(&store);
    (store, assignment, handoff, gov)
}

#[test]
fn s2c_direct_compact_permuted_physical_records_preserve_exact_output() {
    let ir = python_fixture();
    let legacy_ca = priornoesis_graph::leiden::detect_communities(
        &ir,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let legacy = compile_graph_ir_to_csr_with_communities(&ir, meta(), Some(&legacy_ca)).unwrap();

    let (mut store, assignment, handoff, mut gov) = compact_materials(&ir);
    let n = store.nodes.len();
    let new_pos_of_old: Vec<u32> = (0..n as u32).map(|i| n as u32 - 1 - i).collect();
    let old_nodes: Vec<_> = store.nodes.as_slice().to_vec();
    for (old_idx, rec) in old_nodes.iter().enumerate() {
        store.nodes.as_mut_slice()[new_pos_of_old[old_idx] as usize] = *rec;
    }
    for e in store.edges.as_mut_slice().iter_mut() {
        e.src = new_pos_of_old[e.src as usize];
        e.dst = new_pos_of_old[e.dst as usize];
    }
    for u in store.unresolved.as_mut_slice().iter_mut() {
        if u.enclosing_symbol_idx != u32::MAX {
            u.enclosing_symbol_idx = new_pos_of_old[u.enclosing_symbol_idx as usize];
        }
    }
    store.edges.as_mut_slice().reverse();
    store.unresolved.as_mut_slice().reverse();
    // The original handoff is generation-bound to the pre-permutation store and
    // must not be reusable. Regenerate projection, assignment, and handoff for
    // the logically identical permuted representation.
    drop(handoff);
    drop(assignment);
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let assignment = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap();
    let handoff = proj.into_handoff(&store);
    let direct =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    assert_eq!(
        direct.snapshot(),
        &legacy,
        "permuted physical compact records changed CSR output"
    );
}

#[test]
fn s2c_direct_compact_rejects_wrong_generation_after_store_mutation() {
    let ir = python_fixture();
    let (mut store, assignment, handoff, mut gov) = compact_materials(&ir);
    assert!(!store.edges.is_empty(), "fixture must have edges");
    store.edges.as_mut_slice()[0].site_line += 1;
    let err =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap_err();
    assert!(
        format!("{err}").contains("generation"),
        "wrong-generation handoff was not rejected generationally: {err}"
    );
}

#[test]
fn s2c_direct_compact_output_reservation_is_retained_and_released() {
    let ir = python_fixture();
    let (store, assignment, handoff, mut gov) = compact_materials(&ir);
    let before = gov.ledger_snapshot().managed_total_bytes;
    let compilation =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    let during = gov.ledger_snapshot().managed_total_bytes;
    assert!(
        during > before,
        "retained CSR output was not admission-accounted"
    );
    drop(compilation);
    assert_eq!(
        gov.ledger_snapshot().managed_total_bytes,
        before,
        "CSR output reservation leaked"
    );
}

#[test]
fn s2c_direct_compact_resource_admission_failure_is_fail_closed() {
    let ir = python_fixture();
    let (store, assignment, handoff, _) = compact_materials(&ir);
    let mut tiny = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: 1,
        ..ResourceBudgetConfig::default()
    });
    let err =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut tiny)
            .unwrap_err();
    let text = format!("{err}");
    assert!(
        text.contains("admission") || text.contains("managed allocation budget exceeded"),
        "expected resource admission failure, got {err}"
    );
}

#[test]
fn s2c_snapshot_comparator_detects_required_semantic_mutations() {
    let ir = python_fixture();
    let (store, assignment, handoff, mut gov) = compact_materials(&ir);
    let compilation =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    let baseline = compilation.snapshot().clone();
    let mut detected = 0usize;
    let mut check =
        |label: &str, mutate: &mut dyn FnMut(&mut priornoesis_graph::CsrGraphSnapshot)| {
            let mut changed = baseline.clone();
            mutate(&mut changed);
            assert_ne!(changed, baseline, "semantic mutation not detected: {label}");
            detected += 1;
        };
    check("canonical key arena byte", &mut |s| s.string_arena[0] ^= 1);
    check("node canonical reference", &mut |s| {
        s.nodes[0].canonical_key_off += 1
    });
    check("node ast fingerprint", &mut |s| s.nodes[0].ast_fp[0] ^= 1);
    check("forward adjacency edge", &mut |s| {
        s.out_edges[0].target_node += 1
    });
    check("reverse adjacency edge", &mut |s| {
        s.in_edges[0].target_node += 1
    });
    check("edge ordering offset", &mut |s| s.out_offsets[1] += 1);
    check("vocabulary identity", &mut |s| s.terms[0].0 += 1);
    check("posting identity", &mut |s| s.posting_file_ids[0] += 1);
    check("snapshot metadata", &mut |s| s.header.generation_id += 1);
    check("capability encoding", &mut |s| {
        s.file_capabilities[0].language += 1
    });
    assert_eq!(detected, 10);
}

#[test]
fn s2c_direct_compact_insufficient_budget_rejects_before_construction_allocation() {
    let ir = python_fixture();
    let (store, assignment, handoff, _) = compact_materials(&ir);
    let mut saw_preadmission_rejection = false;
    for shift in 0..=24 {
        let budget = 1u64 << shift;
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_managed_allocation_bytes: budget,
            ..ResourceBudgetConfig::default()
        });
        match compile_compact_store_to_csr_with_handoff(
            &store,
            meta(),
            &assignment,
            &handoff,
            &mut gov,
        ) {
            Err(err) => {
                let text = format!("{err}");
                if text.contains("before allocation") {
                    saw_preadmission_rejection = true;
                    assert_eq!(
                        gov.ledger_snapshot().managed_total_bytes,
                        0,
                        "pre-allocation rejection leaked managed reservations at budget {budget}: {err}"
                    );
                    break;
                }
            }
            Ok(_) => break,
        }
    }
    assert!(
        saw_preadmission_rejection,
        "no budget exhibited rejection at the pre-allocation admission boundary"
    );
}

#[test]
fn s2c_direct_compact_non_prefix_identity_rejection_matches_legacy() {
    let mut ir = GraphIr::default();
    insert_module_and_symbol(&mut ir, "n.py", "n", "local");
    let nk = "standalone#function";
    let mut n = node(nk, "n.py", "n", "standalone", "function", false);
    n.start_line = 3;
    n.end_line = 3;
    ir.nodes.insert(nk.into(), std::sync::Arc::new(n));
    ir.edges.insert(std::sync::Arc::new(edge(
        "n.py::local#function",
        nk,
        "n.py",
        3,
    )));

    let legacy_ca = priornoesis_graph::leiden::detect_communities(
        &ir,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let legacy_err =
        compile_graph_ir_to_csr_with_communities(&ir, meta(), Some(&legacy_ca)).unwrap_err();
    assert!(
        format!("{legacy_err}").contains("prefix"),
        "legacy did not reject non-prefix identity: {legacy_err}"
    );

    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let compact_ca = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap();
    let handoff = proj.into_handoff(&store);
    let direct_err =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &compact_ca, &handoff, &mut gov)
            .unwrap_err();
    assert!(
        format!("{direct_err}").contains("prefix"),
        "direct compact did not preserve non-prefix rejection: {direct_err}"
    );
}

#[test]
fn s2c_compact_lookup_missing_endpoint_is_not_aliased() {
    let mut ir = GraphIr::default();
    insert_module_and_symbol(&mut ir, "a.py", "a", "f");
    insert_module_and_symbol(&mut ir, "a.py::b.py", "ab", "g");
    ir.edges.insert(std::sync::Arc::new(edge(
        "a.py::f#function",
        "a.py::b.py::missing#function",
        "a.py",
        4,
    )));
    let mut gov = governor();
    let err = match CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov) {
        Ok(_) => panic!("missing endpoint was unexpectedly accepted"),
        Err(err) => err,
    };
    assert!(
        format!("{err}").contains("a.py::b.py::missing#function"),
        "missing endpoint was silently aliased or misreported: {err}"
    );
}

#[test]
fn s2c_direct_compact_variable_length_fields_preserve_exact_output() {
    let mut ir = GraphIr::default();
    insert_module_and_symbol(&mut ir, "vl/a.py", "vl.a", "short");
    let long_name = format!("camelCase{}Ωmega", "x".repeat(180));
    let key = format!("vl/a.py::{long_name}#function");
    let mut n = node(&key, "vl/a.py", "vl.a", &long_name, "function", false);
    n.container = Some("ContainerWithVeryLongCamelCaseName".into());
    n.docstring = Some(format!("{}é", "r".repeat(u16::MAX as usize + 17)));
    ir.nodes.insert(key.clone().into(), std::sync::Arc::new(n));
    assert_direct_parity(&ir, "variable length compact direct fields");
}

#[test]
fn s2c_direct_compact_streaming_file_matches_legacy_and_validates() {
    let ir = python_fixture();
    let legacy_ca = priornoesis_graph::leiden::detect_communities(
        &ir,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let legacy = compile_graph_ir_to_csr_with_communities(&ir, meta(), Some(&legacy_ca)).unwrap();
    let (store, assignment, handoff, mut gov) = compact_materials(&ir);
    let direct =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    let (legacy_mem, legacy_header) =
        priornoesis_graph::serialize_framed_snapshot(&legacy).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let legacy_path = dir.path().join("legacy.jevidx");
    let compact_path = dir.path().join("compact.jevidx");
    let mut legacy_file = std::fs::File::create(&legacy_path).unwrap();
    let legacy_stream_header =
        priornoesis_graph::serialize_framed_snapshot_to_seekable_writer_for_test(
            &legacy,
            &mut legacy_file,
        )
        .unwrap();
    drop(legacy_file);
    let mut compact_file = std::fs::File::create(&compact_path).unwrap();
    let compact_header = priornoesis_graph::serialize_framed_snapshot_to_seekable_writer_for_test(
        direct.snapshot(),
        &mut compact_file,
    )
    .unwrap();
    drop(compact_file);

    let legacy_stream = std::fs::read(&legacy_path).unwrap();
    let compact_stream = std::fs::read(&compact_path).unwrap();
    assert_eq!(legacy_stream_header, legacy_header);
    assert_eq!(compact_header, legacy_header);
    assert_eq!(legacy_stream, legacy_mem);
    assert_eq!(compact_stream, legacy_mem);
    let digest = blake3::hash(&compact_stream);
    assert_eq!(digest, blake3::hash(&legacy_stream));
    priornoesis_graph::validate_framed_snapshot(&compact_stream, None).unwrap();
    drop(direct);
    drop(assignment);
    drop(handoff);
    drop(store);
    assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
}

#[test]
fn s2c_streaming_validation_failure_and_temp_file_cleanup_are_deterministic() {
    let ir = python_fixture();
    let (store, assignment, handoff, mut gov) = compact_materials(&ir);
    let direct =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("corrupt.jevidx");
    {
        let mut file = std::fs::File::create(&path).unwrap();
        priornoesis_graph::serialize_framed_snapshot_to_seekable_writer_for_test(
            direct.snapshot(),
            &mut file,
        )
        .unwrap();
    }
    let mut bytes = std::fs::read(&path).unwrap();
    let pos = bytes.len() - 1;
    bytes[pos] ^= 1;
    assert!(priornoesis_graph::validate_framed_snapshot(&bytes, None).is_err());
    drop(bytes);
    std::fs::remove_file(&path).unwrap();
    assert!(!path.exists(), "temporary streamed file was not cleaned up");
    drop(direct);
    drop(assignment);
    drop(handoff);
    drop(store);
    assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
}

#[derive(Debug, Clone, Copy)]
enum TestStreamFault {
    InitialSeek,
    PayloadWrite,
    FinalSeek,
}

struct TestFaultySeekWriter {
    mode: TestStreamFault,
    pos: u64,
    seeks: usize,
}

impl std::io::Write for TestFaultySeekWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.pos >= 128 && matches!(self.mode, TestStreamFault::PayloadWrite) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "injected payload write failure",
            ));
        }
        self.pos += bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl std::io::Seek for TestFaultySeekWriter {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.seeks += 1;
        let next = match pos {
            std::io::SeekFrom::Start(n) => n,
            std::io::SeekFrom::Current(n) => self.pos.saturating_add_signed(n),
            std::io::SeekFrom::End(_) => return Err(std::io::Error::other("end unsupported")),
        };
        if self.seeks == 1 && matches!(self.mode, TestStreamFault::InitialSeek) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotSeekable,
                "injected initial seek failure",
            ));
        }
        if next == 0 && matches!(self.mode, TestStreamFault::FinalSeek) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotSeekable,
                "injected final seek failure",
            ));
        }
        self.pos = next;
        Ok(next)
    }
}

#[test]
fn s2c_compact_streaming_write_and_seek_faults_are_fail_closed() {
    let ir = python_fixture();
    let (store, assignment, handoff, mut gov) = compact_materials(&ir);
    let direct =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    for mode in [
        TestStreamFault::InitialSeek,
        TestStreamFault::PayloadWrite,
        TestStreamFault::FinalSeek,
    ] {
        let mut writer = TestFaultySeekWriter {
            mode,
            pos: 0,
            seeks: 0,
        };
        let err = priornoesis_graph::serialize_framed_snapshot_to_seekable_writer_for_test(
            direct.snapshot(),
            &mut writer,
        )
        .unwrap_err();
        assert!(
            format!("{err}").contains("streaming I/O failure"),
            "{mode:?}: streaming fault was not typed as I/O failure: {err}"
        );
    }
    drop(direct);
    drop(assignment);
    drop(handoff);
    drop(store);
    assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
}

#[test]
fn s2c_managed_disk_and_allocation_negative_controls_are_small() {
    let mut allocation_limited = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: 1,
        ..ResourceBudgetConfig::default()
    });
    assert!(
        allocation_limited
            .try_admit(
                priornoesis_graph::resource::CapacityClass::TransientWorking,
                "s2c-control",
                "managed-allocation",
                2,
            )
            .is_err()
    );
    let mut disk_limited = ResourceGovernor::new(ResourceBudgetConfig {
        max_disk_bytes: 1,
        ..ResourceBudgetConfig::default()
    });
    assert!(disk_limited.try_admit_disk("s2c-control", 2).is_err());
    assert_eq!(disk_limited.ledger_snapshot().disk_bytes, 0);
}

fn compact_compile_with_limits_result(
    ir: &GraphIr,
    limits: (u32, u64, u64, u64, u64),
) -> (Result<(), priornoesis_graph::CsrBuildError>, u64, u64) {
    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let ca = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap();
    let handoff = proj.into_handoff(&store);
    let before = gov.ledger_snapshot().managed_total_bytes;
    let result =
        priornoesis_graph::compile_compact_store_to_csr_with_handoff_and_index_limits_for_test(
            &store,
            meta(),
            &ca,
            &handoff,
            &mut gov,
            limits,
        )
        .map(|compilation| drop(compilation));
    let after = gov.ledger_snapshot().managed_total_bytes;
    (result, before, after)
}

fn legacy_compile_with_limits_result(
    ir: &GraphIr,
    limits: (u32, u64, u64, u64, u64),
) -> Result<(), priornoesis_graph::CsrBuildError> {
    let ca = priornoesis_graph::leiden::detect_communities(
        ir,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    priornoesis_graph::compile_graph_ir_to_csr_with_communities_and_index_limits_for_test(
        ir,
        meta(),
        Some(&ca),
        limits,
    )
    .map(drop)
}

fn tiny_index_fixture(files: &[(&str, &str)]) -> GraphIr {
    let mut ir = GraphIr::default();
    for (path, symbol) in files {
        insert_module_and_symbol(&mut ir, path, path.trim_end_matches(".py"), symbol);
    }
    ir
}

#[test]
fn s2c_index_limit_differential_exact_error_parity() {
    let one = tiny_index_fixture(&[("z.py", "aa")]);
    let multi = tiny_index_fixture(&[("z.py", "aa"), ("y.py", "bb")]);
    let unlimited = (u32::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX);
    let cases: Vec<(&str, &GraphIr, (u32, u64, u64, u64, u64))> = vec![
        (
            "single exact boundary acceptance",
            &one,
            (2, 2, 2, 2, u64::MAX),
        ),
        (
            "single doc one over",
            &one,
            (1, u64::MAX, u64::MAX, u64::MAX, u64::MAX),
        ),
        (
            "single total one over",
            &one,
            (u32::MAX, 1, u64::MAX, u64::MAX, u64::MAX),
        ),
        (
            "single vocab one over",
            &one,
            (u32::MAX, u64::MAX, 1, u64::MAX, u64::MAX),
        ),
        (
            "single postings one over",
            &one,
            (u32::MAX, u64::MAX, u64::MAX, 1, u64::MAX),
        ),
        (
            "multi exact boundary acceptance",
            &multi,
            (2, 4, 4, 4, u64::MAX),
        ),
        (
            "multi total one over",
            &multi,
            (u32::MAX, 3, u64::MAX, u64::MAX, u64::MAX),
        ),
        (
            "multi vocab one over",
            &multi,
            (u32::MAX, u64::MAX, 3, u64::MAX, u64::MAX),
        ),
        (
            "multi postings one over",
            &multi,
            (u32::MAX, u64::MAX, u64::MAX, 3, u64::MAX),
        ),
        (
            "competing doc token beats vocabulary",
            &one,
            (1, u64::MAX, 0, 0, u64::MAX),
        ),
        (
            "competing total token beats postings",
            &one,
            (u32::MAX, 1, 0, 0, u64::MAX),
        ),
    ];
    for (label, ir, limits) in cases {
        let legacy = legacy_compile_with_limits_result(ir, limits);
        let (compact, before, after) = compact_compile_with_limits_result(ir, limits);
        assert_eq!(
            compact, legacy,
            "{label}: exact error/status payload mismatch for limits {limits:?}"
        );
        assert_eq!(
            before, after,
            "{label}: compact managed reservation leaked after result"
        );
    }
    assert_eq!(legacy_compile_with_limits_result(&one, unlimited), Ok(()));
    let (compact, before, after) = compact_compile_with_limits_result(&one, unlimited);
    assert_eq!(compact, Ok(()));
    assert_eq!(before, after);

    for byte_limit in [0u64, 1, 64, 256, 1024, 4096] {
        let limits = (u32::MAX, u64::MAX, u64::MAX, u64::MAX, byte_limit);
        let legacy = legacy_compile_with_limits_result(&multi, limits);
        let (compact, before, after) = compact_compile_with_limits_result(&multi, limits);
        assert_eq!(
            compact, legacy,
            "index-build-byte limit {byte_limit}: exact error/status mismatch"
        );
        assert_eq!(
            before, after,
            "index-build-byte limit {byte_limit}: cleanup mismatch"
        );
    }
}

#[test]
fn s2c_index_limit_cross_document_error_precedence_matrix_matches_legacy() {
    let cross = tiny_index_fixture(&[("z.py", "aa"), ("y.py", "aa")]);
    for max_doc in [1u32, 2, u32::MAX] {
        for max_total in [1u64, 2, 4, u64::MAX] {
            for max_vocab in [0u64, 1, 2, u64::MAX] {
                for max_postings in [0u64, 1, 2, 4, u64::MAX] {
                    let limits = (max_doc, max_total, max_vocab, max_postings, u64::MAX);
                    let legacy = legacy_compile_with_limits_result(&cross, limits);
                    let (compact, before, after) =
                        compact_compile_with_limits_result(&cross, limits);
                    assert_eq!(
                        compact, legacy,
                        "cross-document exact precedence mismatch for limits {limits:?}"
                    );
                    assert_eq!(
                        before, after,
                        "cross-document cleanup mismatch for limits {limits:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn s2c_index_limit_repeated_posting_growth_matrix_matches_legacy() {
    let specs: Vec<(String, &str)> = (0..10u8)
        .map(|i| ((b'a' + i) as char, "aa"))
        .map(|(dir, sym)| (format!("{dir}/z.py"), sym))
        .collect();
    let refs: Vec<(&str, &str)> = specs.iter().map(|(p, s)| (p.as_str(), *s)).collect();
    let repeated = tiny_index_fixture(&refs);
    for byte_limit in [0u64, 1, 128, 256, 384, 512, 768, 1024, 2048, 4096, u64::MAX] {
        for max_vocab in [0u64, 1, 2, u64::MAX] {
            for max_postings in [1u64, 4, 5, 9, 20, u64::MAX] {
                let limits = (u32::MAX, u64::MAX, max_vocab, max_postings, byte_limit);
                let legacy = legacy_compile_with_limits_result(&repeated, limits);
                let (compact, before, after) =
                    compact_compile_with_limits_result(&repeated, limits);
                assert_eq!(
                    compact, legacy,
                    "repeated posting growth exact mismatch for limits {limits:?}"
                );
                assert_eq!(
                    before, after,
                    "repeated posting growth cleanup mismatch for limits {limits:?}"
                );
            }
        }
    }
}

#[test]
fn s2c_index_limit_simultaneous_token_vocab_and_byte_precedence_matches_legacy() {
    let one = tiny_index_fixture(&[("z.py", "aa")]);
    for byte_limit in [0u64, 1, 256, u64::MAX] {
        for limits in [
            (1u32, 1, 0, 0, byte_limit),
            (1u32, u64::MAX, 0, 0, byte_limit),
            (u32::MAX, 1, 0, 0, byte_limit),
            (u32::MAX, u64::MAX, 0, 0, byte_limit),
        ] {
            let legacy = legacy_compile_with_limits_result(&one, limits);
            let (compact, before, after) = compact_compile_with_limits_result(&one, limits);
            assert_eq!(
                compact, legacy,
                "simultaneous limit precedence mismatch for limits {limits:?}"
            );
            assert_eq!(
                before, after,
                "simultaneous limit cleanup mismatch for limits {limits:?}"
            );
        }
    }
}

fn compile_with_limits(ir: &GraphIr, limits: (u32, u64, u64, u64, u64)) -> Result<String, String> {
    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let ca = priornoesis_graph::detect_communities_compact_with_projection(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
        &proj,
    )
    .unwrap();
    let handoff = proj.into_handoff(&store);
    match priornoesis_graph::compile_compact_store_to_csr_with_handoff_and_index_limits_for_test(
        &store,
        meta(),
        &ca,
        &handoff,
        &mut gov,
        limits,
    ) {
        Ok(_) => Ok("accepted".into()),
        Err(e) => Err(format!("{e}")),
    }
}

#[test]
fn s2c_inverted_index_limit_failures_are_fail_closed_and_clean() {
    let mut ir = GraphIr::default();
    insert_module_and_symbol(&mut ir, "idx/a.py", "idx.a", "tokenized_function_name");
    let unlimited = (u32::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX);
    assert_eq!(
        compile_with_limits(&ir, unlimited).as_deref(),
        Ok("accepted")
    );
    for (label, limits, resource) in [
        (
            "doc tokens",
            (1, u64::MAX, u64::MAX, u64::MAX, u64::MAX),
            "doc_tokens",
        ),
        (
            "total tokens",
            (u32::MAX, 1, u64::MAX, u64::MAX, u64::MAX),
            "total_tokens",
        ),
        (
            "vocabulary",
            (u32::MAX, u64::MAX, 0, u64::MAX, u64::MAX),
            "vocab",
        ),
        (
            "postings",
            (u32::MAX, u64::MAX, u64::MAX, 0, u64::MAX),
            "postings",
        ),
        (
            "index bytes",
            (u32::MAX, u64::MAX, u64::MAX, u64::MAX, 1),
            "index_build_bytes",
        ),
    ] {
        let err = compile_with_limits(&ir, limits).unwrap_err();
        assert!(
            err.contains(resource),
            "{label}: expected {resource} failure, got {err}"
        );
    }
}
