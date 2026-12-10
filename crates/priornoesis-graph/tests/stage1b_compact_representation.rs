use priornoesis_graph::compact_ir::{CompactGraphStore, NODE_FLAG_NON_PREFIX_KEY};
use priornoesis_graph::ir::GraphIr;
use priornoesis_graph::resource::{ResourceBudgetConfig, ResourceGovernor};
use priornoesis_graph::WorkspaceGraphBuilder;
use std::collections::BTreeMap;

fn governor() -> ResourceGovernor {
    ResourceGovernor::new(ResourceBudgetConfig::default())
}

fn assert_exact_roundtrip(ir: &GraphIr, label: &str) -> CompactGraphStore {
    let mut gov = governor();
    let compact = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov)
        .unwrap_or_else(|e| panic!("compact conversion failed for {label}: {e}"));
    let projected = compact
        .to_legacy_graph_ir_for_test()
        .unwrap_or_else(|e| panic!("compact projection failed for {label}: {e}"));
    assert_eq!(projected, *ir, "logical roundtrip mismatch for {label}");
    compact
}

fn assert_mutation_detected(
    ir: &GraphIr,
    label: &str,
    mutate: impl FnOnce(&mut CompactGraphStore, &mut ResourceGovernor),
) {
    let mut gov = governor();
    let mut compact = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov).unwrap();
    mutate(&mut compact, &mut gov);
    let detected = match compact.to_legacy_graph_ir_for_test() {
        Ok(projected) => projected != *ir,
        Err(_) => true,
    };
    assert!(detected, "mutation was not detected: {label}");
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

fn mixed_workspace_fixture() -> GraphIr {
    let sources = BTreeMap::from([
        ("py/a.py".to_string(), b"def py_fn():\n    return 1\n".to_vec()),
        ("ts/a.ts".to_string(), b"export function tsFn(): number { return 1; }\n".to_vec()),
        ("js/a.js".to_string(), b"export function jsFn() { return 1; }\n".to_vec()),
        ("rust/lib.rs".to_string(), b"pub fn rust_fn() -> i32 { 1 }\n".to_vec()),
        ("go/main.go".to_string(), b"package main\nfunc GoFn() int { return 1 }\n".to_vec()),
        ("java/p/A.java".to_string(), b"package p;\npublic class A { public int a() { return 1; } }\n".to_vec()),
        ("cs/A.cs".to_string(), b"public class A { public int X() { return 1; } }\n".to_vec()),
        ("sh/a.sh".to_string(), b"#!/bin/bash\nsh_fn() { return 0; }\n".to_vec()),
        ("c/a.c".to_string(), b"int c_fn(void) { return 1; }\n".to_vec()),
        ("cpp/a.cpp".to_string(), b"int cpp_fn() { return 1; }\n".to_vec()),
        ("kotlin/A.kt".to_string(), b"package p\nfun ktFn(): Int = 1\n".to_vec()),
        ("swift/a.swift".to_string(), b"func swiftFn() -> Int { return 1 }\n".to_vec()),
    ]);
    WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &BTreeMap::new())
        .unwrap()
        .into_graph()
}

#[test]
fn s1b_multi_language_production_roundtrip() {
    let ir = mixed_workspace_fixture();
    assert!(!ir.files.is_empty());
    assert!(!ir.nodes.is_empty());
    let languages: std::collections::BTreeSet<String> = ir.files.values().map(|f| f.capability.language.clone()).collect();
    for expected in ["python", "typescript", "javascript", "rust", "go", "java", "csharp", "bash", "c", "cpp", "kotlin", "swift"] {
        assert!(languages.iter().any(|l| l == expected), "missing production partition {expected}; got {languages:?}");
    }
    assert_exact_roundtrip(&ir, "mixed production workspace");
}

#[test]
fn s1b_python_dependency_fixture_positive_roundtrip() {
    let ir = python_fixture();
    assert!(!ir.edges.is_empty(), "fixture must contain edges");
    assert!(!ir.dependencies.forward_deps.is_empty(), "fixture must contain dependencies");
    assert_exact_roundtrip(&ir, "python dependency fixture");
}

#[test]
fn s1b_negative_controls_detect_required_mutations() {
    let ir = python_fixture();
    assert_exact_roundtrip(&ir, "negative-control base");
    assert!(!ir.edges.is_empty());
    assert!(ir.dependencies.forward_deps.values().any(|v| !v.is_empty()));
    assert!(ir.dependencies.reverse_deps.values().any(|v| !v.is_empty()));
    assert!(!ir.unresolved_references.is_empty());

    assert_mutation_detected(&ir, "canonical identity encoding", |c, _| {
        c.nodes.as_mut_slice()[0].flags ^= NODE_FLAG_NON_PREFIX_KEY;
    });
    assert_mutation_detected(&ir, "node metadata", |c, _| {
        c.nodes.as_mut_slice()[0].start_line += 1;
    });
    assert_mutation_detected(&ir, "fingerprint auxiliary field", |c, _| {
        let idx = c.nodes.as_slice().iter().position(|n| n.ast_fp.is_some()).expect("fixture node with fingerprint");
        c.nodes.as_mut_slice()[idx].ast_fp = None;
    });
    assert_mutation_detected(&ir, "edge endpoint", |c, _| {
        let e = &mut c.edges.as_mut_slice()[0];
        e.src = e.dst;
    });
    assert_mutation_detected(&ir, "edge confidence", |c, _| {
        c.edges.as_mut_slice()[0].meta_packed ^= 1 << 8;
    });
    assert_mutation_detected(&ir, "unresolved reason", |c, _| {
        c.unresolved.as_mut_slice()[0].reason_tag = (c.unresolved.as_slice()[0].reason_tag + 1) % 14;
    });
    assert_mutation_detected(&ir, "forward dependency membership", |c, _| {
        c.dependencies.fwd_targets.as_mut_slice()[0].0 ^= 1;
    });
    assert_mutation_detected(&ir, "reverse dependency", |c, _| {
        c.dependencies.rev_sources.as_mut_slice()[0].0 ^= 1;
    });
    if !c_waiter_probe(&ir) {
        panic!("python fixture must expose unresolved waiter state");
    }
    assert_mutation_detected(&ir, "unresolved waiter membership", |c, _| {
        c.dependencies.waiting_files.as_mut_slice()[0].0 ^= 1;
    });
    assert_mutation_detected(&ir, "missing node record", |c, _| {
        let len = c.nodes.len();
        c.nodes.truncate(len - 1);
    });
}

fn c_waiter_probe(ir: &GraphIr) -> bool {
    ir.dependencies.unresolved_module_waiters.values().any(|v| !v.is_empty())
}

#[test]
fn s1b_type_layout_and_budgeted_measurements_are_observable() {
    let ir = python_fixture();
    let mut gov = governor();
    let compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let snap = gov.ledger_snapshot();
    assert!(snap.managed_total_bytes > 0);
    assert!(snap.persistent_graph_bytes > 0);
    assert!(std::mem::size_of::<priornoesis_graph::compact_ir::CompactEdgeRec>() <= 32);
    assert!(compact.files.len() > 0);
    eprintln!("type_layout={}", CompactGraphStore::type_layout_report());
    eprintln!(
        "ledger managed={} persistent={} transient={} peak_managed={}",
        snap.managed_total_bytes,
        snap.persistent_graph_bytes,
        snap.transient_working_bytes,
        snap.peak_managed_total_bytes
    );
}

fn file_id(ir: &GraphIr, path: &str) -> priornoesis_graph::dep_store::CompactFileId {
    priornoesis_graph::dep_store::CompactFileId(
        ir.files.keys().position(|p| p == path).expect(path) as u32,
    )
}

fn collect_forward(
    store: &priornoesis_graph::dep_store::DependencyStore,
    fid: priornoesis_graph::dep_store::CompactFileId,
) -> Vec<u32> {
    let mut out = Vec::new();
    store.for_each_forward_dep_bounded(fid, usize::MAX, |d| {
        out.push(d.0);
        true
    });
    out
}


fn collect_reverse(
    store: &priornoesis_graph::dep_store::DependencyStore,
    fid: priornoesis_graph::dep_store::CompactFileId,
) -> Vec<u32> {
    let mut out = Vec::new();
    store.for_each_reverse_dep_bounded(fid, usize::MAX, |d| {
        out.push(d.0);
        true
    });
    out
}

fn production_reverse_set(ir: &GraphIr, path: &str) -> Vec<u32> {
    let mut out: Vec<u32> = ir
        .dependencies
        .reverse_deps
        .get(path)
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|p| file_id(ir, p).0)
        .collect();
    out.sort_unstable();
    out
}

fn production_dep_set(ir: &GraphIr, path: &str) -> Vec<u32> {
    let mut out: Vec<u32> = ir
        .dependencies
        .forward_deps
        .get(path)
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|p| file_id(ir, p).0)
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn s1b_java_group_matches_production_asymmetry_fixture() {
    let sources = BTreeMap::from([
        ("src/p/A.java".to_string(), b"package p;\npublic class A {}\n".to_vec()),
        ("src/p/B.java".to_string(), b"package p;\npublic class B {}\n".to_vec()),
        ("src/p/Empty.java".to_string(), b"package p;\n// no declared type: package marker\n".to_vec()),
    ]);
    let ir = priornoesis_graph::JavaGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
    let mut gov = governor();
    let mut interner = priornoesis_graph::arena::CompactInternIndex::new(&mut gov).unwrap();
    let root = interner.intern_str("src", &mut gov).unwrap();
    let pkg = interner.intern_str("p", &mut gov).unwrap();
    let a = file_id(&ir, "src/p/A.java");
    let b = file_id(&ir, "src/p/B.java");
    let empty = file_id(&ir, "src/p/Empty.java");
    let mut store = priornoesis_graph::dep_store::DependencyStore::new(ir.files.len() as u32, &mut gov).unwrap();
    store.install_java_group(root, pkg, &[a, b], &[empty]).unwrap();
    for (path, fid) in [("src/p/A.java", a), ("src/p/B.java", b), ("src/p/Empty.java", empty)] {
        assert_eq!(
            collect_forward(&store, fid),
            production_dep_set(&ir, path),
            "Java group forward mismatch for {path}; production forward={:?}",
            ir.dependencies.forward_deps.get(path)
        );
        assert_eq!(
            collect_reverse(&store, fid),
            production_reverse_set(&ir, path),
            "Java group reverse mismatch for {path}; production reverse={:?}",
            ir.dependencies.reverse_deps.get(path)
        );
    }
}

#[test]
fn s1b_go_group_matches_production_three_role_fixture() {
    let sources = BTreeMap::from([
        ("go/p/a.go".to_string(), b"package p\nfunc A() int { return 1 }\n".to_vec()),
        ("go/p/helper.go".to_string(), b"package p\nfunc helper() int { return 1 }\n".to_vec()),
        ("go/p/a_test.go".to_string(), b"package p\nimport \"testing\"\nfunc TestA(t *testing.T) {}\n".to_vec()),
        ("go/p/ext_test.go".to_string(), b"package p_test\nimport \"testing\"\nfunc TestExternal(t *testing.T) {}\n".to_vec()),
    ]);
    let ir = priornoesis_graph::GoGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
    let mut gov = governor();
    let mut interner = priornoesis_graph::arena::CompactInternIndex::new(&mut gov).unwrap();
    let dir = interner.intern_str("go/p", &mut gov).unwrap();
    let pkg = interner.intern_str("p", &mut gov).unwrap();
    let pkg_test = interner.intern_str("p_test", &mut gov).unwrap();
    let a = file_id(&ir, "go/p/a.go");
    let helper = file_id(&ir, "go/p/helper.go");
    let white = file_id(&ir, "go/p/a_test.go");
    let black = file_id(&ir, "go/p/ext_test.go");
    let mut store = priornoesis_graph::dep_store::DependencyStore::new(ir.files.len() as u32, &mut gov).unwrap();
    store.install_go_group(dir, pkg, &[a, helper], &[white], &[]).unwrap();
    store.install_go_group(dir, pkg_test, &[], &[], &[black]).unwrap();
    for (path, fid) in [
        ("go/p/a.go", a),
        ("go/p/helper.go", helper),
        ("go/p/a_test.go", white),
        ("go/p/ext_test.go", black),
    ] {
        assert_eq!(
            collect_forward(&store, fid),
            production_dep_set(&ir, path),
            "Go group forward mismatch for {path}; production forward={:?}",
            ir.dependencies.forward_deps.get(path)
        );
        assert_eq!(
            collect_reverse(&store, fid),
            production_reverse_set(&ir, path),
            "Go group reverse mismatch for {path}; production reverse={:?}",
            ir.dependencies.reverse_deps.get(path)
        );
    }
}

#[test]
fn s1b_compact_conversion_budget_rejection_releases_all_reservations() {
    let ir = python_fixture();
    let mut tight = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: 1024,
        ..ResourceBudgetConfig::default()
    });
    assert!(CompactGraphStore::from_legacy_graph_ir(&ir, &mut tight).is_err());
    let rejected = tight.ledger_snapshot();
    assert_eq!(rejected.managed_total_bytes, 0, "failed conversion leaked managed reservations: {rejected:?}");

    let mut enough = governor();
    let compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut enough).unwrap();
    std::hint::black_box(&compact);
    assert!(enough.ledger_snapshot().managed_total_bytes > 0);
}

fn generated_scaled_fixture(file_count: usize) -> GraphIr {
    use priornoesis_graph::ir::*;
    use priornoesis_graph::{EdgeProvenanceKind, FileCapability, RelationKind};
    use std::sync::Arc;
    let mut ir = GraphIr::default();
    for f in 0..file_count {
        let path = format!("gen/f{f:04}.py");
        ir.files.insert(path.clone(), FileIrSummary {
            rel_path: path.clone(),
            module_name: format!("gen.f{f:04}"),
            content_blake3: "00".repeat(32),
            body_fp: "11".repeat(16),
            resolution_fp: "22".repeat(16),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: FileCapability {
                language: "python".into(), analysis_tier: 1, parse_status: "ok".into(),
                symbol_resolution: "complete".into(), call_graph: "complete".into(), unresolved_references: 0,
            },
        });
        let mut keys = Vec::new();
        for n in 0..3 {
            let name = format!("fn_{f}_{n}");
            let key = format!("{path}::{name}#function");
            keys.push(key.clone());
            ir.nodes.insert(key.clone(), Arc::new(IrNode {
                canonical_key: key.clone(), file_path: path.clone(), module_name: format!("gen.f{f:04}"),
                container: None, name, qualified_name: format!("fn_{f}_{n}"), kind: "function".into(),
                start_line: n as u32 + 1, end_line: n as u32 + 2,
                identity_kind: NodeIdentityKind::Symbol, identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false, ast_v2_fp: Some("33".repeat(16)), resolution_fp: "22".repeat(16),
                docstring: if n == 0 { Some("generated documentation".into()) } else { None },
            }));
        }
        ir.edges.insert(Arc::new(IrEdge::new(
            keys[0].clone(), keys[1].clone(), RelationKind::Calls,
            EdgeProvenanceKind::LexicalDirectCall, path.clone(), 1, vec!["generated evidence".into()],
        )));
        if f + 1 < file_count {
            let next_path = format!("gen/f{:04}.py", f + 1);
            let next_key = format!("{next_path}::fn_{}_0#function", f + 1);
            ir.edges.insert(Arc::new(IrEdge::new(
                keys[0].clone(), next_key, RelationKind::Calls,
                EdgeProvenanceKind::LexicalDirectCall, path.clone(), 2, vec!["cross evidence".into()],
            )));
        }
        let group_start = f / 20 * 20;
        let group_end = (group_start + 20).min(file_count);
        for g in group_start..group_end {
            if g != f {
                ir.dependencies.forward_deps.entry(path.clone()).or_default().insert(format!("gen/f{g:04}.py"));
            }
        }
        ir.dependencies.forward_deps.entry(path.clone()).or_default();
    }
    ir.dependencies.rebuild_from_forward();
    ir
}


fn direct_compact_scaled_fixture(file_count: usize, gov: &mut ResourceGovernor, grouped: bool) -> CompactGraphStore {
    use priornoesis_graph::compact_ir::*;
    use priornoesis_graph::dep_store::CompactFileId;
    use priornoesis_graph::resource::CapacityClass;
    let mut interner = priornoesis_graph::arena::CompactInternIndex::new(gov).unwrap();
    let mut blobs = priornoesis_graph::arena::TextBlobArena::new(gov).unwrap();
    let mut files = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "files").unwrap();
    let file_aux = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "file-aux").unwrap();
    let mut nodes = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "nodes").unwrap();
    let mut edges = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "edges").unwrap();
    let mut edge_aux = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "edge-aux").unwrap();
    let mut edge_evidence = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "edge-evidence").unwrap();
    let unresolved = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "unresolved").unwrap();
    let unresolved_candidates = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "unresolved-candidates").unwrap();
    let go_ownership = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "go-ownership").unwrap();
    let mut kind_vocab = gov.budgeted_vec(CapacityClass::PersistentGraph, "measure", "kind-vocab").unwrap();
    let lang = interner.intern_str("python", gov).unwrap();
    let ok = interner.intern_str("ok", gov).unwrap();
    let complete = interner.intern_str("complete", gov).unwrap();
    let function_kind = interner.intern_str("function", gov).unwrap();
    kind_vocab.try_push(function_kind).unwrap();
    let ast = interner.intern_str(&"33".repeat(16), gov).unwrap();
    let resfp = interner.intern_str(&"22".repeat(16), gov).unwrap();
    let doc = blobs.append(b"generated documentation", gov).unwrap();
    let ev = blobs.append(b"generated evidence", gov).unwrap();
    for f in 0..file_count {
        let path = format!("gen/f{f:04}.py");
        let module = format!("gen.f{f:04}");
        files.try_push(FileCompactRec {
            path: interner.intern_str(&path, gov).unwrap(),
            module_name: interner.intern_str(&module, gov).unwrap(),
            content_blake3: [0; 32], body_fp: [0x11; 16], resolution_fp: [0x22; 16],
            completeness: 1, has_wildcard_import: 0, analysis_tier: 1, fingerprint_flags: 0,
            parse_error_count: 0, unresolved_references: 0,
            cap_language: lang, parse_status: ok, symbol_resolution: complete, call_graph: complete,
            node_range: (f as u32 * 3, f as u32 * 3 + 3), aux_index: u32::MAX,
        }).unwrap();
        for n in 0..3u32 {
            let name = format!("fn_{f}_{n}");
            nodes.try_push(CompactNodeRec {
                file_id: f as u32,
                key_suffix: interner.intern_str(&format!("{name}#function"), gov).unwrap(),
                name: interner.intern_str(&name, gov).unwrap(),
                container: None, qname_override: None, module_override: None,
                kind_id: 0, flags: 0, start_line: n + 1, end_line: n + 2,
                ast_fp: Some(ast), resolution_fp: resfp,
                docstring: if n == 0 { Some(doc) } else { None }, canonical_override: None,
            }).unwrap();
        }
        let src = f as u32 * 3;
        for (dst, line) in [(src + 1, 1)] {
            edge_evidence.try_push(ev).unwrap();
            edge_aux.try_push(EdgeAuxRec { start: edge_evidence.len() as u32 - 1, len: 1 }).unwrap();
            edges.try_push(CompactEdgeRec {
                src, dst, meta_packed: 0, site_file_id: f as u32, site_line: line,
                evidence_aux: edge_aux.len() as u32,
            }).unwrap();
        }
        if f + 1 < file_count {
            edge_evidence.try_push(ev).unwrap();
            edge_aux.try_push(EdgeAuxRec { start: edge_evidence.len() as u32 - 1, len: 1 }).unwrap();
            edges.try_push(CompactEdgeRec {
                src, dst: (f as u32 + 1) * 3, meta_packed: 0, site_file_id: f as u32, site_line: 2,
                evidence_aux: edge_aux.len() as u32,
            }).unwrap();
        }
    }
    let mut dependencies = priornoesis_graph::dep_store::DependencyStore::new(file_count as u32, gov).unwrap();
    let mut fwd = Vec::new();
    let mut rev = Vec::new();
    let mut empty = Vec::new();
    if grouped {
        let root = interner.intern_str("generated-root", gov).unwrap();
        let pkg = interner.intern_str("generated.pkg", gov).unwrap();
        for group_start in (0..file_count).step_by(20) {
            let group_end = (group_start + 20).min(file_count);
            let members: Vec<CompactFileId> = (group_start..group_end).map(|v| CompactFileId(v as u32)).collect();
            dependencies.install_java_group(root, pkg, &members, &[]).unwrap();
            if members.len() == 1 {
                empty.push(members[0]);
            }
        }
    } else {
        for f in 0..file_count {
            let group_start = f / 20 * 20;
            let group_end = (group_start + 20).min(file_count);
            for g in group_start..group_end {
                if g != f {
                    fwd.push((CompactFileId(f as u32), CompactFileId(g as u32)));
                    rev.push((CompactFileId(g as u32), CompactFileId(f as u32)));
                }
            }
            if group_end == group_start + 1 {
                empty.push(CompactFileId(f as u32));
            }
        }
        fwd.sort_unstable();
        rev.sort_unstable();
    }
    dependencies.replace_explicit(&fwd, &rev, &empty, &[]).unwrap();
    CompactGraphStore {
        interner, blobs, files, file_aux, nodes, edges, edge_aux, edge_evidence,
        unresolved, unresolved_candidates, go_ownership, kind_vocab, dependencies,
    }
}

fn measurement_child_if_requested() -> bool {
    let Ok(mode) = std::env::var("S1B_MEASURE_CHILD") else { return false };
    let files: usize = std::env::var("S1B_MEASURE_FILES").unwrap().parse().unwrap();
    let mut gov = governor();
    let baseline = gov.sample_process_memory("s1-measure-baseline").unwrap();
    match mode.as_str() {
        "legacy" => {
            let ir = generated_scaled_fixture(files);
            std::hint::black_box(&ir);
            let after = gov.sample_process_memory("s1-measure-legacy").unwrap();
            println!(
                "S1MEASURE mode=legacy files={files} rss_delta={} footprint_delta={} managed=0 peak_managed=0 nodes={} edges={}",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after.physical_footprint_bytes.saturating_sub(baseline.physical_footprint_bytes),
                ir.nodes.len(), ir.edges.len()
            );
        }
        "compact" => {
            let compact = direct_compact_scaled_fixture(files, &mut gov, false);
            std::hint::black_box(&compact);
            let after = gov.sample_process_memory("s1-measure-compact").unwrap();
            let snap = gov.ledger_snapshot();
            println!(
                "S1MEASURE mode=compact files={files} rss_delta={} footprint_delta={} managed={} peak_managed={} nodes={} edges={} conversion_peak_rss_delta=not-in-representation-mode",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after.physical_footprint_bytes.saturating_sub(baseline.physical_footprint_bytes),
                snap.managed_total_bytes,
                snap.peak_managed_total_bytes,
                compact.nodes.len(), compact.edges.len()
            );
        }
        "compact-group" => {
            let compact = direct_compact_scaled_fixture(files, &mut gov, true);
            std::hint::black_box(&compact);
            let after = gov.sample_process_memory("s1-measure-compact-group").unwrap();
            let snap = gov.ledger_snapshot();
            println!(
                "S1MEASURE mode=compact-group files={files} rss_delta={} footprint_delta={} managed={} peak_managed={} nodes={} edges={} conversion_peak_rss_delta=not-in-representation-mode",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after.physical_footprint_bytes.saturating_sub(baseline.physical_footprint_bytes),
                snap.managed_total_bytes,
                snap.peak_managed_total_bytes,
                compact.nodes.len(), compact.edges.len()
            );
        }
        "conversion" => {
            let ir = generated_scaled_fixture(files);
            let compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
            std::hint::black_box(&compact);
            let peak = gov.ledger_snapshot();
            drop(ir);
            let after = gov.sample_process_memory("s1-measure-conversion").unwrap();
            println!(
                "S1MEASURE mode=conversion files={files} rss_delta={} footprint_delta={} managed={} peak_managed={} nodes={} edges={} conversion_peak_rss_delta={}",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after.physical_footprint_bytes.saturating_sub(baseline.physical_footprint_bytes),
                gov.ledger_snapshot().managed_total_bytes,
                peak.peak_managed_total_bytes,
                compact.nodes.len(), compact.edges.len(),
                peak.peak_observed_resident_bytes.saturating_sub(baseline.resident_bytes)
            );
        }
        _ => panic!("unknown measurement mode"),
    }
    true
}

#[test]
fn s1b_scaled_representation_measurements_in_separate_processes() {
    if measurement_child_if_requested() { return; }
    let exe = std::env::current_exe().unwrap();
    for files in [50usize, 200, 800] {
        for mode in ["legacy", "compact", "compact-group", "conversion"] {
            let out = std::process::Command::new(&exe)
                .args(["--exact", "s1b_scaled_representation_measurements_in_separate_processes", "--nocapture"])
                .env("S1B_MEASURE_CHILD", mode)
                .env("S1B_MEASURE_FILES", files.to_string())
                .output()
                .unwrap();
            assert!(out.status.success(), "measurement child failed: {}", String::from_utf8_lossy(&out.stderr));
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.lines().find(|l| l.starts_with("S1MEASURE ")).expect(&text);
            eprintln!("{line}");
            assert!(line.contains("nodes="));
        }
    }
}

fn fixture_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent().unwrap()
        .parent().unwrap()
        .join("tests/golden_fixtures")
}

#[test]
fn s1b_golden_fixture_roundtrips_broaden_production_coverage() {
    let root = fixture_root();
    for rel in [
        "phase2b/java_core_overloads",
        "phase2b/java_imports_and_generics",
        "phase2b/java_multimodule_jpms",
    ] {
        let ir = priornoesis_graph::JavaGraphBuilder::build_full_from_dir(&root.join(rel)).unwrap().into_graph();
        assert_exact_roundtrip(&ir, rel);
    }
    for rel in [
        "phase2b/go_single_module",
        "phase2b/go_workspace_multi_mod",
        "phase2b/go_polyglot_tier1a",
    ] {
        let ir = priornoesis_graph::GoGraphBuilder::build_full_from_dir(&root.join(rel)).unwrap().into_graph();
        assert_exact_roundtrip(&ir, rel);
    }
    for rel in [
        "sample_repos/python_auth",
        "sample_repos/rust_core_p2a6",
        "sample_repos/ts_service",
        "phase2a5/js_app",
    ] {
        let ir = WorkspaceGraphBuilder::build_full_from_dir(&root.join(rel)).unwrap().into_graph();
        assert_exact_roundtrip(&ir, rel);
    }
}

#[test]
fn s1b_exceptional_encoding_roundtrip_preserves_noncanonical_values() {
    let mut ir = python_fixture();
    let first_path = ir.files.keys().next().unwrap().clone();
    let summary = ir.files.get_mut(&first_path).unwrap();
    summary.content_blake3 = "NOT-HEX-CONTENT".into();
    summary.body_fp = "body/not hex".into();
    summary.resolution_fp = "UPPERCASE_OR_INVALID".into();
    let first_key = ir.nodes.keys().next().unwrap().clone();
    let node = std::sync::Arc::make_mut(ir.nodes.get_mut(&first_key).unwrap());
    node.canonical_key = format!("exceptional-canonical::{first_key}");
    node.qualified_name = "not derivable <> qualified".into();
    node.module_name = "exceptional module".into();
    assert_exact_roundtrip(&ir, "exceptional noncanonical values");
}
