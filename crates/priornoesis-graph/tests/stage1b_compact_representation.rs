use priornoesis_graph::compact_ir::{
    CompactGraphStore, CompactIrError, CompactValidationError, NODE_FLAG_NON_PREFIX_KEY,
};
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
    let detected = compact.validate_test_invariants().is_err()
        || match compact.to_legacy_graph_ir_for_test() {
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

// Asserts every production partition, so it needs every language feature.
#[cfg(all(feature = "tier1a-langs", feature = "tier1b-langs", feature = "tier2-langs"))]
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
    assert_mutation_detected(&ir, "extra node record", |c, _| {
        let rec = c.nodes.as_slice()[0];
        c.nodes.try_push(rec).unwrap();
    });
    assert_mutation_detected(&ir, "extra edge record", |c, _| {
        let rec = c.edges.as_slice()[0];
        c.edges.try_push(rec).unwrap();
    });
    assert_mutation_detected(&ir, "extra dependency record", |c, _| {
        let mut fwd = Vec::new();
        for file in 0..c.dependencies.file_count as usize {
            let start = c.dependencies.fwd_offsets.as_slice()[file] as usize;
            let end = c.dependencies.fwd_offsets.as_slice()[file + 1] as usize;
            for target in &c.dependencies.fwd_targets.as_slice()[start..end] {
                fwd.push((priornoesis_graph::dep_store::CompactFileId(file as u32), *target));
            }
        }
        let added = (priornoesis_graph::dep_store::CompactFileId(1), priornoesis_graph::dep_store::CompactFileId(0));
        assert!(!fwd.contains(&added), "control requires reverse dependency to be absent");
        fwd.push(added);
        fwd.sort_unstable();
        let mut rev: Vec<_> = fwd.iter().map(|(src, dst)| (*dst, *src)).collect();
        rev.sort_unstable();
        c.dependencies.replace_explicit(&fwd, &rev, &[], &[]).unwrap();
    });
    assert_mutation_detected(&ir, "extra unresolved waiter", |c, gov| {
        let key = c.dependencies.waiter_keys.as_slice()[0];
        let file = c.dependencies.waiting_files.as_slice()[0];
        let extra_key = c.interner.intern_str("extra_missing_module", gov).unwrap();
        let rows = vec![(key, vec![file]), (extra_key, vec![file])];
        c.dependencies.replace_waiters(&rows).unwrap();
    });
    assert_mutation_detected(&ir, "duplicate compact node invariant", |c, _| {
        let rec = c.nodes.as_slice()[0];
        c.nodes.try_push(rec).unwrap();
        assert!(c.validate_test_invariants().is_err(), "duplicate compact node must not be masked by projection");
    });
    assert_mutation_detected(&ir, "duplicate compact edge invariant", |c, _| {
        let rec = c.edges.as_slice()[0];
        c.edges.try_push(rec).unwrap();
        assert!(c.validate_test_invariants().is_err(), "duplicate compact edge must not be masked by projection");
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

#[cfg(any(feature = "lang-java", feature = "lang-go"))]
fn file_id(ir: &GraphIr, path: &str) -> priornoesis_graph::dep_store::CompactFileId {
    priornoesis_graph::dep_store::CompactFileId(
        ir.files.keys().position(|p| p == path).expect(path) as u32,
    )
}

#[cfg(any(feature = "lang-java", feature = "lang-go"))]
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


#[cfg(any(feature = "lang-java", feature = "lang-go"))]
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

#[cfg(any(feature = "lang-java", feature = "lang-go"))]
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

#[cfg(any(feature = "lang-java", feature = "lang-go"))]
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

#[cfg(feature = "lang-java")]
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

#[cfg(feature = "lang-go")]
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

#[derive(Clone)]
struct LogicalNodeSpec {
    name: String,
    start_line: u32,
}
#[derive(Clone)]
struct LogicalFileSpec {
    path: String,
    module: String,
    nodes: Vec<LogicalNodeSpec>,
}
#[derive(Clone)]
struct LogicalEdgeSpec {
    src_file: usize,
    src_node: usize,
    dst_file: usize,
    dst_node: usize,
    site_line: u32,
    evidence: String,
}
struct LogicalWorkloadSpec {
    files: Vec<LogicalFileSpec>,
    edges: Vec<LogicalEdgeSpec>,
    dependency_groups: Vec<Vec<usize>>,
    logical_dependency_pairs: Vec<(usize, usize)>,
    extra_explicit_pairs: Vec<(usize, usize)>,
    group_model: String,
    go_roles: Vec<u8>,
    params: String,
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn go_role_distribution(index: usize, distribution: &str) -> u8 {
    match distribution {
        "nontest" => 1,
        "mixed" => [1u8, 2, 3][index % 3],
        "testheavy" => [2u8, 3][index % 2],
        "blackbox" => 3,
        _ => [1u8, 1, 2, 3][index % 4],
    }
}

fn logical_scaled_spec(file_count: usize) -> LogicalWorkloadSpec {
    let model = std::env::var("S1B_GROUP_MODEL").unwrap_or_else(|_| "java".into());
    let roles = std::env::var("S1B_GO_ROLE_DIST").unwrap_or_else(|_| "mixed".into());
    logical_scaled_spec_config(file_count, &model, &roles)
}

fn logical_scaled_spec_config(
    file_count: usize,
    group_model: &str,
    go_role_dist: &str,
) -> LogicalWorkloadSpec {
    let nodes_per_file = env_usize("S1B_NODES_PER_FILE", 3).max(1);
    let reference_density = env_usize("S1B_REFERENCE_DENSITY", 1).max(1);
    let key_pad_len = env_usize("S1B_KEY_PAD_LEN", 0);
    let java_package_size = env_usize("S1B_JAVA_PACKAGE_SIZE", 20).max(1);
    let explicit_density_divisor = env_usize("S1B_EXPLICIT_DENSITY_DIVISOR", 4);
    let pad = "k".repeat(key_pad_len);
    let mut files = Vec::new();
    let mut edges = Vec::new();
    for f in 0..file_count {
        let path = format!("gen/f{f:04}.py");
        let mut nodes = Vec::new();
        for n in 0..nodes_per_file {
            nodes.push(LogicalNodeSpec {
                name: format!("fn_{f}_{n}_{pad}"),
                start_line: n as u32 + 1,
            });
        }
        files.push(LogicalFileSpec {
            path,
            module: format!("gen.f{f:04}"),
            nodes,
        });
        for r in 0..reference_density.min(nodes_per_file.saturating_sub(1)) {
            edges.push(LogicalEdgeSpec {
                src_file: f,
                src_node: 0,
                dst_file: f,
                dst_node: r + 1,
                site_line: r as u32 + 1,
                evidence: format!("generated evidence {f} {r}"),
            });
        }
        if f + 1 < file_count {
            edges.push(LogicalEdgeSpec {
                src_file: f,
                src_node: 0,
                dst_file: f + 1,
                dst_node: 0,
                site_line: 2,
                evidence: format!("cross evidence {f}"),
            });
        }
    }
    let mut dependency_groups: Vec<Vec<usize>> = Vec::new();
    for start in (0..file_count).step_by(java_package_size) {
        dependency_groups.push((start..(start + java_package_size).min(file_count)).collect());
    }
    let go_roles: Vec<u8> = (0..file_count)
        .map(|i| go_role_distribution(i, go_role_dist))
        .collect();
    let mut logical_pairs = std::collections::BTreeSet::new();
    if group_model == "go" {
        for group in &dependency_groups {
            for f in group {
                for g in group {
                    if f == g {
                        continue;
                    }
                    let include = match go_roles[*f] {
                        1 => go_roles[*g] == 1,
                        2 => go_roles[*g] == 1 || go_roles[*g] == 2,
                        3 => go_roles[*g] == 3,
                        _ => false,
                    };
                    if include {
                        logical_pairs.insert((*f, *g));
                    }
                }
            }
        }
    } else {
        for group in &dependency_groups {
            for f in group {
                for g in group {
                    if f != g {
                        logical_pairs.insert((*f, *g));
                    }
                }
            }
        }
    }
    let mut extra_explicit_pairs = Vec::new();
    if explicit_density_divisor != 0 {
        for f in 0..file_count {
            let target = f + java_package_size;
            if f % explicit_density_divisor == 0 && target < file_count {
                extra_explicit_pairs.push((f, target));
                logical_pairs.insert((f, target));
            }
        }
    }
    extra_explicit_pairs.sort_unstable();
    extra_explicit_pairs.dedup();
    LogicalWorkloadSpec {
        files,
        edges,
        dependency_groups,
        logical_dependency_pairs: logical_pairs.into_iter().collect(),
        extra_explicit_pairs,
        group_model: group_model.to_string(),
        go_roles,
        params: format!(
            "files={file_count};nodes_per_file={nodes_per_file};reference_density={reference_density};key_pad_len={key_pad_len};java_package_size={java_package_size};group_model={group_model};go_role_dist={go_role_dist};explicit_density_divisor={explicit_density_divisor}"
        ),
    }
}

fn logical_node_key(spec: &LogicalWorkloadSpec, file: usize, node: usize) -> String {
    let f = &spec.files[file];
    format!("{}::{}#function", f.path, f.nodes[node].name)
}

fn generated_scaled_fixture(spec: &LogicalWorkloadSpec) -> GraphIr {
    use priornoesis_graph::ir::*;
    use priornoesis_graph::{EdgeProvenanceKind, FileCapability, RelationKind};
    use std::sync::Arc;
    let mut ir = GraphIr::default();
    for (f, file) in spec.files.iter().enumerate() {
        let path = file.path.clone();
        ir.files.insert(
            path.clone(),
            FileIrSummary {
                rel_path: path.clone(),
                module_name: file.module.clone(),
                content_blake3: "00".repeat(32),
                body_fp: "11".repeat(16),
                resolution_fp: "22".repeat(16),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: FileCapability {
                    language: "python".into(),
                    analysis_tier: 1,
                    parse_status: "ok".into(),
                    symbol_resolution: "complete".into(),
                    call_graph: "complete".into(),
                    unresolved_references: 0,
                },
            },
        );
        for (n, node) in file.nodes.iter().enumerate() {
            let key = logical_node_key(spec, f, n);
            ir.nodes.insert(
                key.clone(),
                Arc::new(IrNode {
                    canonical_key: key.clone(),
                    file_path: path.clone(),
                    module_name: file.module.clone(),
                    container: None,
                    name: node.name.clone(),
                    qualified_name: node.name.clone(),
                    kind: "function".into(),
                    start_line: node.start_line,
                    end_line: node.start_line + 1,
                    identity_kind: NodeIdentityKind::Symbol,
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: false,
                    ast_v2_fp: Some("33".repeat(16)),
                    resolution_fp: "22".repeat(16),
                    docstring: if n == 0 {
                        Some("generated documentation".into())
                    } else {
                        None
                    },
                }),
            );
        }
    }
    for edge in &spec.edges {
        ir.edges.insert(Arc::new(IrEdge::new(
            logical_node_key(spec, edge.src_file, edge.src_node),
            logical_node_key(spec, edge.dst_file, edge.dst_node),
            priornoesis_graph::RelationKind::Calls,
            priornoesis_graph::EdgeProvenanceKind::LexicalDirectCall,
            spec.files[edge.src_file].path.clone(),
            edge.site_line,
            vec![edge.evidence.clone()],
        )));
    }
    for (src, dst) in &spec.logical_dependency_pairs {
        ir.dependencies
            .forward_deps
            .entry(spec.files[*src].path.clone())
            .or_default()
            .insert(spec.files[*dst].path.clone());
    }
    for file in &spec.files {
        ir.dependencies
            .forward_deps
            .entry(file.path.clone())
            .or_default();
    }
    ir.dependencies.rebuild_from_forward();
    ir
}

fn direct_compact_scaled_fixture(
    spec: &LogicalWorkloadSpec,
    gov: &mut ResourceGovernor,
    grouped: bool,
) -> CompactGraphStore {
    use priornoesis_graph::compact_ir::*;
    use priornoesis_graph::dep_store::CompactFileId;
    use priornoesis_graph::resource::CapacityClass;
    let mut interner = priornoesis_graph::arena::CompactInternIndex::new(gov).unwrap();
    let mut blobs = priornoesis_graph::arena::TextBlobArena::new(gov).unwrap();
    let mut files = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "files")
        .unwrap();
    let file_aux = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "file-aux")
        .unwrap();
    let mut nodes = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "nodes")
        .unwrap();
    let mut edges = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "edges")
        .unwrap();
    let mut edge_aux = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "edge-aux")
        .unwrap();
    let mut edge_evidence = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "edge-evidence")
        .unwrap();
    let unresolved = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "unresolved")
        .unwrap();
    let unresolved_candidates = gov
        .budgeted_vec(
            CapacityClass::PersistentGraph,
            "measure",
            "unresolved-candidates",
        )
        .unwrap();
    let go_ownership = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "go-ownership")
        .unwrap();
    let mut kind_vocab = gov
        .budgeted_vec(CapacityClass::PersistentGraph, "measure", "kind-vocab")
        .unwrap();
    let lang = interner.intern_str("python", gov).unwrap();
    let ok = interner.intern_str("ok", gov).unwrap();
    let complete = interner.intern_str("complete", gov).unwrap();
    let function_kind = interner.intern_str("function", gov).unwrap();
    kind_vocab.try_push(function_kind).unwrap();
    let ast = interner.intern_str(&"33".repeat(16), gov).unwrap();
    let resfp = interner.intern_str(&"22".repeat(16), gov).unwrap();
    let doc = blobs.append(b"generated documentation", gov).unwrap();
    let file_count = spec.files.len();
    let nodes_per_file = spec.files.first().map(|f| f.nodes.len()).unwrap_or(0);
    for (f, file_spec) in spec.files.iter().enumerate() {
        let path = file_spec.path.clone();
        let module = file_spec.module.clone();
        files
            .try_push(FileCompactRec {
                path: interner.intern_str(&path, gov).unwrap(),
                module_name: interner.intern_str(&module, gov).unwrap(),
                content_blake3: [0; 32],
                body_fp: [0x11; 16],
                resolution_fp: [0x22; 16],
                completeness: 1,
                has_wildcard_import: 0,
                analysis_tier: 1,
                fingerprint_flags: 0,
                parse_error_count: 0,
                unresolved_references: 0,
                cap_language: lang,
                parse_status: ok,
                symbol_resolution: complete,
                call_graph: complete,
                node_range: (
                    f as u32 * nodes_per_file as u32,
                    (f as u32 + 1) * nodes_per_file as u32,
                ),
                aux_index: u32::MAX,
            })
            .unwrap();
        for (n, node_spec) in file_spec.nodes.iter().enumerate() {
            let n = n as u32;
            let name = node_spec.name.clone();
            nodes
                .try_push(CompactNodeRec {
                    file_id: f as u32,
                    key_suffix: interner
                        .intern_str(&format!("{name}#function"), gov)
                        .unwrap(),
                    name: interner.intern_str(&name, gov).unwrap(),
                    container: None,
                    qname_override: None,
                    module_override: None,
                    kind_id: 0,
                    flags: 0,
                    start_line: node_spec.start_line,
                    end_line: node_spec.start_line + 1,
                    ast_fp: Some(ast),
                    resolution_fp: resfp,
                    docstring: if n == 0 { Some(doc) } else { None },
                    canonical_override: None,
                })
                .unwrap();
        }
    }
    for edge in &spec.edges {
        let src = (edge.src_file * nodes_per_file + edge.src_node) as u32;
        let dst = (edge.dst_file * nodes_per_file + edge.dst_node) as u32;
        let ev_handle = blobs.append(edge.evidence.as_bytes(), gov).unwrap();
        edge_evidence.try_push(ev_handle).unwrap();
        edge_aux
            .try_push(EdgeAuxRec {
                start: edge_evidence.len() as u32 - 1,
                len: 1,
            })
            .unwrap();
        edges
            .try_push(CompactEdgeRec {
                src,
                dst,
                meta_packed: priornoesis_graph::compact_ir::pack_edge_meta(
                    priornoesis_graph::RelationKind::Calls,
                    priornoesis_graph::Confidence::Extracted,
                    priornoesis_graph::EdgeProvenanceKind::LexicalDirectCall,
                    true,
                ),
                site_file_id: edge.src_file as u32,
                site_line: edge.site_line,
                evidence_aux: edge_aux.len() as u32,
            })
            .unwrap();
    }
    let mut dependencies = priornoesis_graph::dep_store::DependencyStore::new_for_canonical_paths(
        spec.files.iter().map(|f| f.path.as_str()),
        gov,
    )
    .unwrap();
    let mut fwd = Vec::new();
    let mut rev = Vec::new();
    let mut empty = Vec::new();
    let mut has_outgoing = vec![false; file_count];
    for (src, _) in &spec.logical_dependency_pairs {
        has_outgoing[*src] = true;
    }
    for (idx, present) in has_outgoing.iter().enumerate() {
        if !present {
            empty.push(CompactFileId(idx as u32));
        }
    }
    if grouped {
        for (group_idx, group) in spec.dependency_groups.iter().enumerate() {
            let pkg = interner
                .intern_str(&format!("generated.pkg{group_idx}"), gov)
                .unwrap();
            if spec.group_model == "go" {
                let mut non_test = Vec::new();
                let mut white = Vec::new();
                let mut black = Vec::new();
                for file in group {
                    match spec.go_roles[*file] {
                        1 => non_test.push(CompactFileId(*file as u32)),
                        2 => white.push(CompactFileId(*file as u32)),
                        _ => black.push(CompactFileId(*file as u32)),
                    }
                }
                let dir = interner
                    .intern_str(&format!("generated-dir{group_idx}"), gov)
                    .unwrap();
                dependencies
                    .install_go_group(dir, pkg, &non_test, &white, &black)
                    .unwrap();
            } else {
                let root = interner.intern_str("generated-root", gov).unwrap();
                let members: Vec<CompactFileId> =
                    group.iter().map(|v| CompactFileId(*v as u32)).collect();
                dependencies
                    .install_java_group(root, pkg, &members, &[])
                    .unwrap();
            }
        }
        for (src, dst) in &spec.extra_explicit_pairs {
            fwd.push((CompactFileId(*src as u32), CompactFileId(*dst as u32)));
            rev.push((CompactFileId(*dst as u32), CompactFileId(*src as u32)));
        }
    } else {
        for (src, dst) in &spec.logical_dependency_pairs {
            fwd.push((CompactFileId(*src as u32), CompactFileId(*dst as u32)));
            rev.push((CompactFileId(*dst as u32), CompactFileId(*src as u32)));
        }
    }
    fwd.sort_unstable();
    fwd.dedup();
    rev.sort_unstable();
    rev.dedup();
    dependencies
        .replace_explicit(&fwd, &rev, &empty, &[])
        .unwrap();
    CompactGraphStore {
        interner,
        blobs,
        files,
        file_aux,
        nodes,
        edges,
        edge_aux,
        edge_evidence,
        unresolved,
        unresolved_candidates,
        go_ownership,
        kind_vocab,
        dependencies,
    }
}

fn spec_forward_pairs(spec: &LogicalWorkloadSpec, file: usize) -> Vec<u32> {
    spec.logical_dependency_pairs
        .iter()
        .filter(|(src, _)| *src == file)
        .map(|(_, dst)| *dst as u32)
        .collect()
}

fn spec_reverse_pairs(spec: &LogicalWorkloadSpec, file: usize) -> Vec<u32> {
    spec.logical_dependency_pairs
        .iter()
        .filter(|(_, dst)| *dst == file)
        .map(|(src, _)| *src as u32)
        .collect()
}

fn validate_compact_dependency_queries(
    spec: &LogicalWorkloadSpec,
    compact: &CompactGraphStore,
) -> String {
    let probes = (0..spec.files.len().min(4)).collect::<Vec<_>>();
    let mut summary = Vec::new();
    for file in probes {
        let fid = priornoesis_graph::dep_store::CompactFileId(file as u32);
        let mut fwd = Vec::new();
        compact
            .dependencies
            .for_each_forward_dep_bounded(fid, usize::MAX, |d| {
                fwd.push(d.0);
                true
            });
        let mut rev = Vec::new();
        compact
            .dependencies
            .for_each_reverse_dep_bounded(fid, usize::MAX, |d| {
                rev.push(d.0);
                true
            });
        assert_eq!(
            fwd,
            spec_forward_pairs(spec, file),
            "large workload forward cardinality/query mismatch at {file}"
        );
        assert_eq!(
            rev,
            spec_reverse_pairs(spec, file),
            "large workload reverse cardinality/query mismatch at {file}"
        );
        let mut bounded = 0usize;
        let yielded = compact
            .dependencies
            .for_each_forward_dep_bounded(fid, 2, |_| {
                bounded += 1;
                true
            });
        assert_eq!(yielded, fwd.len().min(2));
        assert_eq!(bounded, yielded);
        summary.push(format!("f{file}:fwd{},rev{}", fwd.len(), rev.len()));
    }
    summary.join(",")
}

fn cpu_time_micros() -> u64 {
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) != 0 {
            return 0;
        }
        (usage.ru_utime.tv_sec as u64 + usage.ru_stime.tv_sec as u64) * 1_000_000
            + (usage.ru_utime.tv_usec as u64 + usage.ru_stime.tv_usec as u64)
    }
}

#[test]
fn s1b_measurement_workload_small_exact_equivalence() {
    let spec = logical_scaled_spec(4);
    let legacy = generated_scaled_fixture(&spec);
    let mut gov_explicit = governor();
    let compact = direct_compact_scaled_fixture(&spec, &mut gov_explicit, false);
    assert_eq!(
        compact.to_legacy_graph_ir_for_test().unwrap(),
        legacy,
        "compact-explicit logical reconstruction mismatch"
    );
    let mut gov_group = governor();
    let grouped = direct_compact_scaled_fixture(&spec, &mut gov_group, true);
    assert_eq!(
        grouped.to_legacy_graph_ir_for_test().unwrap(),
        legacy,
        "compact-group logical reconstruction mismatch"
    );
    assert_eq!(compact.edges.len(), spec.edges.len());
    assert_eq!(
        compact.nodes.len(),
        spec.files.iter().map(|f| f.nodes.len()).sum::<usize>()
    );
}

#[test]
fn s1b_go_measurement_workload_exact_equivalence_and_role_queries() {
    let spec = logical_scaled_spec_config(9, "go", "mixed");
    let legacy = generated_scaled_fixture(&spec);
    let mut gov_explicit = governor();
    let compact = direct_compact_scaled_fixture(&spec, &mut gov_explicit, false);
    assert_eq!(
        compact.to_legacy_graph_ir_for_test().unwrap(),
        legacy,
        "Go explicit logical reconstruction mismatch"
    );
    let mut gov_group = governor();
    let grouped = direct_compact_scaled_fixture(&spec, &mut gov_group, true);
    assert_eq!(
        grouped.to_legacy_graph_ir_for_test().unwrap(),
        legacy,
        "Go grouped logical reconstruction mismatch"
    );
    for file in 0..9u32 {
        let expected: Vec<u32> = legacy
            .dependencies
            .forward_deps
            .get(&spec.files[file as usize].path)
            .unwrap()
            .iter()
            .map(|p| spec.files.iter().position(|f| &f.path == p).unwrap() as u32)
            .collect();
        let mut actual = Vec::new();
        grouped.dependencies.for_each_forward_dep_bounded(
            priornoesis_graph::dep_store::CompactFileId(file),
            usize::MAX,
            |d| {
                actual.push(d.0);
                true
            },
        );
        assert_eq!(
            actual, expected,
            "Go grouped forward mismatch for role {} file {file}",
            spec.go_roles[file as usize]
        );
        let mut bounded = 0usize;
        let yielded = grouped.dependencies.for_each_forward_dep_bounded(
            priornoesis_graph::dep_store::CompactFileId(file),
            2,
            |_| {
                bounded += 1;
                true
            },
        );
        assert_eq!(yielded, expected.len().min(2));
        assert_eq!(bounded, yielded);
    }
}

fn measurement_child_if_requested() -> bool {
    let Ok(mode) = std::env::var("S1B_MEASURE_CHILD") else {
        return false;
    };
    let files: usize = std::env::var("S1B_MEASURE_FILES").unwrap().parse().unwrap();
    let mut gov = governor();
    let baseline = gov.sample_process_memory("s1-measure-baseline").unwrap();
    match mode.as_str() {
        "legacy" => {
            let spec = logical_scaled_spec(files);
            let baseline = gov.sample_process_memory("s1-measure-input-ready").unwrap();
            let wall_start = std::time::Instant::now();
            let cpu_start = cpu_time_micros();
            let ir = generated_scaled_fixture(&spec);
            std::hint::black_box(&ir);
            let after = gov.sample_process_memory("s1-measure-legacy").unwrap();
            println!(
                "S1MEASURE mode=legacy files={files} rss_delta={} footprint_delta={} managed=0 peak_managed=0 nodes={} edges={} wall_us={} cpu_us={} disk_logical=0 disk_allocated=0 peak_rss_delta=unavailable workload={} dep_pairs={} input_excluded_after_spec",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after
                    .physical_footprint_bytes
                    .saturating_sub(baseline.physical_footprint_bytes),
                ir.nodes.len(),
                ir.edges.len(),
                wall_start.elapsed().as_micros(),
                cpu_time_micros().saturating_sub(cpu_start),
                spec.params,
                spec.logical_dependency_pairs.len()
            );
        }
        "compact" => {
            let spec = logical_scaled_spec(files);
            let baseline = gov.sample_process_memory("s1-measure-input-ready").unwrap();
            let wall_start = std::time::Instant::now();
            let cpu_start = cpu_time_micros();
            let compact = direct_compact_scaled_fixture(&spec, &mut gov, false);
            let dep_queries = validate_compact_dependency_queries(&spec, &compact);
            std::hint::black_box(&compact);
            let after = gov.sample_process_memory("s1-measure-compact").unwrap();
            let snap = gov.ledger_snapshot();
            println!(
                "S1MEASURE mode=compact files={files} rss_delta={} footprint_delta={} managed={} peak_managed={} nodes={} edges={} wall_us={} cpu_us={} disk_logical=0 disk_allocated=0 peak_rss_delta=unavailable workload={} dep_pairs={} dep_queries={} input_excluded_after_spec",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after
                    .physical_footprint_bytes
                    .saturating_sub(baseline.physical_footprint_bytes),
                snap.managed_total_bytes,
                snap.peak_managed_total_bytes,
                compact.nodes.len(),
                compact.edges.len(),
                wall_start.elapsed().as_micros(),
                cpu_time_micros().saturating_sub(cpu_start),
                spec.params,
                spec.logical_dependency_pairs.len(),
                dep_queries
            );
        }
        "compact-group" => {
            let spec = logical_scaled_spec(files);
            let baseline = gov.sample_process_memory("s1-measure-input-ready").unwrap();
            let wall_start = std::time::Instant::now();
            let cpu_start = cpu_time_micros();
            let compact = direct_compact_scaled_fixture(&spec, &mut gov, true);
            let dep_queries = validate_compact_dependency_queries(&spec, &compact);
            std::hint::black_box(&compact);
            let after = gov
                .sample_process_memory("s1-measure-compact-group")
                .unwrap();
            let snap = gov.ledger_snapshot();
            println!(
                "S1MEASURE mode=compact-group files={files} rss_delta={} footprint_delta={} managed={} peak_managed={} nodes={} edges={} wall_us={} cpu_us={} disk_logical=0 disk_allocated=0 peak_rss_delta=unavailable workload={} dep_pairs={} dep_queries={} input_excluded_after_spec",
                after.resident_bytes.saturating_sub(baseline.resident_bytes),
                after
                    .physical_footprint_bytes
                    .saturating_sub(baseline.physical_footprint_bytes),
                snap.managed_total_bytes,
                snap.peak_managed_total_bytes,
                compact.nodes.len(),
                compact.edges.len(),
                wall_start.elapsed().as_micros(),
                cpu_time_micros().saturating_sub(cpu_start),
                spec.params,
                spec.logical_dependency_pairs.len(),
                dep_queries
            );
        }
        "conversion" => {
            let spec = logical_scaled_spec(files);
            let _input_ready = gov.sample_process_memory("s1-measure-input-ready").unwrap();
            let ir = generated_scaled_fixture(&spec);
            let conversion_baseline = gov
                .sample_process_memory("s1-measure-conversion-baseline")
                .unwrap();
            let wall_start = std::time::Instant::now();
            let cpu_start = cpu_time_micros();
            let compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
            std::hint::black_box(&compact);
            let peak = gov.ledger_snapshot();
            drop(ir);
            let after = gov.sample_process_memory("s1-measure-conversion").unwrap();
            println!(
                "S1MEASURE mode=conversion files={files} rss_delta={} footprint_delta={} managed={} peak_managed={} nodes={} edges={} wall_us={} cpu_us={} disk_logical=0 disk_allocated=0 peak_rss_delta=unavailable workload={} dep_pairs={} input_excluded_after_spec",
                after
                    .resident_bytes
                    .saturating_sub(conversion_baseline.resident_bytes),
                after
                    .physical_footprint_bytes
                    .saturating_sub(conversion_baseline.physical_footprint_bytes),
                gov.ledger_snapshot().managed_total_bytes,
                peak.peak_managed_total_bytes,
                compact.nodes.len(),
                compact.edges.len(),
                wall_start.elapsed().as_micros(),
                cpu_time_micros().saturating_sub(cpu_start),
                spec.params,
                spec.logical_dependency_pairs.len()
            );
        }
        _ => panic!("unknown measurement mode"),
    }
    true
}

#[test]
fn s1b_scaled_representation_measurements_in_separate_processes() {
    if measurement_child_if_requested() {
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut matrix: Vec<(usize, Vec<(&str, &'static str)>)> = vec![
        (50, vec![]),
        (200, vec![]),
        (800, vec![]),
        (200, vec![("S1B_NODES_PER_FILE", "6")]),
        (200, vec![("S1B_REFERENCE_DENSITY", "2")]),
        (200, vec![("S1B_KEY_PAD_LEN", "64")]),
        (200, vec![("S1B_JAVA_PACKAGE_SIZE", "50")]),
        (
            200,
            vec![("S1B_GROUP_MODEL", "go"), ("S1B_GO_ROLE_DIST", "nontest")],
        ),
        (
            200,
            vec![("S1B_GROUP_MODEL", "go"), ("S1B_GO_ROLE_DIST", "mixed")],
        ),
        (
            200,
            vec![("S1B_GROUP_MODEL", "go"), ("S1B_GO_ROLE_DIST", "testheavy")],
        ),
        (
            200,
            vec![("S1B_GROUP_MODEL", "go"), ("S1B_GO_ROLE_DIST", "blackbox")],
        ),
        (
            200,
            vec![
                ("S1B_GROUP_MODEL", "go"),
                ("S1B_GO_ROLE_DIST", "mixed"),
                ("S1B_EXPLICIT_DENSITY_DIVISOR", "1"),
            ],
        ),
    ];
    for (files, overrides) in matrix {
        let go_case = overrides
            .iter()
            .any(|(k, v)| *k == "S1B_GROUP_MODEL" && *v == "go");
        let modes: &[&str] = if go_case {
            &["legacy", "compact", "compact-group"]
        } else {
            &["legacy", "compact", "compact-group", "conversion"]
        };
        for mode in modes.iter().copied() {
            let mut cmd = std::process::Command::new(&exe);
            cmd.args([
                "--exact",
                "s1b_scaled_representation_measurements_in_separate_processes",
                "--nocapture",
            ])
            .env("S1B_MEASURE_CHILD", mode)
            .env("S1B_MEASURE_FILES", files.to_string());
            for (key, value) in &overrides {
                cmd.env(key, value);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "measurement child failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text
                .lines()
                .find(|l| l.starts_with("S1MEASURE "))
                .expect(&text);
            eprintln!("{line}");
            assert!(line.contains("nodes="));
            assert!(line.contains("wall_us="));
            assert!(line.contains("cpu_us="));
            assert!(line.contains("dep_pairs="));
            if mode.starts_with("compact") {
                assert!(line.contains("dep_queries="));
            }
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
    #[cfg(feature = "lang-java")]
    for rel in [
        "phase2b/java_core_overloads",
        "phase2b/java_imports_and_generics",
        "phase2b/java_multimodule_jpms",
    ] {
        let ir = priornoesis_graph::JavaGraphBuilder::build_full_from_dir(&root.join(rel)).unwrap().into_graph();
        assert_exact_roundtrip(&ir, rel);
    }
    #[cfg(feature = "lang-go")]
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

// ---- S2A direct compact validation parity ----

fn direct_validate_fresh(
    compact: &CompactGraphStore,
) -> Result<(), CompactValidationError> {
    let mut gov = governor();
    compact.validate_invariants_direct(&mut gov)
}

fn assert_direct_parity(ir: &GraphIr, label: &str) {
    let legacy = ir.validate_invariants().err();
    let mut gov = governor();
    let compact = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov)
        .unwrap_or_else(|e| panic!("{label}: conversion must accept representable state: {e}"));
    let transient_before = gov.ledger_snapshot().transient_working_bytes;
    let direct = compact.validate_invariants_direct(&mut gov);
    assert_eq!(
        gov.ledger_snapshot().transient_working_bytes,
        transient_before,
        "{label}: validation scratch reservation leaked"
    );
    match (legacy, direct) {
        (None, Ok(())) => {}
        (Some(expected), Err(CompactValidationError::Legacy(actual))) => {
            assert_eq!(expected, actual, "{label}: direct/legacy error mismatch");
        }
        (legacy, direct) => panic!("{label}: parity mismatch legacy={legacy:?} direct={direct:?}"),
    }
}

fn mutated_edge_set(
    ir: &mut GraphIr,
    mutate: impl Fn(&mut Vec<priornoesis_graph::ir::IrEdge>),
) {
    let mut edges: Vec<priornoesis_graph::ir::IrEdge> =
        ir.edges.iter().map(|e| (**e).clone()).collect();
    mutate(&mut edges);
    ir.edges = edges.into_iter().map(std::sync::Arc::new).collect();
}

fn mutate_node(ir: &mut GraphIr, key: &str, f: impl FnOnce(&mut priornoesis_graph::ir::IrNode)) {
    let node = std::sync::Arc::make_mut(ir.nodes.get_mut(key).expect("node key"));
    f(node);
}

fn first_node_key(ir: &GraphIr) -> String {
    ir.nodes.keys().next().unwrap().clone()
}

#[test]
fn s2a_direct_validation_matches_legacy_on_valid_production_fixtures() {
    assert_direct_parity(&python_fixture(), "python production fixture");
    assert_direct_parity(&mixed_workspace_fixture(), "mixed production fixture");
}

#[test]
fn s2a_direct_validation_single_fault_parity() {
    // Confidence/provenance mismatch (first edge in legacy sorted order).
    let mut ir = python_fixture();
    mutated_edge_set(&mut ir, |edges| {
        edges[0].confidence = match edges[0].confidence {
            priornoesis_graph::Confidence::Extracted => priornoesis_graph::Confidence::Inferred,
            priornoesis_graph::Confidence::Inferred => priornoesis_graph::Confidence::Extracted,
        };
    });
    assert_direct_parity(&ir, "confidence mismatch");

    // Extracted edge to a SnapshotOrdinalOnly target.
    let mut ir = python_fixture();
    let dst = ir
        .edges
        .iter()
        .find(|e| e.confidence == priornoesis_graph::Confidence::Extracted)
        .expect("extracted edge")
        .dst
        .clone();
    mutate_node(&mut ir, &dst, |n| {
        n.identity_stability = priornoesis_graph::ir::IrIdentityStability::SnapshotOrdinalOnly;
    });
    assert_direct_parity(&ir, "extracted to ordinal");

    // Node canonical-key mismatch (map key vs node.canonical_key).
    let mut ir = python_fixture();
    let key = first_node_key(&ir);
    mutate_node(&mut ir, &key, |n| n.canonical_key = "bogus::key".into());
    assert_direct_parity(&ir, "node key mismatch");

    // Invalid source line range.
    let mut ir = python_fixture();
    let key = first_node_key(&ir);
    mutate_node(&mut ir, &key, |n| n.start_line = n.end_line + 1);
    assert_direct_parity(&ir, "invalid line range");

    // Canonical prefix mismatch: node filed under the other existing file.
    let mut ir = python_fixture();
    let key = ir
        .nodes
        .keys()
        .find(|k| k.starts_with("pkg/b.py::"))
        .expect("b.py node")
        .clone();
    mutate_node(&mut ir, &key, |n| n.file_path = "pkg/a.py".into());
    assert_direct_parity(&ir, "node prefix mismatch");

    // Per-file unresolved-reference count mismatch.
    let mut ir = python_fixture();
    let first_path = ir.files.keys().next().unwrap().clone();
    ir.files.get_mut(&first_path).unwrap().capability.unresolved_references += 1;
    assert_direct_parity(&ir, "unresolved count mismatch");

    // Forward-only dependency (no reverse counterpart).
    let mut ir = python_fixture();
    ir.dependencies
        .forward_deps
        .entry("pkg/b.py".into())
        .or_default()
        .insert("pkg/a.py".into());
    assert_direct_parity(&ir, "forward-only dependency");

    // Reverse-only dependency (no forward counterpart).
    let mut ir = python_fixture();
    ir.dependencies
        .reverse_deps
        .entry("pkg/a.py".into())
        .or_default()
        .insert("pkg/b.py".into());
    assert_direct_parity(&ir, "reverse-only dependency");

    // Explicit forward self-dependency.
    let mut ir = python_fixture();
    ir.dependencies
        .forward_deps
        .entry("pkg/b.py".into())
        .or_default()
        .insert("pkg/b.py".into());
    assert_direct_parity(&ir, "forward self dependency");

    // Go ownership metadata on a non-Go file.
    let mut ir = python_fixture();
    ir.go_file_ownership_meta.insert(
        "pkg/a.py".into(),
        priornoesis_graph::ir::GoFileOwnershipMeta {
            declared_package: "p".into(),
            is_test_file: false,
            has_build_constraint: false,
        },
    );
    assert_direct_parity(&ir, "go metadata language mismatch");
}

#[test]
fn s2a_direct_validation_multi_fault_precedence_parity() {
    // Edge confidence (phase 1) beats node line range and unresolved count.
    let mut ir = python_fixture();
    mutated_edge_set(&mut ir, |edges| {
        edges[0].confidence = match edges[0].confidence {
            priornoesis_graph::Confidence::Extracted => priornoesis_graph::Confidence::Inferred,
            priornoesis_graph::Confidence::Inferred => priornoesis_graph::Confidence::Extracted,
        };
    });
    let key = first_node_key(&ir);
    mutate_node(&mut ir, &key, |n| n.start_line = n.end_line + 1);
    let first_path = ir.files.keys().next().unwrap().clone();
    ir.files.get_mut(&first_path).unwrap().capability.unresolved_references += 1;
    assert_direct_parity(&ir, "edge fault beats node and count faults");
    assert!(matches!(
        ir.validate_invariants(),
        Err(priornoesis_graph::ir::IrInvariantError::ConfidenceProvenanceMismatch { .. })
    ));

    // Forward-dependency mismatch (phase 2) beats unresolved count (phase 4).
    let mut ir = python_fixture();
    ir.dependencies
        .forward_deps
        .entry("pkg/b.py".into())
        .or_default()
        .insert("pkg/a.py".into());
    let first_path = ir.files.keys().next().unwrap().clone();
    ir.files.get_mut(&first_path).unwrap().capability.unresolved_references += 1;
    assert_direct_parity(&ir, "forward dep fault beats count fault");

    // Reverse-dependency mismatch (phase 3) beats unresolved count (phase 4).
    let mut ir = python_fixture();
    ir.dependencies
        .reverse_deps
        .entry("pkg/a.py".into())
        .or_default()
        .insert("pkg/b.py".into());
    let first_path = ir.files.keys().next().unwrap().clone();
    ir.files.get_mut(&first_path).unwrap().capability.unresolved_references += 1;
    assert_direct_parity(&ir, "reverse dep fault beats count fault");

    // Node line range (phase 5) beats Go language mismatch (phase 9).
    let mut ir = python_fixture();
    let key = first_node_key(&ir);
    mutate_node(&mut ir, &key, |n| n.start_line = n.end_line + 1);
    ir.go_file_ownership_meta.insert(
        "pkg/a.py".into(),
        priornoesis_graph::ir::GoFileOwnershipMeta {
            declared_package: "p".into(),
            is_test_file: false,
            has_build_constraint: false,
        },
    );
    assert_direct_parity(&ir, "node fault beats go fault");

    // Two edge faults: ordinal-target on the first sorted edge beats a
    // confidence mismatch on the last sorted edge.
    let mut ir = python_fixture();
    let first_dst = ir.edges.first().unwrap().dst.clone();
    mutate_node(&mut ir, &first_dst.clone(), |n| {
        n.identity_stability = priornoesis_graph::ir::IrIdentityStability::SnapshotOrdinalOnly;
    });
    // Give that edge Extracted confidence with matching provenance if needed by
    // leaving the fixture edge untouched (python calls are extracted); flip the
    // last edge's confidence in sorted order.
    let last_index = ir.edges.len() - 1;
    mutated_edge_set(&mut ir, |edges| {
        let e = &mut edges[last_index];
        e.confidence = match e.confidence {
            priornoesis_graph::Confidence::Extracted => priornoesis_graph::Confidence::Inferred,
            priornoesis_graph::Confidence::Inferred => priornoesis_graph::Confidence::Extracted,
        };
    });
    assert_direct_parity(&ir, "earlier edge fault beats later edge fault");
}

fn assert_construction_rejected(
    ir: &GraphIr,
    label: &str,
    legacy_check: impl Fn(&priornoesis_graph::ir::IrInvariantError) -> bool,
    compact_check: impl Fn(&CompactIrError) -> bool,
) {
    let legacy = ir.validate_invariants().expect_err(label);
    assert!(legacy_check(&legacy), "{label}: unexpected legacy error {legacy:?}");
    let mut gov = governor();
    let err = match CompactGraphStore::from_legacy_graph_ir(ir, &mut gov) {
        Ok(_) => panic!("{label}: conversion unexpectedly accepted invalid state"),
        Err(e) => e,
    };
    assert!(compact_check(&err), "{label}: unexpected compact error {err:?}");
}

#[test]
fn s2a_construction_rejected_states_are_distinguished_from_direct_validation() {
    use priornoesis_graph::ir::IrInvariantError as E;
    // Dangling edge target: legacy DanglingEdgeTarget, conversion MissingNode.
    let mut ir = python_fixture();
    let src = ir.edges.first().unwrap().src.clone();
    mutated_edge_set(&mut ir, |edges| {
        edges.push(priornoesis_graph::ir::IrEdge::new(
            src.clone(),
            "pkg/a.py::missing#function",
            priornoesis_graph::RelationKind::Calls,
            priornoesis_graph::ir::EdgeProvenanceKind::LexicalDirectCall,
            "pkg/a.py",
            1,
            vec![],
        ));
    });
    assert_construction_rejected(
        &ir,
        "dangling edge target",
        |e| matches!(e, E::DanglingEdgeTarget { .. }),
        |e| matches!(e, CompactIrError::MissingNode(m) if m == "pkg/a.py::missing#function"),
    );

    // Dangling edge source.
    let mut ir = python_fixture();
    let dst = ir.edges.first().unwrap().dst.clone();
    mutated_edge_set(&mut ir, |edges| {
        edges.push(priornoesis_graph::ir::IrEdge::new(
            "pkg/a.py::missing#function",
            dst.clone(),
            priornoesis_graph::RelationKind::Calls,
            priornoesis_graph::ir::EdgeProvenanceKind::LexicalDirectCall,
            "pkg/a.py",
            1,
            vec![],
        ));
    });
    assert_construction_rejected(
        &ir,
        "dangling edge source",
        |e| matches!(e, E::DanglingEdgeSource { .. }),
        |e| matches!(e, CompactIrError::MissingNode(m) if m == "pkg/a.py::missing#function"),
    );

    // Edge site file missing.
    let mut ir = python_fixture();
    mutated_edge_set(&mut ir, |edges| edges[0].provenance.site_file = "missing.rs".into());
    assert_construction_rejected(
        &ir,
        "edge site missing",
        |e| matches!(e, E::EdgeSiteFileMissing { .. }),
        |e| matches!(e, CompactIrError::MissingFile(m) if m == "missing.rs"),
    );

    // Unresolved reference in a missing file.
    let mut ir = python_fixture();
    ir.unresolved_references.insert(std::sync::Arc::new(
        priornoesis_graph::ir::UnresolvedReference {
            file: "missing.rs".into(),
            enclosing_symbol: None,
            line: 1,
            kind: priornoesis_graph::ir::UnresolvedRefKind::Import,
            raw_target: "missing".into(),
            reason: priornoesis_graph::ir::UnresolvedRefReason::UnboundName,
        },
    ));
    assert_construction_rejected(
        &ir,
        "unresolved file missing",
        |e| matches!(e, E::UnresolvedFileMissing { .. }),
        |e| matches!(e, CompactIrError::MissingFile(m) if m == "missing.rs"),
    );

    // Node in a missing file.
    let mut ir = python_fixture();
    let key = first_node_key(&ir);
    mutate_node(&mut ir, &key, |n| n.file_path = "missing.rs".into());
    assert_construction_rejected(
        &ir,
        "node file missing",
        |e| matches!(e, E::NodeFileMissing { .. }),
        |e| matches!(e, CompactIrError::MissingFile(m) if m == "missing.rs"),
    );

    // Dependency on a missing file: legacy reports ReverseDepMismatch first
    // (forward phase precedes file-identity phase); conversion rejects it.
    let mut ir = python_fixture();
    ir.dependencies
        .forward_deps
        .entry("pkg/a.py".into())
        .or_default()
        .insert("missing.rs".into());
    assert_construction_rejected(
        &ir,
        "dependency target missing",
        |e| matches!(e, E::ReverseDepMismatch { file, target } if file == "pkg/a.py" && target == "missing.rs"),
        |e| matches!(e, CompactIrError::MissingFile(m) if m == "missing.rs"),
    );

    // Waiter file missing.
    let mut ir = python_fixture();
    ir.dependencies
        .unresolved_module_waiters
        .entry("missing_module".into())
        .or_default()
        .insert("missing.rs".into());
    assert_construction_rejected(
        &ir,
        "waiter file missing",
        |e| matches!(e, E::WaiterFileMissing { .. }),
        |e| matches!(e, CompactIrError::MissingFile(m) if m == "missing.rs"),
    );
}

#[test]
fn s2a_direct_validation_compact_only_structural_faults() {
    let ir = python_fixture();
    let base = |label: &str| {
        let mut gov = governor();
        CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov)
            .unwrap_or_else(|e| panic!("{label}: base conversion failed: {e}"))
    };

    // Out-of-bounds edge endpoint id (no legacy string form).
    let mut c = base("oob endpoint");
    let n = c.nodes.len() as u32;
    c.edges.as_mut_slice()[0].src = n;
    assert!(matches!(direct_validate_fresh(&c), Err(CompactValidationError::InvalidReference)));

    // Undecodable provenance tag in packed meta.
    let mut c = base("bad provenance tag");
    let rec = &mut c.edges.as_mut_slice()[0];
    rec.meta_packed = (rec.meta_packed & !(0xff << 10)) | (43 << 10);
    assert!(matches!(direct_validate_fresh(&c), Err(CompactValidationError::InvalidReference)));

    // Duplicate physical edge record (projection into a set would collapse it).
    let mut c = base("duplicate edge");
    let rec = c.edges.as_slice()[0];
    c.edges.try_push(rec).unwrap();
    assert!(matches!(direct_validate_fresh(&c), Err(CompactValidationError::InvalidReference)));

    // Duplicate physical node record.
    let mut c = base("duplicate node");
    let rec = c.nodes.as_slice()[0];
    c.nodes.try_push(rec).unwrap();
    assert!(matches!(direct_validate_fresh(&c), Err(CompactValidationError::InvalidReference)));

    // Malformed dependency CSR offsets (nonzero first offset).
    let mut c = base("bad dep offsets");
    c.dependencies.fwd_offsets.as_mut_slice()[0] = 1;
    assert!(matches!(direct_validate_fresh(&c), Err(CompactValidationError::InvalidReference)));

    // Duplicate waiter key.
    let mut c = base("duplicate waiter key");
    let key = c.dependencies.waiter_keys.as_slice()[0];
    let file = c.dependencies.waiting_files.as_slice()[0];
    let rows = vec![(key, vec![file]), (key, vec![file])];
    c.dependencies.replace_waiters(&rows).unwrap();
    assert!(matches!(direct_validate_fresh(&c), Err(CompactValidationError::InvalidReference)));
}

#[test]
fn s2a_direct_validation_resource_admission_releases_scratch_on_rejection() {
    let ir = python_fixture();
    let mut gov = governor();
    let compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();

    let mut tight = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: 16,
        ..ResourceBudgetConfig::default()
    });
    let result = compact.validate_invariants_direct(&mut tight);
    assert!(
        matches!(result, Err(CompactValidationError::Resource(_))),
        "tight governor must reject validation scratch, got {result:?}"
    );
    assert_eq!(
        tight.ledger_snapshot().managed_total_bytes,
        0,
        "rejected validation leaked managed reservations"
    );

    // Successful validation returns its scratch reservations afterwards.
    let before = gov.ledger_snapshot();
    compact.validate_invariants_direct(&mut gov).unwrap();
    let after = gov.ledger_snapshot();
    assert_eq!(after.transient_working_bytes, before.transient_working_bytes);
    assert_eq!(after.managed_total_bytes, before.managed_total_bytes);
}

#[cfg(feature = "lang-java")]
#[test]
fn s2a_direct_validation_group_symmetry_without_expansion() {
    let sources = BTreeMap::from([
        ("src/p/A.java".to_string(), b"package p;\npublic class A {}\n".to_vec()),
        ("src/p/B.java".to_string(), b"package p;\npublic class B {}\n".to_vec()),
        ("src/p/Empty.java".to_string(), b"package p;\n// no declared type: package marker\n".to_vec()),
    ]);
    let ir = priornoesis_graph::JavaGraphBuilder::build_full_from_map(&sources).unwrap().into_graph();
    let mut gov = governor();
    let mut compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let fid = |path: &str| {
        priornoesis_graph::dep_store::CompactFileId(
            ir.files.keys().position(|p| p == path).expect(path) as u32,
        )
    };
    let (a, empty) = (fid("src/p/A.java"), fid("src/p/Empty.java"));
    let root = compact.interner.intern_str("src", &mut gov).unwrap();
    let pkg = compact.interner.intern_str("p", &mut gov).unwrap();
    compact.dependencies.replace_explicit(&[], &[], &[], &[]).unwrap();
    let b = fid("src/p/B.java");
    compact
        .dependencies
        .install_java_group(root, pkg, &[a, b], &[empty])
        .unwrap();
    // Group-only logical dependencies are symmetric by role construction:
    // the direct validator must accept without expanding the group.
    assert!(
        matches!(direct_validate_fresh(&compact), Ok(())),
        "group-only store must validate directly"
    );

    // An explicit forward pair against the group relation is checked against
    // logical union membership: A -> Empty has no logical reverse, so it is the
    // legacy ReverseDepMismatch for exactly that pair.
    compact
        .dependencies
        .replace_explicit(&[(a, empty)], &[], &[], &[])
        .unwrap();
    match direct_validate_fresh(&compact) {
        Err(CompactValidationError::Legacy(
            priornoesis_graph::ir::IrInvariantError::ReverseDepMismatch { file, target },
        )) => {
            assert_eq!(file, "src/p/A.java");
            assert_eq!(target, "src/p/Empty.java");
        }
        other => panic!("expected legacy reverse-dep mismatch, got {other:?}"),
    }

    // The symmetric explicit pair is satisfied by group reverse membership.
    compact
        .dependencies
        .replace_explicit(&[(empty, a)], &[(a, empty)], &[], &[])
        .unwrap();
    assert!(
        matches!(direct_validate_fresh(&compact), Ok(())),
        "explicit pair satisfied by group membership must validate"
    );

    // A file in both a Java and a Go group is outside the language-partitioned
    // membership contract: the bounded union slices cannot represent both.
    let go_dir = compact.interner.intern_str("src/p", &mut gov).unwrap();
    let go_pkg = compact.interner.intern_str("p", &mut gov).unwrap();
    compact
        .dependencies
        .install_go_group(go_dir, go_pkg, &[a], &[], &[])
        .unwrap();
    assert!(
        matches!(direct_validate_fresh(&compact), Err(CompactValidationError::InvalidReference)),
        "cross-group-system membership must be rejected structurally"
    );
}

#[test]
fn s2a_direct_validation_node_order_pathological_path_parity() {
    // Files "a" and "a::b": stored tuple order (file, suffix) places the
    // "a::z#function" node first, but legacy map-key string order places
    // "a::b::a#function" first. Both nodes carry the same line-range fault;
    // first-error identity must follow the legacy map-key order.
    let summary = |rel_path: &str, module_name: &str| priornoesis_graph::ir::FileIrSummary {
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
            symbol_resolution: "complete".into(),
            call_graph: "complete".into(),
            unresolved_references: 0,
        },
    };
    let node = |canonical_key: &str,
                file_path: &str,
                module_name: &str,
                name: &str|
     -> priornoesis_graph::ir::IrNode {
        priornoesis_graph::ir::IrNode {
            canonical_key: canonical_key.into(),
            file_path: file_path.into(),
            module_name: module_name.into(),
            container: None,
            name: name.into(),
            qualified_name: name.into(),
            kind: "function".into(),
            start_line: 2,
            end_line: 1,
            identity_kind: priornoesis_graph::ir::NodeIdentityKind::Symbol,
            identity_stability: priornoesis_graph::ir::IrIdentityStability::DurableCanonical,
            has_parse_error: false,
            ast_v2_fp: None,
            resolution_fp: "22".repeat(16),
            docstring: None,
        }
    };
    let mut ir = GraphIr::default();
    ir.files.insert("a".into(), summary("a", "a"));
    ir.files.insert("a::b".into(), summary("a::b", "ab"));
    ir.nodes.insert(
        "a::z#function".into(),
        std::sync::Arc::new(node("a::z#function", "a", "a", "z")),
    );
    ir.nodes.insert(
        "a::b::a#function".into(),
        std::sync::Arc::new(node("a::b::a#function", "a::b", "ab", "a")),
    );
    let legacy = ir.validate_invariants().expect_err("legacy must reject");
    assert!(
        matches!(&legacy, priornoesis_graph::ir::IrInvariantError::InvalidLineRange { canonical_key, .. } if canonical_key == "a::b::a#function"),
        "legacy first error must be the a::b node, got {legacy:?}"
    );
    assert_direct_parity(&ir, "pathological node order");
}

// ---- S2A final correction: edge/Go ordering + UTF-8 comparator ----

fn s2a_summary(rel_path: &str, module_name: &str) -> priornoesis_graph::ir::FileIrSummary {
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
            symbol_resolution: "complete".into(),
            call_graph: "complete".into(),
            unresolved_references: 0,
        },
    }
}

fn s2a_node(
    canonical_key: &str,
    file_path: &str,
    module_name: &str,
    name: &str,
) -> priornoesis_graph::ir::IrNode {
    priornoesis_graph::ir::IrNode {
        canonical_key: canonical_key.into(),
        file_path: file_path.into(),
        module_name: module_name.into(),
        container: None,
        name: name.into(),
        qualified_name: name.into(),
        kind: "function".into(),
        start_line: 2,
        end_line: 1,
        identity_kind: priornoesis_graph::ir::NodeIdentityKind::Symbol,
        identity_stability: priornoesis_graph::ir::IrIdentityStability::DurableCanonical,
        has_parse_error: false,
        ast_v2_fp: None,
        resolution_fp: "22".repeat(16),
        docstring: None,
    }
}

fn assert_direct_matches_legacy(
    compact: &CompactGraphStore,
    gov: &mut ResourceGovernor,
    legacy: &priornoesis_graph::ir::IrInvariantError,
    label: &str,
) {
    let transient_before = gov.ledger_snapshot().transient_working_bytes;
    let direct = compact.validate_invariants_direct(gov);
    assert_eq!(
        gov.ledger_snapshot().transient_working_bytes,
        transient_before,
        "{label}: validation scratch leaked"
    );
    match direct {
        Err(CompactValidationError::Legacy(actual)) => {
            assert_eq!(&actual, legacy, "{label}: direct/legacy error mismatch")
        }
        other => panic!("{label}: expected legacy {legacy:?}, got {other:?}"),
    }
}

#[test]
fn s2a_direct_validation_utf8_segment_ordering_parity() {
    // Suffix-segment reproducer: comparing suffix "xézz" against "xy" must not
    // slice str at a non-boundary byte index. Legacy byte order puts
    // "a.py::xy" ('y' = 0x79) before "a.py::xézz" (0xC3).
    let mut ir = GraphIr::default();
    ir.files.insert("a.py".into(), s2a_summary("a.py", "a"));
    ir.nodes.insert(
        "a.py::xy".into(),
        std::sync::Arc::new(s2a_node("a.py::xy", "a.py", "a", "xy")),
    );
    ir.nodes.insert(
        "a.py::xézz".into(),
        std::sync::Arc::new(s2a_node("a.py::xézz", "a.py", "a", "xézz")),
    );
    let legacy = ir.validate_invariants().expect_err("legacy must reject");
    assert!(
        matches!(&legacy, priornoesis_graph::ir::IrInvariantError::InvalidLineRange { canonical_key, .. } if canonical_key == "a.py::xy"),
        "legacy first error must be the xy node, got {legacy:?}"
    );
    assert_direct_parity(&ir, "utf8 suffix segment");

    // Multibyte path segments (Vietnamese): "Việt.py" sorts before "a.py"
    // by byte order ('V' = 0x56 < 'a' = 0x61); parity must hold exactly.
    let mut ir = GraphIr::default();
    ir.files.insert("Việt.py".into(), s2a_summary("Việt.py", "viet"));
    ir.files.insert("a.py".into(), s2a_summary("a.py", "a"));
    ir.nodes.insert(
        "Việt.py::z#function".into(),
        std::sync::Arc::new(s2a_node("Việt.py::z#function", "Việt.py", "viet", "z")),
    );
    ir.nodes.insert(
        "a.py::a#function".into(),
        std::sync::Arc::new(s2a_node("a.py::a#function", "a.py", "a", "a")),
    );
    let legacy = ir.validate_invariants().expect_err("legacy must reject");
    assert!(
        matches!(&legacy, priornoesis_graph::ir::IrInvariantError::InvalidLineRange { canonical_key, .. } if canonical_key == "Việt.py::z#function"),
        "legacy first error must be the Việt node, got {legacy:?}"
    );
    assert_direct_parity(&ir, "utf8 vietnamese path");
}

#[test]
fn s2a_direct_validation_edge_permutation_parity() {
    // All edges confidence-faulted: legacy first error is the BTreeSet-first
    // edge. Direct must return it under canonical, reversed, and rotated
    // stored orders. A second subcase shares endpoints and differs only by
    // site_line (legacy ordering reaches site_line after provenance kind and
    // site_file), plus a competing node fault in a later phase.
    for with_endpoint_twin in [false, true] {
        let mut ir = python_fixture();
        if with_endpoint_twin {
            let twin = (**ir.edges.first().unwrap()).clone();
            let mut twin = twin;
            twin.provenance.site_line += 10;
            ir.edges.insert(std::sync::Arc::new(twin));
            let key = first_node_key(&ir);
            mutate_node(&mut ir, &key, |n| n.start_line = n.end_line + 1);
        }
        assert!(ir.edges.len() >= 2);
        mutated_edge_set(&mut ir, |edges| {
            for e in edges.iter_mut() {
                e.confidence =
                    match e.confidence {
                        priornoesis_graph::Confidence::Extracted => {
                            priornoesis_graph::Confidence::Inferred
                        }
                        priornoesis_graph::Confidence::Inferred => {
                            priornoesis_graph::Confidence::Extracted
                        }
                    };
            }
        });
        let legacy = ir.validate_invariants().expect_err("legacy must reject");
        let label = if with_endpoint_twin { "endpoint twin" } else { "all edges" };
        assert_direct_parity(&ir, label);

        for perm in ["reverse", "rotate"] {
            let mut gov = governor();
            let mut compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
            match perm {
                "reverse" => compact.edges.as_mut_slice().reverse(),
                _ => compact.edges.as_mut_slice().rotate_left(1),
            }
            assert_direct_matches_legacy(&compact, &mut gov, &legacy, label);
        }
    }
}

#[test]
fn s2a_direct_validation_go_permutation_parity() {
    let mut ir = python_fixture();
    for path in ["pkg/a.py", "pkg/b.py"] {
        ir.go_file_ownership_meta.insert(
            path.into(),
            priornoesis_graph::ir::GoFileOwnershipMeta {
                declared_package: "p".into(),
                is_test_file: false,
                has_build_constraint: false,
            },
        );
    }
    let legacy = ir.validate_invariants().expect_err("legacy must reject");
    assert_direct_parity(&ir, "go canonical");
    for perm in ["reverse", "rotate"] {
        let mut gov = governor();
        let mut compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
        assert_eq!(compact.go_ownership.len(), 2);
        match perm {
            "reverse" => compact.go_ownership.as_mut_slice().reverse(),
            _ => compact.go_ownership.as_mut_slice().rotate_left(1),
        }
        assert_direct_matches_legacy(&compact, &mut gov, &legacy, "go permuted");
    }
}

#[cfg(feature = "lang-go")]
#[test]
fn s2a_direct_validation_valid_permuted_records_ok() {
    // Combined workspace: Python sources give edges + unresolved records; the
    // Go file carries a valid ownership record (added explicitly, as the
    // Go builder only populates metadata for receiver-bearing files).
    let sources = BTreeMap::from([
        (
            "pkg/a.py".to_string(),
            b"import pkg.b\nimport definitely_missing_module_xyz\ndef caller():\n    return pkg.b.callee()\n".to_vec(),
        ),
        ("pkg/b.py".to_string(), b"def callee():\n    return 1\n".to_vec()),
        (
            "go/main.go".to_string(),
            b"package main\nfunc GoFn() int { return 1 }\n".to_vec(),
        ),
    ]);
    let mut ir = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &BTreeMap::new())
        .unwrap()
        .into_graph();
    ir.go_file_ownership_meta.insert(
        "go/main.go".into(),
        priornoesis_graph::ir::GoFileOwnershipMeta {
            declared_package: "main".into(),
            is_test_file: false,
            has_build_constraint: false,
        },
    );
    assert!(ir.validate_invariants().is_ok());
    let mut gov = governor();
    let mut compact = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    assert!(
        !compact.edges.is_empty(),
        "mixed fixture conversion must produce edges, got {}",
        compact.edges.len()
    );
    assert!(
        !compact.go_ownership.is_empty(),
        "mixed fixture conversion must produce go ownership, got {}",
        compact.go_ownership.len()
    );
    compact.edges.as_mut_slice().reverse();
    compact.go_ownership.as_mut_slice().reverse();
    compact.unresolved.as_mut_slice().reverse();
    let transient_before = gov.ledger_snapshot().transient_working_bytes;
    compact.validate_invariants_direct(&mut gov).unwrap();
    assert_eq!(
        gov.ledger_snapshot().transient_working_bytes,
        transient_before,
        "valid permuted validation leaked scratch"
    );
}

// ---- S2B direct compact Leiden parity ----

fn s2b_canonical_string(store: &CompactGraphStore, idx: u32) -> String {
    let rec = &store.nodes.as_slice()[idx as usize];
    if let Some(override_id) = rec.canonical_override {
        return store.interner.get_str(override_id).unwrap().to_string();
    }
    let suffix = store.interner.get_str(rec.key_suffix).unwrap();
    if rec.flags & priornoesis_graph::compact_ir::NODE_FLAG_NON_PREFIX_KEY != 0 {
        return suffix.to_string();
    }
    let path = store.interner.get_str(store.files.as_slice()[rec.file_id as usize].path).unwrap();
    format!("{path}::{suffix}")
}

fn s2b_legacy_mapping(
    legacy: &priornoesis_graph::CommunityAssignment,
) -> Vec<(String, u32)> {
    legacy
        .canonical_node_keys
        .iter()
        .cloned()
        .zip(legacy.node_communities_vec.iter().copied())
        .collect()
}

fn s2b_compact_mapping(
    store: &CompactGraphStore,
    proj: &priornoesis_graph::CompactLeidenProjection,
    assignment: &priornoesis_graph::CompactCommunityAssignment,
) -> Vec<(String, u32)> {
    proj.canonical_order()
        .iter()
        .map(|&sidx| {
            (
                s2b_canonical_string(store, sidx),
                assignment.node_communities()[sidx as usize],
            )
        })
        .collect()
}

fn s2b_assert_detect_parity(ir: &GraphIr, label: &str) {
    let legacy = priornoesis_graph::leiden::detect_communities(ir, &priornoesis_graph::LeidenConfig::default())
        .unwrap_or_else(|e| panic!("{label}: legacy detect failed: {e}"));
    let mut gov = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov)
        .unwrap_or_else(|e| panic!("{label}: conversion failed: {e}"));
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov)
        .unwrap_or_else(|e| panic!("{label}: compact projection failed: {e}"));
    let order_snapshot: Vec<u32> = proj.canonical_order().to_vec();
    drop(proj);
    let transient_before = gov.ledger_snapshot().transient_working_bytes;
    let compact = priornoesis_graph::detect_communities_compact(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap_or_else(|e| panic!("{label}: compact detect failed: {e}"));
    // Leak check happens after the assignment is dropped at the end of this
    // helper (its BudgetedVecs legitimately hold transient reservations
    // while alive); see below.
    compact.verify_generation(&store).unwrap();
    assert_eq!(compact.community_count(), legacy.community_count, "{label}: count");
    assert_eq!(compact.community_names(), legacy.community_names.as_slice(), "{label}: names");
    let compact_map: Vec<(String, u32)> = order_snapshot
        .iter()
        .map(|&sidx| {
            (
                s2b_canonical_string(&store, sidx),
                compact.node_communities()[sidx as usize],
            )
        })
        .collect();
    assert_eq!(
        compact_map,
        s2b_legacy_mapping(&legacy),
        "{label}: node community mapping"
    );
    let file_ids: Vec<u32> = ir
        .files
        .keys()
        .enumerate()
        .map(|(i, p)| {
            let fid = i as u32;
            assert_eq!(
                compact.file_communities()[fid as usize],
                legacy.file_communities[p],
                "{label}: file community for {p}"
            );
            fid
        })
        .collect();
    assert_eq!(file_ids.len(), compact.file_communities().len(), "{label}: file count");
    drop(compact);
    assert_eq!(
        gov.ledger_snapshot().transient_working_bytes,
        transient_before,
        "{label}: compact detect leaked scratch"
    );
}

#[test]
fn s2b_compact_detect_matches_legacy_valid_fixtures() {
    s2b_assert_detect_parity(&python_fixture(), "python");
    s2b_assert_detect_parity(&mixed_workspace_fixture(), "mixed workspace");
    s2b_assert_detect_parity(&GraphIr::default(), "empty graph");

    // Projection-level parity: proven-core graph, semantic edges, struct fp.
    let ir = python_fixture();
    let (keys, legacy_graph, legacy_semantic) =
        priornoesis_graph::leiden::project_graph_ir(&ir).unwrap();
    let mut gov = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    assert_eq!(proj.graph(), &legacy_graph, "LeidenGraph must be identical");
    let packed_semantic: Vec<(u32, u32)> = proj
        .semantic_pairs_iter()
        .map(|(u, v)| (u as u32, v as u32))
        .collect();
    assert_eq!(packed_semantic, legacy_semantic);
    let legacy_decision = priornoesis_graph::leiden::decide_or_recompute_communities(
        &ir,
        None,
        priornoesis_graph::CommunityPolicy::ForceRecompute,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    assert_eq!(
        proj.struct_edges_blake3(), legacy_decision.cache_state.baseline_struct_edges_blake3,
        "structural fingerprint parity"
    );
    let proj_keys: Vec<String> = proj
        .canonical_order()
        .iter()
        .map(|&i| s2b_canonical_string(&store, i))
        .collect();
    assert_eq!(proj_keys, keys, "canonical key order parity");
}

#[test]
fn s2b_compact_permuted_records_match_legacy() {
    let ir = python_fixture();
    let legacy = priornoesis_graph::leiden::detect_communities(&ir, &priornoesis_graph::LeidenConfig::default()).unwrap();
    let mut gov = governor();
    let mut store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    // Permute physical node order (remapping edge/unresolved endpoints),
    // reverse edges and unresolved records.
    let n = store.nodes.len();
    let new_pos_of_old: Vec<u32> = (0..n as u32).map(|i| (n as u32 - 1 - i) as u32).collect();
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
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let compact = priornoesis_graph::detect_communities_compact(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    assert_eq!(compact.community_names(), legacy.community_names.as_slice());
    assert_eq!(
        s2b_compact_mapping(&store, &proj, &compact),
        s2b_legacy_mapping(&legacy),
        "permuted compact records must preserve exact community identity"
    );
}

#[test]
fn s2b_compact_utf8_and_prefix_pathological_match() {
    // Prefix-pathological files (tuple vs concatenated string order) with
    // isolated nodes: each node its own community, numbering must match.
    let mut ir = GraphIr::default();
    ir.files.insert("a".into(), s2a_summary("a", "a"));
    ir.files.insert("a::b".into(), s2a_summary("a::b", "ab"));
    ir.nodes.insert(
        "a::z#function".into(),
        std::sync::Arc::new(priornoesis_graph::ir::IrNode {
            start_line: 1,
            end_line: 1,
            ..s2a_node("a::z#function", "a", "a", "z")
        }),
    );
    ir.nodes.insert(
        "a::b::a#function".into(),
        std::sync::Arc::new(priornoesis_graph::ir::IrNode {
            start_line: 1,
            end_line: 1,
            ..s2a_node("a::b::a#function", "a::b", "ab", "a")
        }),
    );
    s2b_assert_detect_parity(&ir, "prefix pathological");

    // Multibyte suffix segments.
    let mut ir = GraphIr::default();
    ir.files.insert("a.py".into(), s2a_summary("a.py", "a"));
    ir.nodes.insert(
        "a.py::xy".into(),
        std::sync::Arc::new(priornoesis_graph::ir::IrNode {
            start_line: 1,
            end_line: 1,
            ..s2a_node("a.py::xy", "a.py", "a", "xy")
        }),
    );
    ir.nodes.insert(
        "a.py::xézz".into(),
        std::sync::Arc::new(priornoesis_graph::ir::IrNode {
            start_line: 1,
            end_line: 1,
            ..s2a_node("a.py::xézz", "a.py", "a", "xézz")
        }),
    );
    s2b_assert_detect_parity(&ir, "utf8 suffix");

    // Vietnamese path segment.
    let mut ir = GraphIr::default();
    ir.files.insert("Việt.py".into(), s2a_summary("Việt.py", "viet"));
    ir.files.insert("a.py".into(), s2a_summary("a.py", "a"));
    ir.nodes.insert(
        "Việt.py::z#function".into(),
        std::sync::Arc::new(priornoesis_graph::ir::IrNode {
            start_line: 1,
            end_line: 1,
            ..s2a_node("Việt.py::z#function", "Việt.py", "viet", "z")
        }),
    );
    ir.nodes.insert(
        "a.py::a#function".into(),
        std::sync::Arc::new(priornoesis_graph::ir::IrNode {
            start_line: 1,
            end_line: 1,
            ..s2a_node("a.py::a#function", "a.py", "a", "a")
        }),
    );
    s2b_assert_detect_parity(&ir, "utf8 vietnamese path");
}

#[cfg(feature = "lang-go")]
fn s2b_go_fixture() -> GraphIr {
    let sources = BTreeMap::from([
        (
            "go/p/a.go".to_string(),
            b"package p\ntype S struct{}\n".to_vec(),
        ),
        (
            "go/p/b.go".to_string(),
            b"package p\nfunc (s S) M() int { return 1 }\nfunc Calling() int { return S{}.M() }\n".to_vec(),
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
    priornoesis_graph::GoGraphBuilder::build_full_from_map(&sources).unwrap().into_graph()
}

#[cfg(feature = "lang-go")]
#[test]
fn s2b_compact_go_receiver_roles_match_legacy() {
    let ir = s2b_go_fixture();
    s2b_assert_detect_parity(&ir, "go receiver roles");
    // Hysteresis fingerprint must also match on the Go fixture.
    let legacy_decision = priornoesis_graph::leiden::decide_or_recompute_communities(
        &ir,
        None,
        priornoesis_graph::CommunityPolicy::ForceRecompute,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let mut gov = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    assert_eq!(
        proj.struct_edges_blake3(), legacy_decision.cache_state.baseline_struct_edges_blake3,
        "go structural fingerprint parity (receiver reparenting included)"
    );
}

#[test]
fn s2b_compact_hysteresis_decisions_match_legacy() {
    let ir = python_fixture();
    let cfg = priornoesis_graph::LeidenConfig::default();
    let legacy_first = priornoesis_graph::leiden::decide_or_recompute_communities(
        &ir,
        None,
        priornoesis_graph::CommunityPolicy::default(),
        &cfg,
    )
    .unwrap();
    let mut gov = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let compact_first = priornoesis_graph::decide_or_recompute_compact(
        &store,
        &mut gov,
        Some(&legacy_first.cache_state),
        priornoesis_graph::CommunityPolicy::default(),
        &cfg,
    )
    .unwrap();
    assert!(
        !compact_first.recomputed(),
        "same-cache compact decision must reuse like legacy"
    );
    assert_eq!(compact_first.cache_state(), &legacy_first.cache_state);
    let legacy_second = priornoesis_graph::leiden::decide_or_recompute_communities(
        &ir,
        Some(&legacy_first.cache_state),
        priornoesis_graph::CommunityPolicy::default(),
        &cfg,
    )
    .unwrap();
    assert!(!legacy_second.recomputed, "legacy second decision must reuse");
    let compact_second = priornoesis_graph::decide_or_recompute_compact(
        &store,
        &mut gov,
        Some(&legacy_first.cache_state),
        priornoesis_graph::CommunityPolicy::default(),
        &cfg,
    )
    .unwrap();
    assert!(!compact_second.recomputed(), "compact second decision must reuse like legacy");
    assert_eq!(compact_second.edge_delta(), legacy_second.edge_delta);
    assert_eq!(
        compact_second.assignment().community_names(), legacy_second.assignment.community_names.as_slice()
    );
}

#[test]
fn s2b_compact_negative_controls_detect_mutations() {
    let ir = python_fixture();

    // Mutation 1: semantic pair endpoint — remap the first edge's dst in the
    // compact store only; the projection graph must differ from baseline.
    {
        let mut gov = governor();
        let mut store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
        let baseline_graph =
            priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap().graph().clone();
        let first = store.edges.as_slice()[0];
        let alt_dst = store
            .nodes
            .as_slice()
            .iter()
            .position(|n| n.file_id != store.nodes.as_slice()[first.dst as usize].file_id)
            .expect("node in another file") as u32;
        store.edges.as_mut_slice()[0].dst = alt_dst;
        let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
        assert_ne!(
            proj.graph(), &baseline_graph,
            "semantic endpoint mutation must change the projection graph"
        );
    }

    // Mutation 2: structural parent identity — point the Go method node's
    // container (receiver "S") at a nonexistent name in the compact store
    // only; the cross-file receiver pair must disappear from the projection.
    #[cfg(feature = "lang-go")]
    {
        let go_ir = s2b_go_fixture();
        let mut gov = governor();
        let mut store = CompactGraphStore::from_legacy_graph_ir(&go_ir, &mut gov).unwrap();
        let baseline_graph =
            priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap().graph().clone();
        let target = store
            .nodes
            .as_slice()
            .iter()
            .position(|n| store.interner.get_str(n.name) == Some("M"))
            .expect("method M node");
        let bogus = store.interner.intern_str("no_such_receiver", &mut gov).unwrap();
        store.nodes.as_mut_slice()[target].container = Some(bogus);
        let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
        assert_ne!(
            proj.graph(), &baseline_graph,
            "structural parent mutation must change the projection graph"
        );
    }

    // Mutation 3: arithmetic bound — an overflow-inducing gamma must error
    // identically on both paths.
    {
        let cfg = priornoesis_graph::LeidenConfig {
            gamma_num: i128::MAX,
            gamma_den: 1,
            ..priornoesis_graph::LeidenConfig::default()
        };
        let legacy_err = priornoesis_graph::leiden::detect_communities(&ir, &cfg).unwrap_err();
        let mut gov = governor();
        let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
        let compact_err =
            priornoesis_graph::detect_communities_compact(&store, &mut gov, &cfg).unwrap_err();
        match compact_err {
            priornoesis_graph::CompactLeidenError::Leiden(inner) => {
                assert_eq!(format!("{legacy_err:?}"), format!("{inner:?}"))
            }
            other => panic!("expected Leiden arithmetic overflow, got {other:?}"),
        }
    }

    // Mutation 4: Go eligibility — removing Go ownership metadata from the
    // compact store must remove the cross-file receiver pair (projection
    // graph discriminator).
    #[cfg(feature = "lang-go")]
    {
        let go_ir = s2b_go_fixture();
        let mut gov = governor();
        let mut store = CompactGraphStore::from_legacy_graph_ir(&go_ir, &mut gov).unwrap();
        assert!(
            !store.go_ownership.is_empty(),
            "go fixture must populate ownership metadata for this control"
        );
        let baseline_graph =
            priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap().graph().clone();
        store.go_ownership.truncate(0);
        let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
        assert_ne!(
            proj.graph(), &baseline_graph,
            "go metadata removal must change the projection graph"
        );
    }
}

#[test]
fn s2b_compact_resource_admission_rejects_and_cleans_up() {
    let ir = python_fixture();
    let mut gov = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let mut tight = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: 16,
        ..ResourceBudgetConfig::default()
    });
    let result = priornoesis_graph::detect_communities_compact(
        &store,
        &mut tight,
        &priornoesis_graph::LeidenConfig::default(),
    );
    assert!(
        matches!(result, Err(priornoesis_graph::CompactLeidenError::Resource(_))),
        "tight governor must reject compact Leiden scratch, got {result:?}"
    );
    assert_eq!(
        tight.ledger_snapshot().managed_total_bytes,
        0,
        "rejected compact Leiden leaked managed reservations"
    );
}

#[test]
fn s2b_compact_generation_binding_rejects_mutated_and_wrong_stores() {
    use priornoesis_graph::CompactLeidenError;
    let cfg = priornoesis_graph::LeidenConfig::default();
    let ir = python_fixture();
    let fresh = |ir: &GraphIr| {
        let mut gov = governor();
        CompactGraphStore::from_legacy_graph_ir(ir, &mut gov).unwrap()
    };
    let mut gov = governor();
    let store = fresh(&ir);
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let assignment =
        priornoesis_graph::detect_communities_compact_with_projection(&store, &mut gov, &cfg, &proj)
            .unwrap();
    assert!(proj.verify_generation(&store).is_ok());
    assert!(assignment.verify_generation(&store).is_ok());

    let expect_mismatch = |a: &priornoesis_graph::CompactCommunityAssignment,
                           s: &CompactGraphStore,
                           label: &str| {
        assert!(
            matches!(a.verify_generation(s), Err(CompactLeidenError::GenerationMismatch)),
            "{label}: wrong/mutated store must be rejected"
        );
    };

    // Wrong store entirely.
    #[cfg(feature = "lang-go")]
    expect_mismatch(&assignment, &fresh(&s2b_go_fixture()), "wrong store");

    // Permuted node ids (same logical graph, different store indices).
    {
        let mut permuted = fresh(&ir);
        let n = permuted.nodes.len();
        let new_pos: Vec<u32> = (0..n as u32).map(|i| (n as u32 - 1 - i) as u32).collect();
        let old: Vec<_> = permuted.nodes.as_slice().to_vec();
        for (old_idx, rec) in old.iter().enumerate() {
            permuted.nodes.as_mut_slice()[new_pos[old_idx] as usize] = *rec;
        }
        for e in permuted.edges.as_mut_slice().iter_mut() {
            e.src = new_pos[e.src as usize];
            e.dst = new_pos[e.dst as usize];
        }
        expect_mismatch(&assignment, &permuted, "permuted node ids");
        assert!(matches!(
            proj.verify_generation(&permuted),
            Err(CompactLeidenError::GenerationMismatch)
        ));
    }

    // Same counts, changed canonical identity (node name mutation).
    {
        let mut mutated = fresh(&ir);
        let changed = mutated.interner.intern_str("changed_name", &mut governor()).unwrap();
        mutated.nodes.as_mut_slice()[0].name = changed;
        expect_mismatch(&assignment, &mutated, "changed node identity");
    }

    // Same identities, changed semantic topology (edge endpoint remap).
    {
        let mut mutated = fresh(&ir);
        let alt = mutated
            .nodes
            .as_slice()
            .iter()
            .position(|n| {
                mutated.interner.get_str(n.name) == Some("callee")
            })
            .unwrap() as u32;
        mutated.edges.as_mut_slice()[0].dst = alt;
        expect_mismatch(&assignment, &mutated, "changed topology");
    }

    // Changed structural-parent input (container mutation).
    {
        let mut mutated = fresh(&ir);
        let bogus = mutated.interner.intern_str("no_such_container", &mut governor()).unwrap();
        let target = mutated
            .nodes
            .as_slice()
            .iter()
            .position(|n| mutated.interner.get_str(n.name) == Some("caller"))
            .unwrap();
        mutated.nodes.as_mut_slice()[target].container = Some(bogus);
        expect_mismatch(&assignment, &mutated, "changed structural parent");
    }

    // Mutation after creation, on the very same store object.
    {
        let mut live = fresh(&ir);
        let live_assignment =
            priornoesis_graph::detect_communities_compact(&live, &mut governor(), &cfg).unwrap();
        assert!(live_assignment.verify_generation(&live).is_ok());
        live.edges.as_mut_slice()[0].dst = 0;
        expect_mismatch(&live_assignment, &live, "post-creation mutation");
    }

    // Go eligibility mutation.
    #[cfg(feature = "lang-go")]
    {
        let go_ir = s2b_go_fixture();
        let mut gov2 = governor();
        let go_store = CompactGraphStore::from_legacy_graph_ir(&go_ir, &mut gov2).unwrap();
        let go_assignment =
            priornoesis_graph::detect_communities_compact(&go_store, &mut gov2, &cfg).unwrap();
        assert!(go_assignment.verify_generation(&go_store).is_ok());
        let mut mutated = CompactGraphStore::from_legacy_graph_ir(&go_ir, &mut gov2).unwrap();
        assert!(!mutated.go_ownership.is_empty());
        mutated.go_ownership.as_mut_slice()[0].is_test_file ^= 1;
        expect_mismatch(&go_assignment, &mutated, "changed go eligibility");
    }

    // Empty stores: identical content verifies (harmless), different content rejects.
    {
        let empty_a = fresh(&GraphIr::default());
        let empty_b = fresh(&GraphIr::default());
        let empty_assignment =
            priornoesis_graph::detect_communities_compact(&empty_a, &mut governor(), &cfg).unwrap();
        assert!(empty_assignment.verify_generation(&empty_b).is_ok());
        expect_mismatch(&empty_assignment, &store, "empty vs non-empty");
    }
}

#[cfg(feature = "lang-go")]
#[test]
fn s2b_compact_go_receiver_discriminators_match_legacy() {
    let cases: Vec<(&str, BTreeMap<String, Vec<u8>>)> = vec![
        (
            "ambiguous owner",
            BTreeMap::from([
                ("go/p/a.go".into(), b"package p\ntype S struct{}\n".to_vec()),
                ("go/p/c.go".into(), b"package p\ntype S struct{}\n".to_vec()),
                (
                    "go/p/b.go".into(),
                    b"package p\nfunc (s S) M() int { return 1 }\n".to_vec(),
                ),
            ]),
        ),
        (
            "owner only in white-box test file",
            BTreeMap::from([
                (
                    "go/p/a_test.go".into(),
                    b"package p\ntype S struct{}\n".to_vec(),
                ),
                (
                    "go/p/b.go".into(),
                    b"package p\nfunc (s S) M() int { return 1 }\n".to_vec(),
                ),
            ]),
        ),
        (
            "build constraint on method file",
            BTreeMap::from([
                ("go/p/a.go".into(), b"package p\ntype S struct{}\n".to_vec()),
                (
                    "go/p/b.go".into(),
                    b"//go:build ignore\n\npackage p\nfunc (s S) M() int { return 1 }\n".to_vec(),
                ),
            ]),
        ),
        (
            "parse error in method file",
            BTreeMap::from([
                ("go/p/a.go".into(), b"package p\ntype S struct{}\n".to_vec()),
                (
                    "go/p/b.go".into(),
                    b"package p\nfunc (s S) M( {\n".to_vec(),
                ),
            ]),
        ),
        (
            "unsupported owner kind",
            BTreeMap::from([
                ("go/p/a.go".into(), b"package p\nfunc S() int { return 1 }\n".to_vec()),
                (
                    "go/p/b.go".into(),
                    b"package p\nfunc (s S) M() int { return 1 }\n".to_vec(),
                ),
            ]),
        ),
    ];
    for (label, sources) in cases {
        let ir = priornoesis_graph::GoGraphBuilder::build_full_from_map(&sources)
            .unwrap()
            .into_graph();
        s2b_assert_detect_parity(&ir, label);
        // Projection graph must also match exactly.
        let (keys, legacy_graph, _) = priornoesis_graph::leiden::project_graph_ir(&ir).unwrap();
        let _ = keys;
        let mut gov = governor();
        let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
        let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
        assert_eq!(proj.graph(), &legacy_graph, "{label}: projection graph parity");
    }

    // Missing ownership metadata for the method file (both sides mutated
    // identically): parity must hold in the fallback behavior.
    let mut ir = s2b_go_fixture();
    let method_file = "go/p/b.go";
    ir.go_file_ownership_meta.remove(method_file);
    s2b_assert_detect_parity(&ir, "missing metadata for method file");
}

#[test]
fn s2b_compact_hysteresis_scenarios_match_legacy() {
    let cfg = priornoesis_graph::LeidenConfig::default();
    let compare = |ir: &GraphIr,
                   cached: Option<&priornoesis_graph::CommunityCacheState>,
                   policy: priornoesis_graph::CommunityPolicy,
                   label: &str| {
        let legacy = priornoesis_graph::leiden::decide_or_recompute_communities(
            ir, cached, policy, &cfg,
        )
        .unwrap();
        let mut gov = governor();
        let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov).unwrap();
        let compact = priornoesis_graph::decide_or_recompute_compact(
            &store, &mut gov, cached, policy, &cfg,
        )
        .unwrap();
        assert_eq!(compact.recomputed(), legacy.recomputed, "{label}: recomputed");
        assert_eq!(compact.edge_delta(), legacy.edge_delta, "{label}: delta");
        assert_eq!(compact.baseline_edges(), legacy.baseline_edges, "{label}: baseline");
        assert_eq!(compact.cache_state(), &legacy.cache_state, "{label}: cache state");
        assert_eq!(
            compact.assignment().community_names(),
            legacy.assignment.community_names.as_slice(),
            "{label}: names"
        );
        let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
        assert_eq!(
            s2b_compact_mapping(&store, &proj, compact.assignment()),
            s2b_legacy_mapping(&legacy.assignment),
            "{label}: assignment mapping"
        );
        for (fid, path) in ir.files.keys().enumerate() {
            assert_eq!(
                compact.assignment().file_communities()[fid],
                legacy.assignment.file_communities[path],
                "{label}: file {path}"
            );
        }
    };

    let ir = python_fixture();
    let first = priornoesis_graph::leiden::decide_or_recompute_communities(
        &ir,
        None,
        priornoesis_graph::CommunityPolicy::default(),
        &cfg,
    )
    .unwrap();
    let cache = first.cache_state.clone();

    // Identical cache reuse.
    compare(
        &ir,
        Some(&cache),
        priornoesis_graph::CommunityPolicy::default(),
        "identical reuse",
    );

    // Below-threshold delta under a permissive policy: one extra semantic
    // edge (callee -> caller) in the new graph.
    let mut ir_below = ir.clone();
    {
        let (src, dst) = {
            let caller = ir_below
                .nodes
                .keys()
                .find(|k| k.contains("caller"))
                .unwrap()
                .clone();
            let callee = ir_below
                .nodes
                .keys()
                .find(|k| k.contains("callee"))
                .unwrap()
                .clone();
            (callee, caller)
        };
        ir_below.edges.insert(std::sync::Arc::new(priornoesis_graph::ir::IrEdge::new(
            src,
            dst,
            priornoesis_graph::RelationKind::Calls,
            priornoesis_graph::ir::EdgeProvenanceKind::LexicalDirectCall,
            "pkg/b.py",
            1,
            vec!["extra".into()],
        )));
    }
    compare(
        &ir_below,
        Some(&cache),
        priornoesis_graph::CommunityPolicy::IncrementalHysteresis { threshold_bps: 10_000 },
        "below threshold (permissive)",
    );

    // Above-threshold delta under the default policy: all edges removed.
    let mut ir_above = ir.clone();
    ir_above.edges.clear();
    compare(
        &ir_above,
        Some(&cache),
        priornoesis_graph::CommunityPolicy::default(),
        "above threshold",
    );

    // Same-count node identity replacement (callee -> callee2 everywhere).
    let mut ir_replaced = ir.clone();
    {
        let old_key = ir_replaced
            .nodes
            .keys()
            .find(|k| k.contains("callee"))
            .unwrap()
            .clone();
        let mut node = (**ir_replaced.nodes.get(&old_key).unwrap()).clone();
        node.canonical_key = old_key.replace("callee", "callee2");
        node.name = "callee2".into();
        node.qualified_name = "callee2".into();
        ir_replaced.nodes.remove(&old_key);
        ir_replaced.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node));
        let new_key = old_key.replace("callee", "callee2");
        let edges: Vec<_> = ir_replaced
            .edges
            .iter()
            .map(|e| {
                let mut c = (**e).clone();
                if c.dst == old_key {
                    c.dst = new_key.clone();
                }
                if c.src == old_key {
                    c.src = new_key.clone();
                }
                std::sync::Arc::new(c)
            })
            .collect();
        ir_replaced.edges = edges.into_iter().collect();
    }
    compare(
        &ir_replaced,
        Some(&cache),
        priornoesis_graph::CommunityPolicy::default(),
        "same-count identity replacement",
    );

    // Cached partition failing connectivity: force one community.
    let mut tampered = cache.clone();
    for c in tampered.baseline_node_communities.iter_mut() {
        *c = 0;
    }
    compare(
        &ir,
        Some(&tampered),
        priornoesis_graph::CommunityPolicy::default(),
        "connectivity failure recomputes",
    );

    // ForceRecompute policy.
    compare(
        &ir,
        Some(&cache),
        priornoesis_graph::CommunityPolicy::ForceRecompute,
        "force recompute",
    );

    #[cfg(feature = "lang-go")]
    {
        // Go structural-fingerprint change: same keys, method container changed
        // from the receiver type to a nonexistent name in the new graph.
        let go_ir = s2b_go_fixture();
        let go_first = priornoesis_graph::leiden::decide_or_recompute_communities(
            &go_ir,
            None,
            priornoesis_graph::CommunityPolicy::default(),
            &cfg,
        )
        .unwrap();
        let mut go_ir2 = go_ir.clone();
        {
            let key = go_ir2
                .nodes
                .keys()
                .find(|k| {
                    let n = go_ir2.nodes.get(*k).unwrap();
                    n.name == "M" && n.kind == "method"
                })
                .expect("method node")
                .clone();
            let node = std::sync::Arc::make_mut(go_ir2.nodes.get_mut(&key).unwrap());
            node.container = Some("NoSuchType".into());
        }
        compare(
            &go_ir2,
            Some(&go_first.cache_state),
            priornoesis_graph::CommunityPolicy::default(),
            "go structural fingerprint change",
        );
    }
}

#[test]
fn s2b_compact_handoff_releases_computational_structures() {
    let ir = python_fixture();
    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let pairs_before = proj.struct_pairs_iter().count();
    assert!(pairs_before > 0);
    let transient_with_proj = gov.ledger_snapshot().transient_working_bytes;
    assert!(transient_with_proj > 0);
    let handoff = proj.into_handoff(&store);
    let transient_after = gov.ledger_snapshot().transient_working_bytes;
    assert!(
        transient_after < transient_with_proj,
        "handoff must release the graph-construction guard reservation (before={transient_with_proj}, after={transient_after})"
    );
    assert_eq!(handoff.struct_pairs().len(), pairs_before);
    assert!(handoff
        .struct_pairs_iter()
        .all(|(u, v)| u < handoff.node_count() as usize && v < handoff.node_count() as usize));
    handoff.verify_generation(&store).unwrap();
    drop(handoff);
    assert_eq!(
        gov.ledger_snapshot().transient_working_bytes,
        0,
        "handoff drop must release retained managed reservations"
    );
}

#[test]
fn s2b_compact_long_identity_resource_bound() {
    // One node carries a 6000-char container, so its derived qualified name
    // and label are ~6 KiB each. Admission must account for actual string
    // lengths, not record counts alone: a budget sized by the record-count
    // formula must reject, and a budget including the variable bound must pass.
    let long_container = "C".repeat(6000);
    let mut ir = GraphIr::default();
    ir.files.insert("a.py".into(), s2a_summary("a.py", "a"));
    let mut module = s2a_node("a.py::<module>#module", "a.py", "a", "<module>");
    module.identity_kind = priornoesis_graph::ir::NodeIdentityKind::Module;
    module.kind = "module".into();
    module.start_line = 1;
    module.end_line = 1;
    ir.nodes.insert(module.canonical_key.clone(), std::sync::Arc::new(module));
    let mut func = s2a_node("a.py::f#function", "a.py", "a", "f");
    func.container = Some(long_container.clone());
    func.qualified_name = format!("{long_container}.f");
    func.start_line = 1;
    func.end_line = 1;
    ir.nodes.insert(func.canonical_key.clone(), std::sync::Arc::new(func));

    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov_cnv).unwrap();
    let n = store.nodes.len() as u64;
    let e = store.edges.len() as u64;
    // Recompute the variable-length bound with the implementation formula.
    let mut var_bytes: u64 = 0;
    for rec in store.nodes.as_slice() {
        let name = store.interner.get_str(rec.name).unwrap();
        let (clen, has_c) = match rec.container {
            Some(id) => (store.interner.get_str(id).unwrap().len(), true),
            None => (0, false),
        };
        let qlen = match rec.qname_override {
            Some(id) => store.interner.get_str(id).unwrap().len(),
            None => {
                if has_c {
                    clen + 1 + name.len()
                } else {
                    name.len()
                }
            }
        };
        let path = store
            .interner
            .get_str(store.files.as_slice()[rec.file_id as usize].path)
            .unwrap();
        let suffix = store.interner.get_str(rec.key_suffix).unwrap();
        let canon_len = match rec.canonical_override {
            Some(id) => store.interner.get_str(id).unwrap().len(),
            None => {
                if rec.flags & priornoesis_graph::compact_ir::NODE_FLAG_NON_PREFIX_KEY != 0 {
                    suffix.len()
                } else {
                    path.len() + 2 + suffix.len()
                }
            }
        };
        let label_len = if rec.flags & priornoesis_graph::compact_ir::NODE_FLAG_MODULE != 0 {
            path.len()
        } else if has_c {
            clen + 1 + name.len()
        } else {
            name.len()
        };
        var_bytes += (qlen as u64 + 72) + (canon_len as u64 + 24) + (label_len as u64 + 24);
    }
    assert!(var_bytes > 4096, "fixture must carry a large variable bound, got {var_bytes}");
    let old_est = 512 * (n + e) + 512 * n + 1024;
    let managed_vecs = 8 * n + 48;

    let mut tight = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: old_est + managed_vecs + 512,
        ..ResourceBudgetConfig::default()
    });
    let rejected = priornoesis_graph::detect_communities_compact(
        &store,
        &mut tight,
        &priornoesis_graph::LeidenConfig::default(),
    );
    assert!(
        matches!(rejected, Err(priornoesis_graph::CompactLeidenError::Resource(_))),
        "record-count-only budget must reject long identities, got {rejected:?}"
    );
    assert_eq!(tight.ledger_snapshot().managed_total_bytes, 0);

    let mut enough = ResourceGovernor::new(ResourceBudgetConfig {
        max_managed_allocation_bytes: old_est + var_bytes + managed_vecs + 16_384,
        ..ResourceBudgetConfig::default()
    });
    let accepted = priornoesis_graph::detect_communities_compact(
        &store,
        &mut enough,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    assert_eq!(accepted.community_count(), 1);
}

#[test]
fn s2b_compact_retained_output_reservation() {
    // Successful detect: transient reservations (including the retained
    // names guard) are held while the assignment lives and released on drop.
    let ir = python_fixture();
    let mut gov_cnv = governor();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov_cnv).unwrap();
    let mut gov = governor();
    let assignment = priornoesis_graph::detect_communities_compact(
        &store,
        &mut gov,
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let while_alive = gov.ledger_snapshot().transient_working_bytes;
    assert!(while_alive > 0, "retained output reservations must be held while alive");
    drop(assignment);
    assert_eq!(
        gov.ledger_snapshot().transient_working_bytes, 0,
        "dropping the assignment must release its reservations"
    );

    // Recompute decision: cache-state reservation is held while the decision
    // lives and released on drop.
    let decision = priornoesis_graph::decide_or_recompute_compact(
        &store,
        &mut gov,
        None,
        priornoesis_graph::CommunityPolicy::default(),
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    assert!(decision.recomputed());
    assert!(gov.ledger_snapshot().transient_working_bytes > 0);
    drop(decision);
    assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);

    // Reuse decision: cloned cache state is likewise reservation-backed.
    let first = priornoesis_graph::decide_or_recompute_compact(
        &store,
        &mut gov,
        None,
        priornoesis_graph::CommunityPolicy::default(),
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    let reused = priornoesis_graph::decide_or_recompute_compact(
        &store,
        &mut gov,
        Some(first.cache_state()),
        priornoesis_graph::CommunityPolicy::default(),
        &priornoesis_graph::LeidenConfig::default(),
    )
    .unwrap();
    assert!(!reused.recomputed());
    assert!(gov.ledger_snapshot().transient_working_bytes > 0);
    drop(reused);
    drop(first);
    assert_eq!(gov.ledger_snapshot().transient_working_bytes, 0);
}
