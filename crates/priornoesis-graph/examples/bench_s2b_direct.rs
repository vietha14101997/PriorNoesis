#![cfg(all(
    feature = "lang-python",
    feature = "lang-go",
    feature = "lang-java",
    feature = "compact-test-support"
))]
//! S2B comparative measurement: legacy vs compact-native Leiden on identical
//! logical workloads, one workload mode per process invocation.
//! Usage: bench_s2b_direct <legacy|compact>

use priornoesis_graph::compact_ir::CompactGraphStore;
use priornoesis_graph::ir::{
    EdgeProvenanceKind, FileIrSummary, GraphIr, IrEdge, IrNode, IrResolutionCompleteness,
    NodeIdentityKind,
};
use priornoesis_graph::resource::{ResourceBudgetConfig, ResourceGovernor};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

fn gov() -> ResourceGovernor {
    ResourceGovernor::new(ResourceBudgetConfig::default())
}

fn python_ir() -> GraphIr {
    let sources = BTreeMap::from([
        (
            "pkg/a.py".to_string(),
            b"import pkg.b\nimport definitely_missing_module_xyz\ndef caller():\n    return pkg.b.callee()\n".to_vec(),
        ),
        ("pkg/b.py".to_string(), b"def callee():\n    return 1\n".to_vec()),
    ]);
    priornoesis_graph::PythonGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

fn mixed_ir() -> GraphIr {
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
    priornoesis_graph::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources,
        &BTreeMap::new(),
    )
    .unwrap()
    .into_graph()
}

fn scaled_ir() -> GraphIr {
    let mut ir = GraphIr::default();
    let files = 120usize;
    let per_file = 8usize;
    for f in 0..files {
        let path = format!("scaled/f{f}.py");
        ir.files.insert(
            path.clone(),
            FileIrSummary {
                rel_path: path.clone(),
                module_name: format!("f{f}"),
                content_blake3: "00".repeat(32),
                body_fp: "11".repeat(16),
                resolution_fp: "22".repeat(16),
                resolution_completeness: IrResolutionCompleteness::Complete,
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
            },
        );
        let module_key = format!("{path}::<module>#module");
        ir.nodes.insert(
            module_key.clone(),
            Arc::new(IrNode {
                canonical_key: module_key,
                file_path: path.clone(),
                module_name: format!("f{f}"),
                container: None,
                name: "<module>".into(),
                qualified_name: format!("f{f}"),
                kind: "module".into(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: priornoesis_graph::ir::IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "22".repeat(16),
                docstring: None,
            }),
        );
        for j in 0..per_file {
            let key = format!("{path}::fn{j}#function");
            ir.nodes.insert(
                key.clone(),
                Arc::new(IrNode {
                    canonical_key: key.clone(),
                    file_path: path.clone(),
                    module_name: format!("f{f}"),
                    container: None,
                    name: format!("fn{j}"),
                    qualified_name: format!("fn{j}"),
                    kind: "function".into(),
                    start_line: 2,
                    end_line: 3,
                    identity_kind: NodeIdentityKind::Symbol,
                    identity_stability: priornoesis_graph::ir::IrIdentityStability::DurableCanonical,
                    has_parse_error: false,
                    ast_v2_fp: None,
                    resolution_fp: "22".repeat(16),
                    docstring: None,
                }),
            );
            let next_file = (f + 1) % files;
            let dst = format!("scaled/f{next_file}.py::fn{j}#function");
            ir.edges.insert(Arc::new(IrEdge::new(
                key,
                dst,
                priornoesis_graph::RelationKind::Calls,
                EdgeProvenanceKind::LexicalDirectCall,
                path.clone(),
                2,
                vec![],
            )));
        }
    }
    ir.dependencies.rebuild_from_forward();
    ir
}

fn go_ir() -> GraphIr {
    let sources = BTreeMap::from([
        ("go/p/a.go".to_string(), b"package p\ntype S struct{}\n".to_vec()),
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
    priornoesis_graph::GoGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

fn dense_ir() -> GraphIr {
    let mut sources = BTreeMap::new();
    for i in 0..120usize {
        sources.insert(
            format!("src/p/C{i}.java"),
            format!(
                "package p;\npublic class C{i} {{ public int m{i}() {{ return {i}; }} }}\n"
            )
            .into_bytes(),
        );
    }
    priornoesis_graph::JavaGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "legacy".into());
    assert!(mode == "legacy" || mode == "compact", "mode must be legacy|compact");
    let cfg = priornoesis_graph::LeidenConfig::default();
    let workloads: Vec<(&str, GraphIr)> = vec![
        ("small", python_ir()),
        ("mixed", mixed_ir()),
        ("scaled", scaled_ir()),
        ("go_receiver", go_ir()),
        ("dense_group", dense_ir()),
    ];
    for (name, ir) in &workloads {
        let nodes = ir.nodes.len();
        let edges = ir.edges.len();
        if mode == "legacy" {
            let t = Instant::now();
            let out = priornoesis_graph::leiden::detect_communities(ir, &cfg).unwrap();
            let wall = t.elapsed();
            println!(
                "WORKLOAD {name} mode=legacy nodes={nodes} edges={edges} communities={} wall_ms={} managed=unavailable peak_transient=unavailable",
                out.community_count,
                wall.as_secs_f64() * 1000.0
            );
        } else {
            let mut gov_cnv = gov();
            let t = Instant::now();
            let store = CompactGraphStore::from_legacy_graph_ir(ir, &mut gov_cnv).unwrap();
            let conv_wall = t.elapsed();
            let snap = gov_cnv.ledger_snapshot();
            println!(
                "CONVERSION {name} mode=compact nodes={nodes} edges={edges} wall_ms={} managed={} persistent={} peak_managed={}",
                conv_wall.as_secs_f64() * 1000.0,
                snap.managed_total_bytes,
                snap.persistent_graph_bytes,
                snap.peak_managed_total_bytes
            );
            let mut gov = gov();
            let t = Instant::now();
            let out = priornoesis_graph::detect_communities_compact(&store, &mut gov, &cfg).unwrap();
            let wall = t.elapsed();
            let snap = gov.ledger_snapshot();
            println!(
                "WORKLOAD {name} mode=compact nodes={nodes} edges={edges} communities={} wall_ms={} managed={} peak_transient={} transient_after={}",
                out.community_count(),
                wall.as_secs_f64() * 1000.0,
                snap.managed_total_bytes,
                snap.peak_transient_working_bytes,
                snap.transient_working_bytes
            );
            drop(out);
            let snap_after = gov.ledger_snapshot();
            println!(
                "CLEANUP {name} mode=compact transient_after_drop={}",
                snap_after.transient_working_bytes
            );
        }
    }
}
