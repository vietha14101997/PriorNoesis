#![cfg(all(
    feature = "lang-python",
    feature = "lang-go",
    feature = "lang-java",
    feature = "compact-test-support"
))]
//! S2B comparative measurement, one workload and one mode per process.
//! Usage: bench_s2b_direct <legacy|compact> <small|mixed|scaled|go_receiver|dense_group>
//!
//! Phases are timed and printed separately: fixture construction, test-only
//! conversion (compact mode), consumer execution, equivalence digest,
//! handoff retention, and cleanup. Compact mode drops the legacy GraphIr
//! before consumer execution, so whole-process RSS from the wrapper
//! (`/usr/bin/time -l`) is reported only as a whole-process observation,
//! never as consumer memory. Both modes use the current FlatAdj algorithmic
//! core; the accepted predecessor (Vec<Vec> adjacency) is not rebuilt or
//! compared here, and no FlatAdj-attributable improvement is claimed.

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

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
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

fn workload(name: &str) -> GraphIr {
    match name {
        "small" => python_ir(),
        "mixed" => mixed_ir(),
        "scaled" => scaled_ir(),
        "go_receiver" => go_ir(),
        "dense_group" => dense_ir(),
        other => panic!("unknown workload {other}"),
    }
}

fn digest_put(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "legacy".into());
    let name = std::env::args().nth(2).unwrap_or_else(|| "small".into());
    assert!(mode == "legacy" || mode == "compact", "mode must be legacy|compact");
    let cfg = priornoesis_graph::LeidenConfig::default();

    let t_fix = Instant::now();
    let ir = workload(&name);
    let nodes = ir.nodes.len();
    let edges = ir.edges.len();
    println!(
        "PHASE fixture workload={name} mode={mode} wall_ms={}",
        ms(t_fix)
    );

    if mode == "legacy" {
        let t = Instant::now();
        let out = priornoesis_graph::leiden::detect_communities(&ir, &cfg).unwrap();
        let wall = ms(t);
        // Exact equivalence digest over canonical mapping + file assignments.
        let mut h = blake3::Hasher::new();
        for (key, cid) in out
            .canonical_node_keys
            .iter()
            .zip(out.node_communities_vec.iter())
        {
            digest_put(&mut h, key);
            h.update(&cid.to_le_bytes());
        }
        for (path, cid) in &out.file_communities {
            digest_put(&mut h, path);
            h.update(&cid.to_le_bytes());
        }
        println!(
            "WORKLOAD {name} mode=legacy nodes={nodes} edges={edges} communities={} wall_ms={wall} digest={}",
            out.community_count,
            hex::encode(h.finalize().as_bytes())
        );
        return;
    }

    // Compact: conversion is test-only overhead, timed and reported apart.
    let mut gov_cnv = gov();
    let t = Instant::now();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov_cnv).unwrap();
    let conv_wall = ms(t);
    let snap = gov_cnv.ledger_snapshot();
    println!(
        "CONVERSION {name} mode=compact nodes={nodes} edges={edges} wall_ms={conv_wall} managed={} persistent={} peak_managed={}",
        snap.managed_total_bytes, snap.persistent_graph_bytes, snap.peak_managed_total_bytes
    );
    drop(ir);
    println!("PHASE drop_legacy_ir workload={name} mode=compact done=true");

    let mut gov = gov();
    let t = Instant::now();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let proj_wall = ms(t);
    let struct_pairs = proj.struct_pairs_iter().count();
    let semantic_pairs = proj.semantic_pairs_iter().count();
    let t = Instant::now();
    let out =
        priornoesis_graph::detect_communities_compact_with_projection(&store, &mut gov, &cfg, &proj)
            .unwrap();
    let wall = ms(t);
    let snap = gov.ledger_snapshot();
    println!(
        "WORKLOAD {name} mode=compact nodes={nodes} edges={edges} struct_pairs={struct_pairs} semantic_pairs={semantic_pairs} communities={} projection_wall_ms={proj_wall} consumer_wall_ms={wall} managed={} peak_transient={} transient_after={}",
        out.community_count(),
        snap.managed_total_bytes,
        snap.peak_transient_working_bytes,
        snap.transient_working_bytes
    );

    // Equivalence digest (outside consumer timing).
    let mut h = blake3::Hasher::new();
    for &sidx in proj.canonical_order() {
        let rec = &store.nodes.as_slice()[sidx as usize];
        let key = match rec.canonical_override {
            Some(id) => store.interner.get_str(id).unwrap().to_string(),
            None => {
                let suffix = store.interner.get_str(rec.key_suffix).unwrap();
                if rec.flags & priornoesis_graph::compact_ir::NODE_FLAG_NON_PREFIX_KEY != 0 {
                    suffix.to_string()
                } else {
                    let path = store
                        .interner
                        .get_str(store.files.as_slice()[rec.file_id as usize].path)
                        .unwrap();
                    format!("{path}::{suffix}")
                }
            }
        };
        digest_put(&mut h, &key);
        h.update(&out.node_communities()[sidx as usize].to_le_bytes());
    }
    let mut file_ids: Vec<u32> = (0..store.files.len() as u32).collect();
    file_ids.sort_by(|&a, &b| {
        store
            .interner
            .get_str(store.files.as_slice()[a as usize].path)
            .unwrap()
            .cmp(store.interner.get_str(store.files.as_slice()[b as usize].path).unwrap())
    });
    for fid in file_ids {
        digest_put(
            &mut h,
            store
                .interner
                .get_str(store.files.as_slice()[fid as usize].path)
                .unwrap(),
        );
        h.update(&out.file_communities()[fid as usize].to_le_bytes());
    }
    println!(
        "EQUIV workload={name} mode=compact digest={}",
        hex::encode(h.finalize().as_bytes())
    );

    // Handoff retention phase: release computational structures, keep pairs.
    let t = Instant::now();
    let handoff = proj.into_handoff(&store);
    let handoff_wall = ms(t);
    handoff.verify_generation(&store).unwrap();
    let snap = gov.ledger_snapshot();
    println!(
        "HANDOFF workload={name} mode=compact struct_pairs={} wall_ms={handoff_wall} managed={} transient_after_handoff={}",
        handoff.struct_pairs().len(),
        snap.managed_total_bytes,
        snap.transient_working_bytes
    );
    drop(out);
    drop(handoff);
    drop(store);
    let snap = gov.ledger_snapshot();
    println!(
        "CLEANUP workload={name} mode=compact transient_after_drop={}",
        snap.transient_working_bytes
    );
}
