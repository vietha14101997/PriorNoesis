#![cfg(all(
    feature = "lang-python",
    feature = "lang-go",
    feature = "lang-java",
    feature = "compact-test-support"
))]
//! S2C direct-CSR comparative measurement, one workload and one mode per process.
//! Usage: bench_s2c_direct <legacy|compact> <small|mixed|scaled|go_receiver|dense_group>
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
use priornoesis_graph::resource::{
    CapacityClass, ExperimentalWatchdogConfig, ResourceBudgetConfig, ResourceGovernor,
};
use priornoesis_graph::{
    CsrGraphSnapshot, CsrHeaderMetadata, compile_compact_store_to_csr_with_handoff,
    compile_graph_ir_to_csr_with_communities,
    serialize_framed_snapshot_to_seekable_writer_for_test, validate_framed_snapshot,
};
use std::collections::BTreeMap;
use std::io::{Read, Seek, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn campaign_budget_config() -> ResourceBudgetConfig {
    ResourceBudgetConfig {
        max_working_buffer_bytes: 134_217_728,
        target_process_footprint_bytes: 536_870_912,
        hard_process_footprint_bytes: 1_073_741_824,
        max_managed_allocation_bytes: 268_435_456,
        max_disk_bytes: 268_435_456,
        ..ResourceBudgetConfig::default()
    }
}

fn gov() -> ResourceGovernor {
    ResourceGovernor::new(campaign_budget_config())
}

fn print_resource_config(mode: &str) {
    let c = campaign_budget_config();
    println!(
        "RESOURCE_CONFIG mode={mode} max_working_buffer_bytes={} max_managed_allocation_bytes={} max_disk_bytes={} target_process_footprint_bytes={} hard_process_footprint_bytes={}",
        c.max_working_buffer_bytes,
        c.max_managed_allocation_bytes,
        c.max_disk_bytes,
        c.target_process_footprint_bytes,
        c.hard_process_footprint_bytes
    );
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
                    symbol_resolution: "ast_v2_local".into(),
                    call_graph: "python_ast_v2_cross_file".into(),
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
                    identity_stability:
                        priornoesis_graph::ir::IrIdentityStability::DurableCanonical,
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

fn dense_ir() -> GraphIr {
    let mut sources = BTreeMap::new();
    for i in 0..120usize {
        sources.insert(
            format!("src/p/C{i}.java"),
            format!("package p;\npublic class C{i} {{ public int m{i}() {{ return {i}; }} }}\n")
                .into_bytes(),
        );
    }
    priornoesis_graph::JavaGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

fn index_density_ir() -> GraphIr {
    let mut sources = BTreeMap::new();
    for i in 0..8usize {
        let repeated = if i % 2 == 0 {
            "sharedAlphaHelper"
        } else {
            "sharedBetaHelper"
        };
        let unicode = if i % 3 == 0 {
            "caféRunner"
        } else {
            "plainRunner"
        };
        sources.insert(
            format!("idx_dense/pkg{i}/processor{i}.py"),
            format!(
                "class SharedContainer{i}:\n    def {repeated}(self):\n        return {i}\n\ndef camelCaseWorker{i}():\n    return sharedAlphaHelper\n\ndef {unicode}{i}():\n    return camelCaseWorker{i}\n\ndef uniqueTokenZeta{i}():\n    return sharedBetaHelper\n"
            ).into_bytes(),
        );
    }
    priornoesis_graph::PythonGraphBuilder::build_full_from_map(&sources)
        .unwrap()
        .into_graph()
}

#[derive(Debug, Clone, Copy)]
struct IndexStats {
    eligible_documents: u64,
    total_tokens: u64,
    distinct_vocabulary: u64,
    postings: u64,
}

fn index_stats(ir: &GraphIr) -> IndexStats {
    let mut eligible_documents = 0u64;
    let mut total_tokens = 0u64;
    let mut postings = 0u64;
    let mut vocab = std::collections::BTreeSet::new();
    for path in ir.files.keys() {
        let expected = format!("{path}::<module>#module");
        let nodes: Vec<_> = ir.nodes.values().filter(|n| n.file_path == *path).collect();
        let mut modules = 0usize;
        let mut valid = !nodes.is_empty();
        for n in &nodes {
            if n.identity_kind == NodeIdentityKind::Module {
                if n.kind != "module" || n.name != "<module>" || n.canonical_key != expected {
                    valid = false;
                    break;
                }
                modules += 1;
            }
        }
        if !valid || modules != 1 {
            continue;
        }
        eligible_documents += 1;
        let mut doc_terms = BTreeMap::<String, u64>::new();
        for tok in priornoesis_graph::tokenize_index_terms(path) {
            *doc_terms.entry(tok).or_insert(0) += 1;
        }
        for n in nodes {
            if n.identity_kind == NodeIdentityKind::Module {
                continue;
            }
            for tok in priornoesis_graph::tokenize_index_terms(&n.name) {
                *doc_terms.entry(tok).or_insert(0) += 1;
            }
            if let Some(container) = &n.container {
                for tok in priornoesis_graph::tokenize_index_terms(container) {
                    *doc_terms.entry(tok).or_insert(0) += 1;
                }
            }
        }
        total_tokens += doc_terms.values().sum::<u64>();
        postings += doc_terms.len() as u64;
        vocab.extend(doc_terms.keys().cloned());
    }
    IndexStats {
        eligible_documents,
        total_tokens,
        distinct_vocabulary: vocab.len() as u64,
        postings,
    }
}

fn workload(name: &str) -> GraphIr {
    match name {
        "small" => python_ir(),
        "mixed" => mixed_ir(),
        "scaled" => scaled_ir(),
        "go_receiver" => go_ir(),
        "dense_group" => dense_ir(),
        "index_density" => index_density_ir(),
        other => panic!("unknown workload {other}"),
    }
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

struct StreamObs {
    digest: String,
    serialized_bytes: usize,
    serialize_ms: f64,
    validate_ms: f64,
    disk_upper_bound_bytes: u64,
    logical_file_bytes: u64,
    allocated_disk_bytes: u64,
    validation_buffer_bytes: u64,
}

fn snapshot_capacity_sum(snapshot: &CsrGraphSnapshot) -> u64 {
    fn bytes<T>(v: &Vec<T>) -> u64 {
        (v.capacity() as u64).saturating_mul(std::mem::size_of::<T>() as u64)
    }
    bytes(&snapshot.string_arena)
        .saturating_add(bytes(&snapshot.files))
        .saturating_add(bytes(&snapshot.file_capabilities))
        .saturating_add(bytes(&snapshot.nodes))
        .saturating_add(bytes(&snapshot.out_offsets))
        .saturating_add(bytes(&snapshot.out_edges))
        .saturating_add(bytes(&snapshot.in_offsets))
        .saturating_add(bytes(&snapshot.in_edges))
        .saturating_add(bytes(&snapshot.terms))
        .saturating_add(bytes(&snapshot.term_idf_q16))
        .saturating_add(bytes(&snapshot.posting_offsets))
        .saturating_add(bytes(&snapshot.posting_file_ids))
        .saturating_add(bytes(&snapshot.posting_scores_q16))
        .saturating_add(bytes(&snapshot.community_names))
}

struct LimitedSeekWriter<'a> {
    inner: &'a mut std::fs::File,
    written: u64,
    limit: u64,
}

impl Write for LimitedSeekWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let projected = self.written.saturating_add(bytes.len() as u64);
        if projected > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "managed temporary disk admission would be exceeded",
            ));
        }
        let n = self.inner.write(bytes)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
impl Seek for LimitedSeekWriter<'_> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn serialize_validate_digest(
    snapshot: &CsrGraphSnapshot,
    stream_dir: &str,
    gov: &mut ResourceGovernor,
) -> StreamObs {
    std::fs::create_dir_all(stream_dir).unwrap();
    let upper = snapshot_capacity_sum(snapshot)
        .saturating_mul(4)
        .saturating_add(65_536);
    gov.try_admit_disk("s2c-streaming-temporary", upper)
        .unwrap();
    let mut result: Result<StreamObs, String> = (|| {
        let tmp = tempfile::NamedTempFile::new_in(stream_dir).map_err(|e| e.to_string())?;
        let mut file = tmp.reopen().map_err(|e| e.to_string())?;
        let t = Instant::now();
        {
            let mut limited = LimitedSeekWriter {
                inner: &mut file,
                written: 0,
                limit: upper,
            };
            serialize_framed_snapshot_to_seekable_writer_for_test(snapshot, &mut limited)
                .map_err(|e| format!("streaming serialization failed before validation: {e}"))?;
        }
        file.flush().map_err(|e| e.to_string())?;
        let serialize_ms = ms(t);
        let metadata = tmp.path().metadata().map_err(|e| e.to_string())?;
        let logical_file_bytes = metadata.len();
        #[cfg(unix)]
        let allocated_disk_bytes = {
            use std::os::unix::fs::MetadataExt;
            metadata.blocks().saturating_mul(512)
        };
        #[cfg(not(unix))]
        let allocated_disk_bytes = logical_file_bytes;

        gov.try_admit(
            CapacityClass::TransientWorking,
            "s2c-streaming-validation",
            "bounded-validation-input",
            logical_file_bytes,
        )
        .map_err(|e| format!("validation buffer admission failed: {e}"))?;
        let validation_result: Result<(Vec<u8>, String), String> = (|| {
            let mut input = tmp.reopen().map_err(|e| e.to_string())?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(logical_file_bytes as usize)
                .map_err(|_| "validation input reservation failed".to_string())?;
            let mut digest = blake3::Hasher::new();
            let mut chunk = [0u8; 65_536];
            loop {
                let n = input.read(&mut chunk).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                digest.update(&chunk[..n]);
                bytes.extend_from_slice(&chunk[..n]);
            }
            if bytes.len() as u64 != logical_file_bytes {
                return Err("streamed file length changed before validation".into());
            }
            Ok((bytes, hex::encode(digest.finalize().as_bytes())))
        })();
        let validation_result = validation_result.and_then(|(bytes, digest)| {
            let validation_buffer_bytes = bytes.len() as u64;
            let t = Instant::now();
            let validation_error = validate_framed_snapshot(&bytes, None)
                .err()
                .map(|e| format!("streamed frame validation failed: {e}"));
            let validate_ms = ms(t);
            drop(bytes);
            match validation_error {
                Some(err) => Err(err),
                None => Ok((digest, validation_buffer_bytes, validate_ms)),
            }
        });
        gov.release(CapacityClass::TransientWorking, logical_file_bytes)
            .map_err(|e| format!("validation admission release failed: {e}"))?;
        let (digest, validation_buffer_bytes, validate_ms) = validation_result?;
        let serialized_bytes = logical_file_bytes as usize;
        drop(file);
        drop(tmp);
        Ok(StreamObs {
            digest,
            serialized_bytes,
            serialize_ms,
            validate_ms,
            disk_upper_bound_bytes: upper,
            logical_file_bytes,
            allocated_disk_bytes,
            validation_buffer_bytes,
        })
    })();
    let release_result = gov.release_disk(upper);
    if let Err(e) = release_result {
        result = Err(format!("managed disk release failed: {e}"));
    }
    result.unwrap()
}

fn run_watchdog(args: &[String]) -> ! {
    let mode = args.get(2).expect("watchdog mode").clone();
    let name = args.get(3).expect("watchdog workload").clone();
    let stream_dir = args.get(4).expect("watchdog stream dir").clone();
    let exe = std::env::current_exe().unwrap();
    let mut cmd = std::process::Command::new(exe);
    cmd.arg(&mode).arg(&name).arg(&stream_dir);
    let cfg = ExperimentalWatchdogConfig {
        hard_physical_footprint_bytes: 1_073_741_824,
        poll_interval: Duration::from_millis(20),
        max_consecutive_measurement_failures: 20,
        max_execution_duration: Duration::from_secs(10),
    };
    let outcome =
        priornoesis_graph::resource::run_child_with_experimental_watchdog(&mut cmd, cfg).unwrap();
    let code = outcome.exit_status.and_then(|s| s.code()).unwrap_or(-1);
    println!(
        "WATCHDOG workload={name} mode={mode} hard_physical_footprint_bytes={} poll_ms=20 deadline_ms=10000 samples={} peak_resident_bytes={} peak_physical_footprint_bytes={} measurement_supported={} killed_by_watchdog={} deadline_exceeded={} child_exit={code}",
        cfg.hard_physical_footprint_bytes,
        outcome.samples,
        outcome.peak_resident_bytes,
        outcome.peak_physical_footprint_bytes,
        outcome.measurement_supported,
        outcome.killed_by_watchdog,
        outcome.deadline_exceeded
    );
    std::process::exit(if outcome.killed_by_watchdog { 70 } else { code });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|x| x == "watchdog") {
        run_watchdog(&args);
    }
    let mode = args.get(1).cloned().unwrap_or_else(|| "legacy".into());
    let name = args.get(2).cloned().unwrap_or_else(|| "small".into());
    let stream_dir = args
        .get(3)
        .cloned()
        .unwrap_or_else(|| "/tmp/priornoesis-s2c-stream".into());
    assert!(
        mode == "legacy" || mode == "compact",
        "mode must be legacy|compact"
    );
    print_resource_config(&mode);
    let cfg = priornoesis_graph::LeidenConfig::default();

    let t_fix = Instant::now();
    let ir = workload(&name);
    let nodes = ir.nodes.len();
    let edges = ir.edges.len();
    let stats = index_stats(&ir);
    println!(
        "PHASE fixture workload={name} mode={mode} wall_ms={}",
        ms(t_fix)
    );
    println!(
        "INDEX_STATS workload={name} mode={mode} eligible_documents={} total_tokens={} distinct_vocabulary={} postings={}",
        stats.eligible_documents, stats.total_tokens, stats.distinct_vocabulary, stats.postings
    );

    if mode == "legacy" {
        let mut gov = gov();
        let t = Instant::now();
        let communities = priornoesis_graph::leiden::detect_communities(&ir, &cfg).unwrap();
        let leiden_wall = ms(t);
        let community_count = communities.community_count;
        let t = Instant::now();
        let snapshot =
            compile_graph_ir_to_csr_with_communities(&ir, meta(), Some(&communities)).unwrap();
        let csr_wall = ms(t);
        let obs = serialize_validate_digest(&snapshot, &stream_dir, &mut gov);
        let snap = gov.ledger_snapshot();
        println!(
            "WORKLOAD {name} mode=legacy nodes={nodes} edges={edges} communities={community_count} leiden_wall_ms={leiden_wall} csr_wall_ms={csr_wall} serialize_wall_ms={} validate_wall_ms={} serialized_bytes={} digest={} managed={} peak_transient={} transient_after={} disk_upper_bound_bytes={} logical_file_bytes={} allocated_disk_bytes={} validation_buffer_bytes={} peak_disk_bytes={} serialization_scratch_managed_bytes=0 legacy_core_allocations=unmanaged",
            obs.serialize_ms,
            obs.validate_ms,
            obs.serialized_bytes,
            obs.digest,
            snap.managed_total_bytes,
            snap.peak_transient_working_bytes,
            snap.transient_working_bytes,
            obs.disk_upper_bound_bytes,
            obs.logical_file_bytes,
            obs.allocated_disk_bytes,
            obs.validation_buffer_bytes,
            snap.peak_disk_bytes
        );
        drop(snapshot);
        drop(communities);
        drop(ir);
        let snap = gov.ledger_snapshot();
        println!(
            "CLEANUP workload={name} mode=legacy done=true transient_after_drop={} disk_after_drop={}",
            snap.transient_working_bytes, snap.disk_bytes
        );
        return;
    }

    // Compact: conversion is test-only overhead, timed and reported apart. One
    // shared governor covers the simultaneously retained store, handoff,
    // assignment, direct CSR reservation, streaming disk admission and validation scratch.
    let mut gov = gov();
    let t = Instant::now();
    let store = CompactGraphStore::from_legacy_graph_ir(&ir, &mut gov).unwrap();
    let conv_wall = ms(t);
    let snap = gov.ledger_snapshot();
    println!(
        "CONVERSION {name} mode=compact nodes={nodes} edges={edges} wall_ms={conv_wall} managed={} persistent={} peak_managed={}",
        snap.managed_total_bytes, snap.persistent_graph_bytes, snap.peak_managed_total_bytes
    );
    drop(ir);
    println!("PHASE drop_legacy_ir workload={name} mode=compact done=true");

    let t = Instant::now();
    let proj = priornoesis_graph::project_compact_graph(&store, &mut gov).unwrap();
    let proj_wall = ms(t);
    let struct_pairs = proj.struct_pairs_iter().count();
    let semantic_pairs = proj.semantic_pairs_iter().count();
    let t = Instant::now();
    let assignment = priornoesis_graph::detect_communities_compact_with_projection(
        &store, &mut gov, &cfg, &proj,
    )
    .unwrap();
    let leiden_wall = ms(t);
    let handoff = proj.into_handoff(&store);
    handoff.verify_generation(&store).unwrap();
    let snap_after_handoff = gov.ledger_snapshot();

    let t = Instant::now();
    let compilation =
        compile_compact_store_to_csr_with_handoff(&store, meta(), &assignment, &handoff, &mut gov)
            .unwrap();
    let csr_wall = ms(t);
    let obs = serialize_validate_digest(compilation.snapshot(), &stream_dir, &mut gov);
    let snap = gov.ledger_snapshot();
    println!(
        "WORKLOAD {name} mode=compact nodes={nodes} edges={edges} struct_pairs={struct_pairs} semantic_pairs={semantic_pairs} communities={} projection_wall_ms={proj_wall} leiden_wall_ms={leiden_wall} csr_wall_ms={csr_wall} serialize_wall_ms={} validate_wall_ms={} serialized_bytes={} managed={} peak_transient={} transient_after={} digest={} disk_upper_bound_bytes={} logical_file_bytes={} allocated_disk_bytes={} validation_buffer_bytes={} peak_disk_bytes={} serialization_scratch_managed_bytes=0",
        assignment.community_count(),
        obs.serialize_ms,
        obs.validate_ms,
        obs.serialized_bytes,
        snap.managed_total_bytes,
        snap.peak_transient_working_bytes,
        snap.transient_working_bytes,
        obs.digest,
        obs.disk_upper_bound_bytes,
        obs.logical_file_bytes,
        obs.allocated_disk_bytes,
        obs.validation_buffer_bytes,
        snap.peak_disk_bytes
    );
    println!(
        "HANDOFF workload={name} mode=compact struct_pairs={} managed={} transient_after_handoff={}",
        handoff.struct_pairs().len(),
        snap_after_handoff.managed_total_bytes,
        snap_after_handoff.transient_working_bytes
    );
    drop(compilation);
    drop(assignment);
    drop(handoff);
    drop(store);
    let snap = gov.ledger_snapshot();
    println!(
        "CLEANUP workload={name} mode=compact transient_after_drop={} disk_after_drop={}",
        snap.transient_working_bytes, snap.disk_bytes
    );
}
