//! HISTORICAL / SUPERSEDED PRE-WS5 DIAGNOSTIC (`schema_version: 1`)
//!
//! This example is NOT the authoritative Phase 2A.6 WS5 acceptance harness.
//! It is preserved intact solely for historical pre-WS5 diagnostic reproducibility.
//! Accepted Phase 2A.6 WS5 measurements are recorded in `benchmarks/phase2a6_results.json`
//! and the archived external WS5 evidence bundle (produced by the WS5 scratch harness and
//! Option B `verify_ws5_results.py` verifier against `f4d41bce23c755d03cedcf1a99bb2b803594c19d`).

use priornoesis_graph::{
    compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities,
    leiden::{
        decide_or_recompute_communities, detect_communities, materialize_community_assignment,
        project_graph_ir, run_leiden_core, verify_connected_communities,
    },
    rust_lang::{extract_rust_file, extract_rust_file_with_parser, new_rust_parser},
    scanner::{
        scan_workspace_worktree_digest_only, scan_workspace_worktree_with_options, ScanHooks,
        ScanOptions,
    },
    serialize_framed_snapshot, CacheLoadOutcome, CachePolicy, CommunityPolicy, CsrHeaderMetadata,
    GraphIndexView, GraphPublisher, LeidenConfig, MmapCsrView, OwnedCsrView, PublishOptions,
    PublishOutcome, RustGraphBuilder, TsJsGraphBuilder, WorkspaceGraphBuilder,
};
use priornoesis_storage::WorktreeCacheBuildLock;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn peak_rss_kb() -> u64 {
    #[cfg(unix)]
    {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        if rc == 0 {
            #[cfg(target_os = "macos")]
            {
                return (usage.ru_maxrss as u64) / 1024;
            }
            #[cfg(not(target_os = "macos"))]
            {
                return usage.ru_maxrss as u64;
            }
        }
    }
    0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn summarize_samples_ns_with_batch(samples_ns: &[u64], batch_factor: usize) -> Value {
    let mut sorted = samples_ns.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let min_ns = sorted[0];
    let max_ns = sorted[n - 1];
    let median_ns = if n.is_multiple_of(2) {
        (sorted[n / 2 - 1] + sorted[n / 2]) as f64 / 2.0
    } else {
        sorted[n / 2] as f64
    };
    let p95_idx = ((0.95 * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_ns = sorted[p95_idx];

    assert_eq!(sorted.len(), samples_ns.len());
    assert!((min_ns as f64) <= median_ns && median_ns <= (p95_ns as f64) && p95_ns <= max_ns);

    let mut obj = serde_json::Map::new();
    obj.insert("runs".into(), json!(n));
    if batch_factor > 1 {
        obj.insert("batch_factor".into(), json!(batch_factor));
    }
    obj.insert("min_ns".into(), json!(min_ns));
    obj.insert("median_ns".into(), json!(median_ns));
    obj.insert("p95_ns".into(), json!(p95_ns));
    obj.insert("max_ns".into(), json!(max_ns));
    obj.insert("raw_samples_ns".into(), json!(sorted));
    obj.insert("min_ms".into(), json!(round3(min_ns as f64 / 1_000_000.0)));
    obj.insert("median_ms".into(), json!(round3(median_ns / 1_000_000.0)));
    obj.insert("p95_ms".into(), json!(round3(p95_ns as f64 / 1_000_000.0)));
    obj.insert("max_ms".into(), json!(round3(max_ns as f64 / 1_000_000.0)));
    obj.insert(
        "raw_samples_ms".into(),
        json!(sorted
            .iter()
            .map(|v| round3(*v as f64 / 1_000_000.0))
            .collect::<Vec<_>>()),
    );
    Value::Object(obj)
}

fn summarize_samples_ns(samples_ns: &[u64]) -> Value {
    summarize_samples_ns_with_batch(samples_ns, 1)
}

fn median_ns_from_raw(raw_ns: &[u64]) -> f64 {
    let mut sorted = raw_ns.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    assert!(n > 0);
    if n.is_multiple_of(2) {
        (sorted[n / 2 - 1] + sorted[n / 2]) as f64 / 2.0
    } else {
        sorted[n / 2] as f64
    }
}

fn build_synthetic_polyglot_repo(dir: &Path, total_files: usize) {
    let per_lang = total_files / 3;
    let rem = total_files % 3;
    let py_n = per_lang + usize::from(rem > 0);
    let ts_n = per_lang + usize::from(rem > 1);
    let rs_n = per_lang;

    fs::create_dir_all(dir.join("py")).unwrap();
    fs::create_dir_all(dir.join("ts")).unwrap();
    fs::create_dir_all(dir.join("rs/src")).unwrap();

    fs::write(
        dir.join("py/core.py"),
        "def py_base(x):\n    return x + 1\n\nclass PyBase:\n    def work(self):\n        return py_base(1)\n",
    )
    .unwrap();
    for i in 1..py_n {
        fs::write(
            dir.join(format!("py/mod_{i:03}.py")),
            format!(
                "from py.core import PyBase, py_base\n\nclass PyMod{i}(PyBase):\n    def run(self):\n        return py_base({i})\n"
            ),
        )
        .unwrap();
    }

    fs::write(
        dir.join("tsconfig.json"),
        r#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#,
    )
    .unwrap();
    fs::write(
        dir.join("ts/base.ts"),
        "export class TsBase {\n  ping(): number { return 1; }\n}\nexport function tsHelper(x: number): number { return x + 1; }\n",
    )
    .unwrap();
    for i in 1..ts_n {
        fs::write(
            dir.join(format!("ts/mod_{i:03}.ts")),
            format!(
                "import {{ TsBase, tsHelper }} from './base';\nexport function run_{i}(): number {{ const b = new TsBase(); return b.ping() + tsHelper({i}); }}\n"
            ),
        )
        .unwrap();
    }

    fs::write(
        dir.join("rs/Cargo.toml"),
        "[package]\nname = \"poly_rs\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let mut lib_rs = String::from("pub fn rs_core() -> i32 { 1 }\n");
    for i in 1..rs_n {
        lib_rs.push_str(&format!("mod mod_{i:03};\n"));
        fs::write(
            dir.join(format!("rs/src/mod_{i:03}.rs")),
            format!("use crate::rs_core;\npub fn rs_fn_{i}() -> i32 {{ rs_core() + {i} }}\n"),
        )
        .unwrap();
    }
    fs::write(dir.join("rs/src/lib.rs"), lib_rs).unwrap();
}

fn bench_worktree(name: &str, worktree: &Path, warmup: usize, runs: usize) -> Value {
    const TRAVERSAL_BATCH: usize = 100;
    const SMALL_CSR_BATCH: usize = 20;
    let csr_batch = if matches!(name, "ts_service" | "rust_mini" | "python_auth") {
        SMALL_CSR_BATCH
    } else {
        1
    };

    let mut parse_ir_samples = Vec::with_capacity(runs);
    let mut last_builder = None;
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let b = WorkspaceGraphBuilder::build_full_from_dir(worktree).unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            parse_ir_samples.push(ns);
        }
        last_builder = Some(b);
    }
    let builder = last_builder.unwrap();
    let ir = builder.graph();

    let mut leiden_samples = Vec::with_capacity(runs);
    let mut last_ca = None;
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            leiden_samples.push(ns);
        }
        last_ca = Some(ca);
    }
    let ca = last_ca.unwrap();

    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0x26; 16],
        built_at_unix: 1_764_150_000,
    };

    let mut compile_no_comm_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for _ in 0..csr_batch {
            let snap = compile_graph_ir_to_csr(ir, meta).unwrap();
            let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
            black_box(&bytes);
        }
        let ns = (t0.elapsed().as_nanos() as u64) / (csr_batch as u64);
        if i >= warmup {
            compile_no_comm_samples.push(ns);
        }
    }

    let mut compile_with_comm_samples = Vec::with_capacity(runs);
    let mut snapshot_bytes = 0usize;
    let mut framed_bytes_sample = Vec::new();
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for b_idx in 0..csr_batch {
            let snap = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca)).unwrap();
            let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
            black_box(&bytes);
            if i == warmup + runs - 1 && b_idx == csr_batch - 1 {
                snapshot_bytes = bytes.len();
                framed_bytes_sample = bytes;
            }
        }
        let ns = (t0.elapsed().as_nanos() as u64) / (csr_batch as u64);
        if i >= warmup {
            compile_with_comm_samples.push(ns);
        }
    }

    let mut validate_bytes_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let v = OwnedCsrView::from_bytes(&framed_bytes_sample).unwrap();
        black_box(&v);
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            validate_bytes_samples.push(ns);
        }
    }

    let mut scan_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let s = scan_workspace_worktree_with_options(
            worktree,
            &ScanHooks::default(),
            ScanOptions::default(),
        )
        .unwrap();
        black_box(&s);
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            scan_samples.push(ns);
        }
    }

    let tmp = TempDir::new().unwrap();
    let graphs_dir = tmp.path().join("graphs");

    let mut publish_cold_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let run_graphs = graphs_dir.join(format!("cold_{i}"));
        let t0 = Instant::now();
        let res =
            GraphPublisher::publish_worktree(worktree, &run_graphs, &PublishOptions::default())
                .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert!(matches!(res.outcome, PublishOutcome::Published { .. }));
        if i >= warmup {
            publish_cold_samples.push(ns);
        }
    }

    let reuse_graphs = graphs_dir.join("reuse");
    GraphPublisher::publish_worktree(worktree, &reuse_graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(worktree, &reuse_graphs).unwrap();
    let ir_cache_bytes = fs::metadata(&layout.ir_cache_file).map(|m| m.len()).unwrap_or(0);

    let mut noop_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let res =
            GraphPublisher::publish_worktree(worktree, &reuse_graphs, &PublishOptions::default())
                .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert!(matches!(res.outcome, PublishOutcome::ReusedExisting { .. }));
        if i >= warmup {
            noop_samples.push(ns);
        }
    }

    let mut hdr_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let (_mmap, _hdr) = unsafe { MmapCsrView::open_latest_header_only(&layout) }.unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            hdr_samples.push(ns);
        }
    }

    let mut full_open_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        black_box(&view);
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            full_open_samples.push(ns);
        }
    }

    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let sample_keys: Vec<String> = ir.nodes.keys().take(20).cloned().collect();
    let sample_files: Vec<String> = ir.files.keys().take(10).cloned().collect();

    let mut traversal_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for _ in 0..TRAVERSAL_BATCH {
            for k in &sample_keys {
                if let Some(nr) = black_box(view.lookup_symbol(k)) {
                    black_box(view.outgoing_edges(nr.id));
                    black_box(view.incoming_edges(nr.id));
                }
            }
            for f in &sample_files {
                black_box(view.symbols_in_file(f));
                black_box(view.file_capability(f));
            }
        }
        let ns = (t0.elapsed().as_nanos() as u64) / (TRAVERSAL_BATCH as u64);
        if i >= warmup {
            traversal_samples.push(ns);
        }
    }

    let mut comm_lookup_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for _ in 0..TRAVERSAL_BATCH {
            for f in &sample_files {
                black_box(view.file_community_id(f));
            }
        }
        let ns = (t0.elapsed().as_nanos() as u64) / (TRAVERSAL_BATCH as u64);
        if i >= warmup {
            comm_lookup_samples.push(ns);
        }
    }

    json!({
        "corpus": name,
        "files": ir.files.len(),
        "nodes": view.node_count(),
        "edges": view.edge_count(),
        "communities": ca.community_count,
        "snapshot_bytes": snapshot_bytes,
        "ir_cache_bytes": ir_cache_bytes,
        "workloads": {
            "scan_worktree": summarize_samples_ns(&scan_samples),
            "parse_and_ir_build": summarize_samples_ns(&parse_ir_samples),
            "leiden_detect_communities": summarize_samples_ns(&leiden_samples),
            "csr_compile_and_serialize_no_comm": summarize_samples_ns_with_batch(&compile_no_comm_samples, csr_batch),
            "csr_compile_and_serialize_with_comm": summarize_samples_ns_with_batch(&compile_with_comm_samples, csr_batch),
            "csr_6stage_validate_bytes": summarize_samples_ns(&validate_bytes_samples),
            "full_publish_cold": summarize_samples_ns(&publish_cold_samples),
            "publish_noop_reuse": summarize_samples_ns(&noop_samples),
            "mmap_header_check": summarize_samples_ns(&hdr_samples),
            "mmap_full_validated_open": summarize_samples_ns(&full_open_samples),
            "csr_1hop_traversal": summarize_samples_ns_with_batch(&traversal_samples, TRAVERSAL_BATCH),
            "csr_community_lookup": summarize_samples_ns_with_batch(&comm_lookup_samples, TRAVERSAL_BATCH),
        }
    })
}

fn bench_w1_incremental(name: &str, ws_dir: &Path, warmup: usize, runs: usize) -> Value {
    let mut ts_samples = Vec::with_capacity(runs);
    let mut rs_samples = Vec::with_capacity(runs);
    let mut py_samples = Vec::with_capacity(runs);
    let mut man_samples = Vec::with_capacity(runs);

    let ts_path = "ts/mod_001.ts";
    let rs_path = "rs/src/mod_001.rs";
    let py_path = "py/mod_001.py";
    let man_path = "tsconfig.json";

    let ts_orig = fs::read(ws_dir.join(ts_path)).unwrap();
    let rs_orig = fs::read(ws_dir.join(rs_path)).unwrap();
    let py_orig = fs::read(ws_dir.join(py_path)).unwrap();
    let man_orig = fs::read(ws_dir.join(man_path)).unwrap();

    for i in 0..(warmup + runs) {
        let mut b = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
        let mut upd = BTreeMap::new();
        let mod_ts = String::from_utf8_lossy(&ts_orig)
            .replace("tsHelper(1)", &format!("tsHelper({})", i + 10));
        upd.insert(ts_path.to_string(), mod_ts.into_bytes());
        let t0 = Instant::now();
        let rep = b
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(rep.parsed_file_count, 1);
        assert_eq!(rep.resolved_file_count, 1);
        assert!(!rep.conservative_fallback_triggered);
        if i >= warmup {
            ts_samples.push(ns);
        }
    }

    for i in 0..(warmup + runs) {
        let mut b = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
        let mut upd = BTreeMap::new();
        let mod_rs = String::from_utf8_lossy(&rs_orig)
            .replace("rs_core() + 1", &format!("rs_core() + {}", i + 10));
        upd.insert(rs_path.to_string(), mod_rs.into_bytes());
        let t0 = Instant::now();
        let rep = b
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(rep.parsed_file_count, 1);
        assert_eq!(rep.resolved_file_count, 1);
        assert!(!rep.conservative_fallback_triggered);
        if i >= warmup {
            rs_samples.push(ns);
        }
    }

    for i in 0..(warmup + runs) {
        let mut b = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
        let mut upd = BTreeMap::new();
        let mod_py = String::from_utf8_lossy(&py_orig)
            .replace("py_base(1)", &format!("py_base({})", i + 10));
        upd.insert(py_path.to_string(), mod_py.into_bytes());
        let t0 = Instant::now();
        let rep = b
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(rep.parsed_file_count, 1);
        if i >= warmup {
            py_samples.push(ns);
        }
    }

    for i in 0..(warmup + runs) {
        let mut b = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
        let mut man_upd = BTreeMap::new();
        let mod_man = format!(
            "{{\"compilerOptions\":{{\"moduleResolution\":\"bundler\",\"target\":\"es202{}\"}}}}",
            i % 4
        );
        let _ = &man_orig;
        man_upd.insert(man_path.to_string(), mod_man.into_bytes());
        let t0 = Instant::now();
        let rep = b
            .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &man_upd, &BTreeSet::new())
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(rep.parsed_file_count, 0);
        if i >= warmup {
            man_samples.push(ns);
        }
    }

    let mut ts_part_samples = Vec::with_capacity(runs);
    let mut rs_part_samples = Vec::with_capacity(runs);
    let mut ts_sources = BTreeMap::new();
    let mut ts_manifests = BTreeMap::new();
    let mut rs_sources = BTreeMap::new();
    let mut rs_manifests = BTreeMap::new();
    ts_manifests.insert("tsconfig.json".to_string(), man_orig.clone());
    rs_manifests.insert(
        "Cargo.toml".to_string(),
        fs::read(ws_dir.join("rs/Cargo.toml")).unwrap(),
    );
    // Collect partition sources once
    fn collect_ext(base: &Path, dir: &Path, exts: &[&str], out: &mut BTreeMap<String, Vec<u8>>) {
        for ent in fs::read_dir(dir).unwrap() {
            let p = ent.unwrap().path();
            if p.is_dir() {
                collect_ext(base, &p, exts, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                if exts.iter().any(|e| rel.ends_with(e)) {
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
    }
    collect_ext(ws_dir, ws_dir, &[".ts", ".tsx", ".js", ".jsx"], &mut ts_sources);
    collect_ext(ws_dir, ws_dir, &[".rs"], &mut rs_sources);

    for i in 0..(warmup + runs) {
        let mut tb = TsJsGraphBuilder::build_full_from_map_with_manifests(&ts_sources, &ts_manifests)
            .unwrap();
        let mut upd = BTreeMap::new();
        let mod_ts = String::from_utf8_lossy(&ts_orig)
            .replace("tsHelper(1)", &format!("tsHelper({})", i + 50));
        upd.insert(ts_path.to_string(), mod_ts.into_bytes());
        let t0 = Instant::now();
        let rep = tb
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(rep.parsed_file_count, 1);
        if i >= warmup {
            ts_part_samples.push(ns);
        }
    }

    for i in 0..(warmup + runs) {
        let mut rb = RustGraphBuilder::build_full_from_map_with_manifests(&rs_sources, &rs_manifests)
            .unwrap();
        let mut upd = BTreeMap::new();
        let mod_rs = String::from_utf8_lossy(&rs_orig)
            .replace("rs_core() + 1", &format!("rs_core() + {}", i + 50));
        upd.insert(rs_path.to_string(), mod_rs.into_bytes());
        let t0 = Instant::now();
        let rep = rb
            .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(rep.parsed_file_count, 1);
        if i >= warmup {
            rs_part_samples.push(ns);
        }
    }

    json!({
        "corpus": name,
        "ts_1file_body_edit": summarize_samples_ns(&ts_samples),
        "ts_1file_partition_only": summarize_samples_ns(&ts_part_samples),
        "rust_1file_body_edit": summarize_samples_ns(&rs_samples),
        "rust_1file_partition_only": summarize_samples_ns(&rs_part_samples),
        "py_1file_body_edit": summarize_samples_ns(&py_samples),
        "manifest_edit_zero_reparse": summarize_samples_ns(&man_samples),
    })
}

fn bench_crates_jev_core_stage_breakdown(priornoesis_core: &Path, warmup: usize, runs: usize) -> Value {
    let mut sources = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "Cargo.toml".to_string(),
        fs::read(priornoesis_core.join("Cargo.toml")).unwrap(),
    );
    for ent in fs::read_dir(priornoesis_core.join("src")).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = format!("src/{}", p.file_name().unwrap().to_string_lossy());
            sources.insert(rel, fs::read(&p).unwrap());
        }
    }

    let mut fs_samples = Vec::with_capacity(runs);
    let mut extract_fresh_samples = Vec::with_capacity(runs);
    let mut extract_reused_samples = Vec::with_capacity(runs);
    let mut build_map_samples = Vec::with_capacity(runs);

    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let _ = WorkspaceGraphBuilder::build_full_from_dir(priornoesis_core).unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            fs_samples.push(ns);
        }
    }
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for (rel, bytes) in &sources {
            let _ = extract_rust_file(rel, bytes);
        }
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            extract_fresh_samples.push(ns);
        }
    }
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let mut parser = new_rust_parser().unwrap();
        for (rel, bytes) in &sources {
            let _ = extract_rust_file_with_parser(rel, bytes, &mut parser);
        }
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            extract_reused_samples.push(ns);
        }
    }
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let _ = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
            .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        if i >= warmup {
            build_map_samples.push(ns);
        }
    }

    json!({
        "fs_to_ir_build": summarize_samples_ns(&fs_samples),
        "map_to_ir_build": summarize_samples_ns(&build_map_samples),
        "extract_rust_file_fresh_parser": summarize_samples_ns(&extract_fresh_samples),
        "extract_rust_file_reused_parser": summarize_samples_ns(&extract_reused_samples),
    })
}

fn bench_leiden_and_noop_stage_profiles(name: &str, worktree: &Path, warmup: usize, runs: usize) -> Value {
    let ir = WorkspaceGraphBuilder::build_full_from_dir(worktree)
        .unwrap()
        .into_graph();
    let cfg = LeidenConfig::default();

    let mut proj_samples = Vec::with_capacity(runs);
    let mut core_samples = Vec::with_capacity(runs);
    let mut mat_samples = Vec::with_capacity(runs);
    let mut verify_samples = Vec::with_capacity(runs);

    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let (keys, graph, _) = project_graph_ir(&ir).unwrap();
        let t1 = Instant::now();
        let raw_part = run_leiden_core(&graph, &cfg).unwrap();
        let t2 = Instant::now();
        let ca = materialize_community_assignment(&ir, &keys, &graph, &raw_part).unwrap();
        let t3 = Instant::now();
        let ok = verify_connected_communities(&graph, &ca.node_communities_vec);
        let t4 = Instant::now();
        assert!(ok);
        if i >= warmup {
            proj_samples.push((t1 - t0).as_nanos() as u64);
            core_samples.push((t2 - t1).as_nanos() as u64);
            mat_samples.push((t3 - t2).as_nanos() as u64);
            verify_samples.push((t4 - t3).as_nanos() as u64);
        }
    }

    let tmp = TempDir::new().unwrap();
    let graphs = tmp.path().join("graphs_noop");
    GraphPublisher::publish_worktree(worktree, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(worktree, &graphs).unwrap();

    let mut layout_lock_samples = Vec::with_capacity(runs);
    let mut full_scan_samples = Vec::with_capacity(runs);
    let mut digest_scan_samples = Vec::with_capacity(runs);
    let mut owned_open_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let l = GraphPublisher::layout_for_worktree(worktree, &graphs).unwrap();
        l.ensure_dirs().unwrap();
        let mut lh = WorktreeCacheBuildLock::open(&l).unwrap();
        let _g = lh.acquire().unwrap();
        let t1 = Instant::now();
        let s_full = scan_workspace_worktree_with_options(
            worktree,
            &ScanHooks::default(),
            ScanOptions::default(),
        )
        .unwrap();
        black_box(&s_full);
        let t2 = Instant::now();
        let d = scan_workspace_worktree_digest_only(
            worktree,
            &ScanHooks::default(),
            ScanOptions::default(),
        )
        .unwrap();
        black_box(&d);
        let t3 = Instant::now();
        let ov = OwnedCsrView::open_latest(&layout).unwrap();
        black_box(&ov);
        let t4 = Instant::now();
        if i >= warmup {
            layout_lock_samples.push((t1 - t0).as_nanos() as u64);
            full_scan_samples.push((t2 - t1).as_nanos() as u64);
            digest_scan_samples.push((t3 - t2).as_nanos() as u64);
            owned_open_samples.push((t4 - t3).as_nanos() as u64);
        }
    }

    json!({
        "corpus": name,
        "leiden_project_graph_ir": summarize_samples_ns(&proj_samples),
        "leiden_run_core": summarize_samples_ns(&core_samples),
        "leiden_materialize_assignment": summarize_samples_ns(&mat_samples),
        "leiden_verify_connected": summarize_samples_ns(&verify_samples),
        "noop_layout_and_lock": summarize_samples_ns(&layout_lock_samples),
        "noop_scan_full_bytes": summarize_samples_ns(&full_scan_samples),
        "noop_scan_digest_only": summarize_samples_ns(&digest_scan_samples),
        "noop_owned_csr_open_latest": summarize_samples_ns(&owned_open_samples),
    })
}

fn bench_w2_persistent_cache(ws_src: &Path, warmup: usize, runs: usize) -> Value {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_w2");
    fs::create_dir_all(&ws).unwrap();
    build_synthetic_polyglot_repo(&ws, 150);
    let _ = ws_src;

    let graphs = tmp.path().join("graphs_w2");
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();

    let ts_path = ws.join("ts/mod_001.ts");
    let ts_orig = fs::read_to_string(&ts_path).unwrap();

    let mut warm_publish_samples = Vec::with_capacity(runs);
    let mut leiden_reuse_samples = Vec::with_capacity(runs);

    for i in 0..(warmup + runs) {
        let mod_ts = ts_orig.replace("tsHelper(1)", &format!("tsHelper({})", i + 20));
        fs::write(&ts_path, mod_ts.as_bytes()).unwrap();
        let t0 = Instant::now();
        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res.cache_stats.files_reparsed, 1);
        assert!(!res.cache_stats.community_recomputed);
        if i >= warmup {
            warm_publish_samples.push(ns);
        }
    }

    // Measure Leiden hysteresis decision directly on warm IR
    let b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let dec_base = decide_or_recompute_communities(
        b.graph(),
        None,
        CommunityPolicy::IncrementalHysteresis { threshold_bps: 500 },
        &LeidenConfig::default(),
    )
    .unwrap();
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let dec = decide_or_recompute_communities(
            b.graph(),
            Some(&dec_base.cache_state),
            CommunityPolicy::IncrementalHysteresis { threshold_bps: 500 },
            &LeidenConfig::default(),
        )
        .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert!(!dec.recomputed);
        if i >= warmup {
            leiden_reuse_samples.push(ns);
        }
    }

    // Corrupt cache auto-recovery publish
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let mut corrupt_recovery_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        fs::write(&layout.ir_cache_file, b"NOT_A_VALID_SQLITE_FILE").unwrap();
        let mod_ts = ts_orig.replace("tsHelper(1)", &format!("tsHelper({})", i + 200));
        fs::write(&ts_path, mod_ts.as_bytes()).unwrap();
        let t0 = Instant::now();
        let res = GraphPublisher::publish_worktree_with_cache_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut Default::default(),
            Default::default(),
            CachePolicy::Enabled,
            Default::default(),
        )
        .unwrap();
        let ns = t0.elapsed().as_nanos() as u64;
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);
        if i >= warmup {
            corrupt_recovery_samples.push(ns);
        }
    }

    json!({
        "warm_publish_1file_edit": summarize_samples_ns(&warm_publish_samples),
        "leiden_hysteresis_reuse": summarize_samples_ns(&leiden_reuse_samples),
        "corrupt_cache_recovery_publish": summarize_samples_ns(&corrupt_recovery_samples),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_path: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut w2_isolated_path: Option<PathBuf> = None;
    let mut warmup: usize = 3;
    let mut runs: usize = 20;
    let mut paired_009bca3c = false;
    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--out" && idx + 1 < args.len() {
            out_path = Some(PathBuf::from(&args[idx + 1]));
            idx += 2;
        } else if (args[idx] == "--baseline-json" || args[idx] == "--baseline")
            && idx + 1 < args.len()
        {
            baseline_path = Some(PathBuf::from(&args[idx + 1]));
            idx += 2;
        } else if args[idx] == "--w2-isolated-json" && idx + 1 < args.len() {
            w2_isolated_path = Some(PathBuf::from(&args[idx + 1]));
            idx += 2;
        } else if args[idx] == "--runs" && idx + 1 < args.len() {
            runs = args[idx + 1].parse().expect("valid --runs");
            idx += 2;
        } else if args[idx] == "--warmup" && idx + 1 < args.len() {
            warmup = args[idx + 1].parse().expect("valid --warmup");
            idx += 2;
        } else if args[idx] == "--paired-009bca3c" {
            paired_009bca3c = true;
            runs = 10;
            idx += 1;
        } else {
            idx += 1;
        }
    }
    let baseline_json: Option<Value> = baseline_path
        .as_ref()
        .map(|p| serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap());
    let w2_isolated_json: Option<Value> = w2_isolated_path
        .as_ref()
        .map(|p| serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap());

    let root = repo_root();
    let ts_service = root.join("tests/golden_fixtures/sample_repos/ts_service");
    let rust_mini = root.join("tests/golden_fixtures/sample_repos/rust_mini");
    let python_auth = root.join("tests/golden_fixtures/sample_repos/python_auth");
    let priornoesis_core = root.join("crates/priornoesis-core");

    let syn150 = TempDir::new().unwrap();
    build_synthetic_polyglot_repo(syn150.path(), 150);
    let syn500 = TempDir::new().unwrap();
    build_synthetic_polyglot_repo(syn500.path(), 500);

    let small_warmup = if paired_009bca3c { 3 } else { warmup };
    let large_warmup = if paired_009bca3c { 2 } else { warmup };

    let mut corpora = BTreeMap::new();
    corpora.insert("ts_service", bench_worktree("ts_service", &ts_service, small_warmup, runs));
    corpora.insert("rust_mini", bench_worktree("rust_mini", &rust_mini, small_warmup, runs));
    corpora.insert("python_auth", bench_worktree("python_auth", &python_auth, small_warmup, runs));
    corpora.insert("crates_jev_core", bench_worktree("crates_jev_core", &priornoesis_core, large_warmup, runs));
    corpora.insert(
        "synthetic_150_polyglot",
        bench_worktree("synthetic_150_polyglot", syn150.path(), large_warmup, runs),
    );
    corpora.insert(
        "synthetic_500_polyglot",
        bench_worktree("synthetic_500_polyglot", syn500.path(), large_warmup, runs),
    );

    let ext_scripts = root.parent().unwrap().join("jev-suite-installer/scripts");
    if ext_scripts.exists() {
        corpora.insert(
            "jev_suite_v133_scripts",
            bench_worktree("jev_suite_v133_scripts", &ext_scripts, large_warmup, runs),
        );
    }

    let w1_150 = bench_w1_incremental("synthetic_150_polyglot", syn150.path(), large_warmup, runs);
    let w1_500 = bench_w1_incremental("synthetic_500_polyglot", syn500.path(), large_warmup, runs);
    let w2_150 = bench_w2_persistent_cache(syn150.path(), large_warmup, runs);
    let core_stage = bench_crates_jev_core_stage_breakdown(&priornoesis_core, large_warmup, runs);
    let stage_profiles = json!({
        "crates_jev_core": bench_leiden_and_noop_stage_profiles("crates_jev_core", &priornoesis_core, large_warmup, runs),
        "synthetic_150_polyglot": bench_leiden_and_noop_stage_profiles("synthetic_150_polyglot", syn150.path(), large_warmup, runs),
        "synthetic_500_polyglot": bench_leiden_and_noop_stage_profiles("synthetic_500_polyglot", syn500.path(), large_warmup, runs),
    });

    let med = |v: &Value, path: &[&str]| -> f64 {
        let mut cur = v;
        for k in path {
            cur = &cur[*k];
        }
        cur["median_ms"].as_f64().unwrap()
    };

    let core_parse = med(&corpora["crates_jev_core"], &["workloads", "parse_and_ir_build"]);
    let ts_parse = med(&corpora["ts_service"], &["workloads", "parse_and_ir_build"]);
    let syn150_cold_parse = med(&corpora["synthetic_150_polyglot"], &["workloads", "parse_and_ir_build"]);
    let w1_150_ts = med(&w1_150, &["ts_1file_body_edit"]);
    let w1_150_rs = med(&w1_150, &["rust_1file_body_edit"]);
    let w1_500_ts = med(&w1_500, &["ts_1file_body_edit"]);
    let w1_500_rs = med(&w1_500, &["rust_1file_body_edit"]);
    let w1_150_ratio = round3(w1_150_ts / syn150_cold_parse);
    let leiden_150 = med(&corpora["synthetic_150_polyglot"], &["workloads", "leiden_detect_communities"]);
    let leiden_500 = med(&corpora["synthetic_500_polyglot"], &["workloads", "leiden_detect_communities"]);
    let mmap_core = med(&corpora["crates_jev_core"], &["workloads", "mmap_full_validated_open"]);
    let noop_core = med(&corpora["crates_jev_core"], &["workloads", "publish_noop_reuse"]);

    let mut mmap_all_5_le_0_65 = true;
    let mut mmap_all_5 = serde_json::Map::new();
    for cname in [
        "ts_service",
        "rust_mini",
        "python_auth",
        "crates_jev_core",
        "synthetic_150_polyglot",
    ] {
        let m = med(&corpora[cname], &["workloads", "mmap_full_validated_open"]);
        let ok = m <= 0.65;
        if !ok {
            mmap_all_5_le_0_65 = false;
        }
        mmap_all_5.insert(
            cname.to_string(),
            json!({"actual_ms": m, "threshold_ms": 0.65, "passed": ok}),
        );
    }

    let git_out = |arg: &str| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["rev-parse", arg])
            .output()
            .expect("git rev-parse");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let current_code_sha = git_out("HEAD");
    let current_code_tree_sha = git_out("HEAD^{tree}");

    let med_ns = |v: &Value, path: &[&str]| -> f64 {
        let mut cur = v;
        for k in path {
            cur = &cur[*k];
        }
        cur["median_ns"]
            .as_f64()
            .unwrap_or_else(|| cur["median_ms"].as_f64().unwrap() * 1_000_000.0)
    };

    let mut zero_regression_vs_2a5 = serde_json::Map::new();
    if let Some(ref b5) = baseline_json {
        for cname in [
            "ts_service",
            "rust_mini",
            "python_auth",
            "crates_jev_core",
            "synthetic_150_polyglot",
        ] {
            let trav_6 = med_ns(&corpora[cname], &["workloads", "csr_1hop_traversal"]);
            let trav_5 = med_ns(&b5["corpora"][cname], &["workloads", "csr_1hop_traversal"]);
            let csr_no_6 = med_ns(&corpora[cname], &["workloads", "csr_compile_and_serialize_no_comm"]);
            let csr_with_6 = med_ns(&corpora[cname], &["workloads", "csr_compile_and_serialize_with_comm"]);
            let csr_5 = med_ns(&b5["corpora"][cname], &["workloads", "csr_compile_and_serialize"]);
            let pub_cold_6 = med_ns(&corpora[cname], &["workloads", "full_publish_cold"]);
            let leiden_6 = med_ns(&corpora[cname], &["workloads", "leiden_detect_communities"]);
            let pub_cold_6_excl_leiden = (pub_cold_6 - leiden_6).max(0.0);
            let pub_cold_5 = med_ns(&b5["corpora"][cname], &["workloads", "full_publish_cold"]);
            let scan_6 = med_ns(&corpora[cname], &["workloads", "scan_worktree"]);
            let parse_6 = med_ns(&corpora[cname], &["workloads", "parse_and_ir_build"]);
            let compute_only_6 = scan_6 + parse_6 + csr_no_6;
            let compute_only_5 = b5["corpora"][cname]["workloads"]
                .get("scan_worktree")
                .map(|_| {
                    med_ns(&b5["corpora"][cname], &["workloads", "scan_worktree"])
                        + med_ns(&b5["corpora"][cname], &["workloads", "parse_and_ir_build"])
                        + csr_5
                });

            let trav_ratio = round3(trav_6 / trav_5.max(1.0));
            let csr_no_ratio = round3(csr_no_6 / csr_5.max(1.0));
            let csr_with_ratio = round3(csr_with_6 / csr_5.max(1.0));
            let pub_excl_leiden_ratio = round3(pub_cold_6_excl_leiden / pub_cold_5.max(1.0));
            let compute_only_ratio = compute_only_5.map(|c5| round3(compute_only_6 / c5.max(1.0)));

            zero_regression_vs_2a5.insert(
                cname.to_string(),
                json!({
                    "csr_1hop_traversal_ratio": trav_ratio,
                    "csr_1hop_le_1_15x": trav_ratio <= 1.15,
                    "csr_compile_no_comm_ratio": csr_no_ratio,
                    "csr_compile_no_comm_le_1_25x": csr_no_ratio <= 1.25,
                    "csr_compile_with_comm_ratio": csr_with_ratio,
                    "csr_compile_with_comm_le_1_25x": csr_with_ratio <= 1.25,
                    "full_publish_cold_excl_leiden_ms": round3(pub_cold_6_excl_leiden / 1_000_000.0),
                    "full_publish_cold_baseline_ms": round3(pub_cold_5 / 1_000_000.0),
                    "full_publish_cold_excl_leiden_ratio": pub_excl_leiden_ratio,
                    "cold_publish_compute_only_ms": round3(compute_only_6 / 1_000_000.0),
                    "cold_publish_compute_only_baseline_ms": compute_only_5.map(|c5| round3(c5 / 1_000_000.0)),
                    "cold_publish_compute_only_ratio": compute_only_ratio,
                }),
            );
        }
    }

    let w2_checked = w2_isolated_json.as_ref().map(|w2| {
        assert_eq!(w2["code_sha"].as_str(), Some(current_code_sha.as_str()), "w2 code_sha mismatch");
        assert_eq!(w2["code_tree_sha"].as_str(), Some(current_code_tree_sha.as_str()), "w2 code_tree_sha mismatch");
        assert_eq!(w2["corpus"].as_str(), Some("synthetic_150_polyglot"), "w2 corpus mismatch");
        assert_eq!(w2["measured_runs"].as_u64(), Some(runs as u64), "w2 measured_runs mismatch");
        assert_eq!(w2["warmup_runs"].as_u64(), Some(large_warmup as u64), "w2 warmup_runs mismatch");

        let extract_raw = |key: &str| -> Vec<u64> {
            w2[key]["raw_samples_ns"]
                .as_array()
                .expect("w2 raw_samples_ns")
                .iter()
                .map(|v| v.as_u64().unwrap())
                .collect()
        };
        let cold_med_ns = median_ns_from_raw(&extract_raw("cold_parse_and_ir_build"));
        let hyd_med_ns = median_ns_from_raw(&extract_raw("w2_hydrate_only"));
        let ts_med_ns = median_ns_from_raw(&extract_raw("w2_hydrate_plus_1file_ts_apply"));
        let rs_med_ns = median_ns_from_raw(&extract_raw("w2_hydrate_plus_1file_rs_apply"));
        let ts_ratio_exact = ts_med_ns / cold_med_ns;
        let rs_ratio_exact = rs_med_ns / cold_med_ns;
        let worst_ratio_exact = ts_ratio_exact.max(rs_ratio_exact);
        json!({
            "hydrate_only_ms": round3(hyd_med_ns / 1_000_000.0),
            "actual_ts_ms": round3(ts_med_ns / 1_000_000.0),
            "actual_rs_ms": round3(rs_med_ns / 1_000_000.0),
            "cold_ms": round3(cold_med_ns / 1_000_000.0),
            "ts_compute_ratio": round3(ts_ratio_exact),
            "rs_compute_ratio": round3(rs_ratio_exact),
            "actual_ratio": round3(worst_ratio_exact),
            "threshold_ratio": 0.50,
            "passed": worst_ratio_exact <= 0.50,
            "identity_verified": true,
        })
    });

    let threshold_checks = json!({
        "crates_jev_core_parse_le_12ms": {"actual_ms": core_parse, "threshold_ms": 12.0, "passed": core_parse <= 12.0},
        "ts_service_parse_le_0_55ms": {"actual_ms": ts_parse, "threshold_ms": 0.55, "passed": ts_parse <= 0.55},
        "syn150_ts_1file_le_1_0ms": {"actual_ms": w1_150_ts, "threshold_ms": 1.0, "passed": w1_150_ts <= 1.0},
        "syn150_rs_1file_le_1_0ms": {"actual_ms": w1_150_rs, "threshold_ms": 1.0, "passed": w1_150_rs <= 1.0},
        "syn500_ts_1file_le_2_0ms": {"actual_ms": w1_500_ts, "threshold_ms": 2.0, "passed": w1_500_ts <= 2.0},
        "syn500_rs_1file_le_2_0ms": {"actual_ms": w1_500_rs, "threshold_ms": 2.0, "passed": w1_500_rs <= 2.0},
        "syn150_w1_in_memory_ratio": {"actual_ms": w1_150_ts, "cold_ms": syn150_cold_parse, "actual_ratio": w1_150_ratio, "threshold_ratio": 0.50, "passed": w1_150_ratio <= 0.50},
        "syn150_warm_ir_cache_compute_le_50pct": match w2_checked {
            Some(v) => v,
            None => json!({"status": "UNMEASURED_IN_ISOLATION_PUB_CRATE_BOUNDARY", "passed": Value::Null}),
        },
        "syn150_leiden_le_2_0ms": {"actual_ms": leiden_150, "threshold_ms": 2.0, "passed": leiden_150 <= 2.0},
        "syn500_leiden_le_15_0ms": {"actual_ms": leiden_500, "threshold_ms": 15.0, "passed": leiden_500 <= 15.0},
        "crates_jev_core_mmap_open_le_0_60ms": {"actual_ms": mmap_core, "threshold_ms": 0.60, "passed": mmap_core <= 0.60},
        "all_5_baseline_mmap_open_le_0_65ms": {"passed": mmap_all_5_le_0_65, "corpora": mmap_all_5},
        "crates_jev_core_noop_reuse_le_2_5ms": {"actual_ms": noop_core, "threshold_ms": 2.5, "passed": noop_core <= 2.5},
        "zero_regression_vs_phase2a5_009bca3c": zero_regression_vs_2a5,
    });

    let payload = json!({
        "schema_version": 1,
        "phase": "2A.6",
        "code_sha": current_code_sha,
        "code_tree_sha": current_code_tree_sha,
        "warmup_runs": warmup,
        "measured_runs": runs,
        "peak_rss_kb": peak_rss_kb(),
        "conventions": {
            "median_ms": "conventional even-count average (sorted[n/2 - 1] + sorted[n/2]) / 2.0",
            "p95_ms": "nearest-rank ceil(0.95 * n) - 1"
        },
        "corpora": corpora,
        "w1_incremental": {
            "synthetic_150_polyglot": w1_150,
            "synthetic_500_polyglot": w1_500
        },
        "baseline_code_sha": baseline_json.as_ref().and_then(|b| b["code_sha"].as_str()).unwrap_or("none"),
        "baseline_code_tree_sha": baseline_json.as_ref().and_then(|b| b["code_tree_sha"].as_str()).unwrap_or("none"),
        "w2_persistent_cache": {
            "synthetic_150_polyglot": w2_150
        },
        "crates_jev_core_stage_breakdown": core_stage,
        "stage_profiles": stage_profiles,
        "threshold_checks": threshold_checks
    });

    let serialized = serde_json::to_string_pretty(&payload).unwrap();
    if let Some(ref p) = out_path {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, format!("{serialized}\n")).unwrap();
    }

    let compact = json!({
        "phase": "2A.6",
        "runs": runs,
        "peak_rss_kb": peak_rss_kb(),
        "out_path": out_path.as_ref().map(|p| p.display().to_string()),
        "threshold_checks": threshold_checks
    });
    println!("{}", serde_json::to_string(&compact).unwrap());
}
