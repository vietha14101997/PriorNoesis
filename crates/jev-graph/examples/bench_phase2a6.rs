use jev_graph::{
    compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities,
    leiden::{decide_or_recompute_communities, detect_communities},
    rust_lang::extract_rust_file,
    scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions},
    serialize_framed_snapshot, CacheLoadOutcome, CachePolicy, CommunityPolicy, CsrHeaderMetadata,
    GraphIndexView, GraphPublisher, LeidenConfig, MmapCsrView, OwnedCsrView, PublishOptions,
    PublishOutcome, WorkspaceGraphBuilder,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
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

fn summarize_samples(samples: &[f64]) -> Value {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let min_ms = sorted[0];
    let max_ms = sorted[n - 1];
    let median_ms = if n.is_multiple_of(2) {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    } else {
        sorted[n / 2]
    };
    let p95_idx = ((0.95 * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_ms = sorted[p95_idx];

    // Exact sample reconciliation check
    assert_eq!(sorted.len(), samples.len());
    assert!(min_ms <= median_ms && median_ms <= p95_ms && p95_ms <= max_ms);

    json!({
        "runs": n,
        "min_ms": round3(min_ms),
        "median_ms": round3(median_ms),
        "p95_ms": round3(p95_ms),
        "max_ms": round3(max_ms),
        "raw_samples_ms": sorted.iter().map(|v| round3(*v)).collect::<Vec<_>>()
    })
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
    let mut parse_ir_samples = Vec::with_capacity(runs);
    let mut last_builder = None;
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let b = WorkspaceGraphBuilder::build_full_from_dir(worktree).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            parse_ir_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            leiden_samples.push(ms);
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
        let snap = compile_graph_ir_to_csr(ir, meta).unwrap();
        let (_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            compile_no_comm_samples.push(ms);
        }
    }

    let mut compile_with_comm_samples = Vec::with_capacity(runs);
    let mut snapshot_bytes = 0usize;
    let mut framed_bytes_sample = Vec::new();
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let snap = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca)).unwrap();
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        snapshot_bytes = bytes.len();
        if i == warmup + runs - 1 {
            framed_bytes_sample = bytes;
        }
        if i >= warmup {
            compile_with_comm_samples.push(ms);
        }
    }

    let mut validate_bytes_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let _v = OwnedCsrView::from_bytes(&framed_bytes_sample).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            validate_bytes_samples.push(ms);
        }
    }

    let mut scan_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let _s = scan_workspace_worktree_with_options(
            worktree,
            &ScanHooks::default(),
            ScanOptions::default(),
        )
        .unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            scan_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(matches!(res.outcome, PublishOutcome::Published { .. }));
        if i >= warmup {
            publish_cold_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(matches!(res.outcome, PublishOutcome::ReusedExisting { .. }));
        if i >= warmup {
            noop_samples.push(ms);
        }
    }

    let mut hdr_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let (_mmap, _hdr) = unsafe { MmapCsrView::open_latest_header_only(&layout) }.unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            hdr_samples.push(ms);
        }
    }

    let mut full_open_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let _view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            full_open_samples.push(ms);
        }
    }

    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let sample_keys: Vec<String> = ir.nodes.keys().take(20).cloned().collect();
    let sample_files: Vec<String> = ir.files.keys().take(10).cloned().collect();

    let mut traversal_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for k in &sample_keys {
            if let Some(nr) = view.lookup_symbol(k) {
                let _ = view.outgoing_edges(nr.id);
                let _ = view.incoming_edges(nr.id);
            }
        }
        for f in &sample_files {
            let _ = view.symbols_in_file(f);
            let _ = view.file_capability(f);
            let _ = view.file_community_id(f);
        }
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            traversal_samples.push(ms);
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
            "scan_worktree": summarize_samples(&scan_samples),
            "parse_and_ir_build": summarize_samples(&parse_ir_samples),
            "leiden_detect_communities": summarize_samples(&leiden_samples),
            "csr_compile_and_serialize_no_comm": summarize_samples(&compile_no_comm_samples),
            "csr_compile_and_serialize_with_comm": summarize_samples(&compile_with_comm_samples),
            "csr_6stage_validate_bytes": summarize_samples(&validate_bytes_samples),
            "full_publish_cold": summarize_samples(&publish_cold_samples),
            "publish_noop_reuse": summarize_samples(&noop_samples),
            "mmap_header_check": summarize_samples(&hdr_samples),
            "mmap_full_validated_open": summarize_samples(&full_open_samples),
            "csr_1hop_traversal": summarize_samples(&traversal_samples),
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(rep.parsed_file_count, 1);
        assert_eq!(rep.resolved_file_count, 1);
        assert!(!rep.conservative_fallback_triggered);
        if i >= warmup {
            ts_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(rep.parsed_file_count, 1);
        assert_eq!(rep.resolved_file_count, 1);
        assert!(!rep.conservative_fallback_triggered);
        if i >= warmup {
            rs_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(rep.parsed_file_count, 1);
        if i >= warmup {
            py_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(rep.parsed_file_count, 0);
        if i >= warmup {
            man_samples.push(ms);
        }
    }

    json!({
        "corpus": name,
        "ts_1file_body_edit": summarize_samples(&ts_samples),
        "rust_1file_body_edit": summarize_samples(&rs_samples),
        "py_1file_body_edit": summarize_samples(&py_samples),
        "manifest_edit_zero_reparse": summarize_samples(&man_samples),
    })
}

fn bench_crates_jev_core_stage_breakdown(jev_core: &Path, warmup: usize, runs: usize) -> Value {
    let mut sources = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "Cargo.toml".to_string(),
        fs::read(jev_core.join("Cargo.toml")).unwrap(),
    );
    for ent in fs::read_dir(jev_core.join("src")).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = format!("src/{}", p.file_name().unwrap().to_string_lossy());
            sources.insert(rel, fs::read(&p).unwrap());
        }
    }

    let mut extract_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        for (rel, bytes) in &sources {
            let _ = extract_rust_file(rel, bytes);
        }
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            extract_samples.push(ms);
        }
    }

    let mut build_map_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let _ = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests)
            .unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            build_map_samples.push(ms);
        }
    }

    let ext_sum = summarize_samples(&extract_samples);
    let map_sum = summarize_samples(&build_map_samples);
    let ext_med = ext_sum["median_ms"].as_f64().unwrap();
    let map_med = map_sum["median_ms"].as_f64().unwrap();

    json!({
        "extract_rust_file_only": ext_sum,
        "build_full_from_map": map_sum,
        "derived_ir_resolution_and_validate_ms": round3((map_med - ext_med).max(0.0)),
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res.cache_stats.files_reparsed, 1);
        assert!(!res.cache_stats.community_recomputed);
        if i >= warmup {
            warm_publish_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(!dec.recomputed);
        if i >= warmup {
            leiden_reuse_samples.push(ms);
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
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);
        if i >= warmup {
            corrupt_recovery_samples.push(ms);
        }
    }

    json!({
        "warm_publish_1file_edit": summarize_samples(&warm_publish_samples),
        "leiden_hysteresis_reuse": summarize_samples(&leiden_reuse_samples),
        "corrupt_cache_recovery_publish": summarize_samples(&corrupt_recovery_samples),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--out" && idx + 1 < args.len() {
            out_path = Some(PathBuf::from(&args[idx + 1]));
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let root = repo_root();
    let ts_service = root.join("tests/golden_fixtures/sample_repos/ts_service");
    let rust_mini = root.join("tests/golden_fixtures/sample_repos/rust_mini");
    let python_auth = root.join("tests/golden_fixtures/sample_repos/python_auth");
    let jev_core = root.join("crates/jev-core");

    let syn150 = TempDir::new().unwrap();
    build_synthetic_polyglot_repo(syn150.path(), 150);
    let syn500 = TempDir::new().unwrap();
    build_synthetic_polyglot_repo(syn500.path(), 500);

    let warmup = 3usize;
    let runs = 20usize;

    let mut corpora = BTreeMap::new();
    corpora.insert("ts_service", bench_worktree("ts_service", &ts_service, warmup, runs));
    corpora.insert("rust_mini", bench_worktree("rust_mini", &rust_mini, warmup, runs));
    corpora.insert("python_auth", bench_worktree("python_auth", &python_auth, warmup, runs));
    corpora.insert("crates_jev_core", bench_worktree("crates_jev_core", &jev_core, warmup, runs));
    corpora.insert(
        "synthetic_150_polyglot",
        bench_worktree("synthetic_150_polyglot", syn150.path(), warmup, runs),
    );
    corpora.insert(
        "synthetic_500_polyglot",
        bench_worktree("synthetic_500_polyglot", syn500.path(), warmup, runs),
    );

    let ext_scripts = root.parent().unwrap().join("jev-suite-installer/scripts");
    if ext_scripts.exists() {
        corpora.insert(
            "jev_suite_v133_scripts",
            bench_worktree("jev_suite_v133_scripts", &ext_scripts, warmup, runs),
        );
    }

    let w1_150 = bench_w1_incremental("synthetic_150_polyglot", syn150.path(), warmup, runs);
    let w1_500 = bench_w1_incremental("synthetic_500_polyglot", syn500.path(), warmup, runs);
    let w2_150 = bench_w2_persistent_cache(syn150.path(), warmup, runs);
    let core_stage = bench_crates_jev_core_stage_breakdown(&jev_core, warmup, runs);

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

    let watchpoint_entry = |c: &Value| -> Value {
        let no_c = med(c, &["workloads", "csr_compile_and_serialize_no_comm"]);
        let with_c = med(c, &["workloads", "csr_compile_and_serialize_with_comm"]);
        let leiden = med(c, &["workloads", "leiden_detect_communities"]);
        let cold_pub = med(c, &["workloads", "full_publish_cold"]);
        let scan = med(c, &["workloads", "scan_worktree"]);
        let parse = med(c, &["workloads", "parse_and_ir_build"]);
        let val = med(c, &["workloads", "csr_6stage_validate_bytes"]);
        let io_derived = (cold_pub - scan - parse - leiden - with_c - val).max(0.0);
        json!({
            "files": c["files"],
            "nodes": c["nodes"],
            "csr_no_comm_ms": no_c,
            "csr_with_comm_ms": with_c,
            "csr_comm_overhead_ms": round3((with_c - no_c).max(0.0)),
            "csr_comm_ratio": round3(with_c / no_c.max(0.001)),
            "leiden_ms": leiden,
            "derived_fsync_and_cache_write_ms": round3(io_derived),
        })
    };
    let watchpoint_analysis = json!({
        "crates_jev_core": watchpoint_entry(&corpora["crates_jev_core"]),
        "synthetic_150_polyglot": watchpoint_entry(&corpora["synthetic_150_polyglot"]),
        "synthetic_500_polyglot": watchpoint_entry(&corpora["synthetic_500_polyglot"]),
    });

    let threshold_checks = json!({
        "crates_jev_core_parse_le_12ms": {"actual_ms": core_parse, "threshold_ms": 12.0, "passed": core_parse <= 12.0},
        "ts_service_parse_le_0_55ms": {"actual_ms": ts_parse, "threshold_ms": 0.55, "passed": ts_parse <= 0.55},
        "syn150_ts_1file_le_1_0ms": {"actual_ms": w1_150_ts, "threshold_ms": 1.0, "passed": w1_150_ts <= 1.0},
        "syn150_rs_1file_le_1_0ms": {"actual_ms": w1_150_rs, "threshold_ms": 1.0, "passed": w1_150_rs <= 1.0},
        "syn500_ts_1file_le_2_0ms": {"actual_ms": w1_500_ts, "threshold_ms": 2.0, "passed": w1_500_ts <= 2.0},
        "syn500_rs_1file_le_2_0ms": {"actual_ms": w1_500_rs, "threshold_ms": 2.0, "passed": w1_500_rs <= 2.0},
        "syn150_w1_ts_compute_le_50pct_cold": {"actual_ms": w1_150_ts, "cold_ms": syn150_cold_parse, "actual_ratio": w1_150_ratio, "threshold_ratio": 0.50, "passed": w1_150_ratio <= 0.50},
        "syn150_leiden_le_2_0ms": {"actual_ms": leiden_150, "threshold_ms": 2.0, "passed": leiden_150 <= 2.0},
        "syn500_leiden_le_15_0ms": {"actual_ms": leiden_500, "threshold_ms": 15.0, "passed": leiden_500 <= 15.0},
        "crates_jev_core_mmap_open_le_0_60ms": {"actual_ms": mmap_core, "threshold_ms": 0.60, "passed": mmap_core <= 0.60},
        "crates_jev_core_noop_reuse_le_2_5ms": {"actual_ms": noop_core, "threshold_ms": 2.5, "passed": noop_core <= 2.5},
    });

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

    let payload = json!({
        "schema_version": 1,
        "phase": "2A.6",
        "code_sha": git_out("HEAD"),
        "code_tree_sha": git_out("HEAD^{tree}"),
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
        "w2_persistent_cache": {
            "synthetic_150_polyglot": w2_150
        },
        "crates_jev_core_stage_breakdown": core_stage,
        "watchpoint_analysis": watchpoint_analysis,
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
