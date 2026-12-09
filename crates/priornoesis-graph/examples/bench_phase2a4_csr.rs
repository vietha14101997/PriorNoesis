use priornoesis_graph::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, GraphIndexView,
    GraphPublisher, MmapCsrView, PublishOptions, PublishOutcome, PythonGraphBuilder,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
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
    let p95_idx = ((0.95 * (n as f64)).ceil() as usize).saturating_sub(1).min(n - 1);
    let p95_ms = sorted[p95_idx];
    json!({
        "runs": n,
        "min_ms": (min_ms * 1000.0).round() / 1000.0,
        "median_ms": (median_ms * 1000.0).round() / 1000.0,
        "p95_ms": (p95_ms * 1000.0).round() / 1000.0,
        "max_ms": (max_ms * 1000.0).round() / 1000.0,
        "raw_samples_ms": sorted.iter().map(|v| (v * 1000.0).round() / 1000.0).collect::<Vec<_>>()
    })
}

fn build_synthetic_repo(dir: &Path, modules: usize) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("core.py"),
        "def base_fn(x):\n    return x + 1\n\nclass Base:\n    def work(self):\n        return base_fn(1)\n",
    )
    .unwrap();
    for i in 1..modules {
        let content = format!(
            "from core import Base, base_fn\n\nclass Mod{i}(Base):\n    def run(self):\n        return base_fn({i})\n"
        );
        fs::write(dir.join(format!("mod_{i:03}.py")), content).unwrap();
    }
}

fn bench_worktree(name: &str, worktree: &Path, warmup: usize, runs: usize) -> Value {
    let builder = PythonGraphBuilder::try_build_full_from_dir(worktree).unwrap();
    let ir = builder.graph();
    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0x11; 16],
        built_at_unix: 1_764_096_000,
    };

    let mut compile_samples = Vec::with_capacity(runs);
    let mut snapshot_bytes = 0usize;
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let snap = compile_graph_ir_to_csr(ir, meta).unwrap();
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        snapshot_bytes = bytes.len();
        if i >= warmup {
            compile_samples.push(ms);
        }
    }

    let tmp = TempDir::new().unwrap();
    let graphs_dir = tmp.path().join("graphs");

    let mut publish_cold_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let run_graphs = graphs_dir.join(format!("cold_{i}"));
        let t0 = Instant::now();
        let res = GraphPublisher::publish_worktree(worktree, &run_graphs, &PublishOptions::default())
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

    let mut noop_samples = Vec::with_capacity(runs);
    for i in 0..(warmup + runs) {
        let t0 = Instant::now();
        let res = GraphPublisher::publish_worktree(worktree, &reuse_graphs, &PublishOptions::default())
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
        }
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmup {
            traversal_samples.push(ms);
        }
    }

    let node_count = view.node_count();
    let edge_count = view.edge_count();
    json!({
        "corpus": name,
        "files": ir.files.len(),
        "nodes": node_count,
        "edges": edge_count,
        "snapshot_bytes": snapshot_bytes,
        "bytes_per_node": if node_count == 0 { 0.0 } else { ((snapshot_bytes as f64 / node_count as f64) * 100.0).round() / 100.0 },
        "bytes_per_edge": if edge_count == 0 { 0.0 } else { ((snapshot_bytes as f64 / edge_count as f64) * 100.0).round() / 100.0 },
        "workloads": {
            "csr_compile_and_serialize": summarize_samples(&compile_samples),
            "full_publish_cold": summarize_samples(&publish_cold_samples),
            "publish_noop_reuse": summarize_samples(&noop_samples),
            "mmap_header_check": summarize_samples(&hdr_samples),
            "mmap_full_validated_open": summarize_samples(&full_open_samples),
            "csr_1hop_traversal": summarize_samples(&traversal_samples),
        }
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
    let auth_dir = root.join("tests/golden_fixtures/sample_repos/python_auth");
    let scripts_dir = root.parent().unwrap().join("jev-suite-installer/scripts");

    let syn50_dir = TempDir::new().unwrap();
    build_synthetic_repo(syn50_dir.path(), 50);

    let syn200_dir = TempDir::new().unwrap();
    build_synthetic_repo(syn200_dir.path(), 200);

    let mut corpora = BTreeMap::new();
    corpora.insert(
        "python_auth",
        bench_worktree("python_auth", &auth_dir, 3, 10),
    );
    if scripts_dir.is_dir() {
        corpora.insert(
            "jev_suite_installer_scripts",
            bench_worktree("jev_suite_installer_scripts", &scripts_dir, 2, 10),
        );
    } else if std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").is_ok_and(|v| v == "1") {
        panic!("JEV_REQUIRE_EXTERNAL_FIXTURES=1 but jev-suite-installer/scripts missing");
    }
    corpora.insert(
        "synthetic_50_modules",
        bench_worktree("synthetic_50_modules", syn50_dir.path(), 3, 10),
    );
    corpora.insert(
        "synthetic_200_modules",
        bench_worktree("synthetic_200_modules", syn200_dir.path(), 2, 10),
    );

    let git_out = |arg: &str| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["rev-parse", arg])
            .output()
            .expect("git rev-parse");
        assert!(out.status.success(), "git rev-parse {arg} failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let code_sha = git_out("HEAD");
    let code_tree_sha = git_out("HEAD^{tree}");

    let payload = json!({
        "schema_version": 1,
        "phase": "2A.4",
        "code_sha": code_sha,
        "code_tree_sha": code_tree_sha,
        "conventions": {
            "median_ms": "conventional even-count average (sorted[n/2 - 1] + sorted[n/2]) / 2.0",
            "p95_ms": "nearest-rank ceil(0.95 * n) - 1"
        },
        "corpora": corpora
    });

    let serialized = serde_json::to_string_pretty(&payload).unwrap();
    if let Some(p) = out_path {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, format!("{serialized}\n")).unwrap();
    } else {
        println!("{serialized}");
    }
}
