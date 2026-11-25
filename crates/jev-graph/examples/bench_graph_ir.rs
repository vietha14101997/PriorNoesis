use jev_graph::python_ir::collect_python_sources;
use jev_graph::{Confidence, PythonGraphBuilder, RelationKind};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn cmd_stdout(cmd: &str, args: &[&str], cwd: Option<&Path>) -> String {
    let mut c = Command::new(cmd);
    c.args(args);
    if let Some(dir) = cwd {
        c.current_dir(dir);
    }
    match c.output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => "unknown".to_string(),
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize(mut samples_ms: Vec<f64>) -> serde_json::Value {
    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let r = |v: f64| (v * 1000.0).round() / 1000.0;
    json!({
        "runs": samples_ms.len(),
        "min_ms": r(samples_ms[0]),
        "median_ms": r(percentile(&samples_ms, 0.50)),
        "p95_ms": r(percentile(&samples_ms, 0.95)),
        "max_ms": r(*samples_ms.last().unwrap()),
    })
}

fn build_synthetic_50_module_repo() -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    map.insert(
        "core.py".to_string(),
        b"class ImplA:\n    def run(self, x: int) -> int:\n        return x + 1\n\nclass ImplB:\n    def run(self, x: int) -> int:\n        return x + 2\n\ndef make_impl():\n    h = ImplA()\n    return h\n"
            .to_vec(),
    );
    for i in 0..49 {
        let code = format!(
            "from core import make_impl\n\ndef worker_{i}(v: int) -> int:\n    h = make_impl()\n    return h.run(v)\n"
        );
        map.insert(format!("mod_{i:02}.py"), code.into_bytes());
    }
    map
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_json: Option<PathBuf> = None;
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--out" {
            i += 1;
            out_json = args.get(i).map(PathBuf::from);
        }
        i += 1;
    }

    let root = repo_root();

    // 1. python_auth golden corpus
    let auth_dir = root.join("tests/golden_fixtures/sample_repos/python_auth");
    let auth_sources = collect_python_sources(&auth_dir);
    let auth_builder = PythonGraphBuilder::build_full_from_map(&auth_sources).unwrap();
    let auth_ir = auth_builder.graph();

    // 2. jev-suite-installer/scripts real corpus
    let scripts_dir = root.parent().unwrap().join("jev-suite-installer/scripts");
    let require_ext = std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").as_deref() == Ok("1");
    if require_ext && !scripts_dir.is_dir() {
        panic!(
            "JEV_REQUIRE_EXTERNAL_FIXTURES=1 but missing {}",
            scripts_dir.display()
        );
    }
    let scripts_json = if scripts_dir.is_dir() {
        let scripts_src = collect_python_sources(&scripts_dir);
        let mut full_samples = Vec::new();
        for _ in 0..5 {
            let t0 = Instant::now();
            let _ = std::hint::black_box(
                PythonGraphBuilder::build_full_from_map(&scripts_src).unwrap(),
            );
            full_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let b = PythonGraphBuilder::build_full_from_map(&scripts_src).unwrap();
        let ir = b.graph();
        let extracted = ir
            .edges
            .iter()
            .filter(|e| e.confidence == Confidence::Extracted)
            .count();
        let inferred = ir
            .edges
            .iter()
            .filter(|e| e.confidence == Confidence::Inferred)
            .count();
        json!({
            "files": ir.files.len(),
            "nodes": ir.nodes.len(),
            "edges": ir.edges.len(),
            "extracted_edges": extracted,
            "inferred_edges": inferred,
            "unresolved_references": ir.unresolved_references.len(),
            "full_build": summarize(full_samples),
        })
    } else {
        json!({"skipped": true})
    };

    // 3. Synthetic 50-module Python package: full vs leaf edit vs core conservative invalidation
    let mut syn_src = build_synthetic_50_module_repo();
    let mut syn_full_samples = Vec::new();
    let mut syn_leaf_samples = Vec::new();
    let mut syn_core_samples = Vec::new();
    for iter in 0..10 {
        let t0 = Instant::now();
        let mut b = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
        syn_full_samples.push(t0.elapsed().as_secs_f64() * 1000.0);

        let leaf_code = format!(
            "from core import make_impl\n\ndef worker_48(v: int) -> int:\n    h = make_impl()\n    return h.run(v) + {iter}\n"
        );
        let t1 = Instant::now();
        let _ = b
            .apply_changes(
                &BTreeMap::from([("mod_48.py".to_string(), leaf_code.into_bytes())]),
                &BTreeSet::new(),
            )
            .unwrap();
        syn_leaf_samples.push(t1.elapsed().as_secs_f64() * 1000.0);

        let core_code = if iter % 2 == 0 {
            b"class ImplA:\n    def run(self, x: int) -> int:\n        return x + 1\n\nclass ImplB:\n    def run(self, x: int) -> int:\n        return x + 2\n\ndef make_impl():\n    h = ImplB()\n    return h\n"
                .to_vec()
        } else {
            syn_src["core.py"].clone()
        };
        let t2 = Instant::now();
        let rep = b
            .apply_changes(
                &BTreeMap::from([("core.py".to_string(), core_code)]),
                &BTreeSet::new(),
            )
            .unwrap();
        syn_core_samples.push(t2.elapsed().as_secs_f64() * 1000.0);
        assert!(rep.conservative_fallback_triggered || iter % 2 == 1);
    }

    // Verify incremental == full equivalence on core conservative mutation
    let mut inc_check = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
    let mutated_core = b"class ImplA:\n    def run(self, x: int) -> int:\n        return x + 1\n\nclass ImplB:\n    def run(self, x: int) -> int:\n        return x + 2\n\ndef make_impl():\n    h = ImplB()\n    return h\n"
        .to_vec();
    inc_check
        .apply_changes(
            &BTreeMap::from([("core.py".to_string(), mutated_core.clone())]),
            &BTreeSet::new(),
        )
        .unwrap();
    syn_src.insert("core.py".to_string(), mutated_core);
    let full_check = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
    assert_eq!(inc_check.graph(), full_check.graph());

    let out = json!({
        "phase": "2A.3",
        "git_head_sha": cmd_stdout("git", &["rev-parse", "HEAD"], Some(&root)),
        "git_tree_sha": cmd_stdout("git", &["rev-parse", "HEAD^{tree}"], Some(&root)),
        "python_auth": {
            "files": auth_ir.files.len(),
            "nodes": auth_ir.nodes.len(),
            "edges": auth_ir.edges.len(),
            "calls_edges": auth_ir.edges.iter().filter(|e| e.relation == RelationKind::Calls).count(),
            "unresolved_references": auth_ir.unresolved_references.len(),
        },
        "jev_suite_installer_scripts": scripts_json,
        "synthetic_50_module_repo": {
            "files": 50,
            "full_build": summarize(syn_full_samples),
            "incremental_leaf_edit": summarize(syn_leaf_samples),
            "incremental_core_conservative_invalidation": summarize(syn_core_samples),
            "incremental_equals_full_verified": true,
        }
    });

    let serialized = serde_json::to_string_pretty(&out).unwrap() + "\n";
    if let Some(p) = out_json {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, &serialized).unwrap();
    }
    println!("{serialized}");
}
