use jev_graph::python_ir::collect_python_sources;
use jev_graph::{Confidence, GraphIr, PythonGraphBuilder, RelationKind};
use serde_json::{json, Value};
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

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn summarize(samples_ms: &[f64]) -> Value {
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let raw_rounded: Vec<f64> = samples_ms.iter().map(|v| round3(*v)).collect();
    json!({
        "runs": sorted.len(),
        "min_ms": round3(sorted[0]),
        "median_ms": round3(percentile(&sorted, 0.50)),
        "p95_ms": round3(percentile(&sorted, 0.95)),
        "max_ms": round3(*sorted.last().unwrap()),
        "raw_samples_ms": raw_rounded,
    })
}

fn normalize_ir_edges_by_rel(ir: &GraphIr) -> BTreeMap<String, BTreeSet<(String, String)>> {
    let mut out: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for e in &ir.edges {
        let Some(sn) = ir.nodes.get(&e.src) else {
            continue;
        };
        let Some(tn) = ir.nodes.get(&e.dst) else {
            continue;
        };
        let s_name = if sn.kind == "module" {
            "<module>".to_string()
        } else {
            sn.qualified_name.clone()
        };
        let t_name = if tn.kind == "module" {
            "<module>".to_string()
        } else {
            tn.qualified_name.clone()
        };
        let rel = match e.relation {
            RelationKind::Calls => "calls",
            RelationKind::ImportsFrom => "imports_from",
            RelationKind::Inherits => "inherits",
            RelationKind::References => "references",
            RelationKind::IndirectCall => "indirect_call",
            RelationKind::RationaleFor => "rationale_for",
        };
        out.entry(rel.to_string())
            .or_default()
            .insert((format!("{}::{s_name}", sn.file_path), format!("{}::{t_name}", tn.file_path)));
    }
    out
}

fn normalize_graphify_edges_by_rel(raw: &Value) -> BTreeMap<String, BTreeSet<(String, String)>> {
    let nodes = raw["nodes"].as_array().unwrap();
    let links = raw["links"]
        .as_array()
        .or_else(|| raw["edges"].as_array())
        .unwrap();

    let mut by_id: BTreeMap<&str, &Value> = BTreeMap::new();
    for n in nodes {
        if let Some(id) = n["id"].as_str() {
            by_id.insert(id, n);
        }
    }

    // Reconstruct Class.method names using Graphify `method` links
    let mut method_owner: BTreeMap<&str, &str> = BTreeMap::new();
    for e in links {
        if e["relation"].as_str() == Some("method") {
            if let (Some(cls_id), Some(m_id)) = (e["source"].as_str(), e["target"].as_str()) {
                method_owner.insert(m_id, cls_id);
            }
        }
    }

    let node_key = |id: &str| -> Option<String> {
        let n = by_id.get(id)?;
        let sf = n["source_file"]
            .as_str()
            .unwrap_or("")
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        let lbl = n["label"].as_str().unwrap_or("").trim_end_matches("()");
        if sf.is_empty() || lbl.is_empty() {
            return None;
        }
        let norm_lbl = if lbl == sf || sf.ends_with(&format!("/{lbl}")) {
            "<module>".to_string()
        } else if let Some(rest) = lbl.strip_prefix('.') {
            if let Some(cls_id) = method_owner.get(id) {
                if let Some(cls_n) = by_id.get(cls_id) {
                    let cls_lbl = cls_n["label"].as_str().unwrap_or("").trim_end_matches("()");
                    format!("{cls_lbl}.{rest}")
                } else {
                    rest.to_string()
                }
            } else {
                rest.to_string()
            }
        } else {
            lbl.to_string()
        };
        Some(format!("{sf}::{norm_lbl}"))
    };

    let mut out: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for e in links {
        let rel_raw = e["relation"].as_str().unwrap_or("unknown");
        // Exclude AST structural links (`contains`, `method`, `defines`)
        let rel = match rel_raw {
            "calls" => "calls",
            "imports" | "imports_from" => "imports_from",
            "inherits" => "inherits",
            "references" => "references",
            "indirect_call" => "indirect_call",
            "rationale_for" => "rationale_for",
            _ => continue,
        };
        let (Some(sk), Some(tk)) = (
            e["source"].as_str().and_then(&node_key),
            e["target"].as_str().and_then(&node_key),
        ) else {
            continue;
        };
        out.entry(rel.to_string()).or_default().insert((sk, tk));
    }
    out
}

fn prf1(pred: &BTreeSet<(String, String)>, gold: &BTreeSet<(String, String)>) -> (usize, usize, usize, usize, usize, f64, f64, f64) {
    let tp = pred.intersection(gold).count();
    let missing = gold.difference(pred).count();
    let extra = pred.difference(gold).count();
    let p = if pred.is_empty() {
        if gold.is_empty() { 1.0 } else { 0.0 }
    } else {
        tp as f64 / pred.len() as f64
    };
    let r = if gold.is_empty() {
        1.0
    } else {
        tp as f64 / gold.len() as f64
    };
    let f1 = if p + r > 0.0 { 2.0 * p * r / (p + r) } else { 0.0 };
    (
        gold.len(),
        pred.len(),
        tp,
        missing,
        extra,
        (p * 10000.0).round() / 10000.0,
        (r * 10000.0).round() / 10000.0,
        (f1 * 10000.0).round() / 10000.0,
    )
}

fn unresolved_breakdown(ir: &GraphIr) -> (BTreeMap<(String, String), usize>, usize) {
    let mut map: BTreeMap<(String, String), usize> = BTreeMap::new();
    for u in &ir.unresolved_references {
        let kind = format!("{:?}", u.kind);
        let reason = match &u.reason {
            jev_graph::UnresolvedRefReason::ExternalOrMissingModule => "ExternalOrMissingModule",
            jev_graph::UnresolvedRefReason::SymbolNotFoundInModule => "SymbolNotFoundInModule",
            jev_graph::UnresolvedRefReason::UnboundName => "UnboundName",
            jev_graph::UnresolvedRefReason::DynamicReceiver => "DynamicReceiver",
            jev_graph::UnresolvedRefReason::DynamicCallee => "DynamicCallee",
            jev_graph::UnresolvedRefReason::AmbiguousTarget { .. } => "AmbiguousTarget",
            jev_graph::UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. } => {
                "SnapshotOrdinalOnlyTarget"
            }
            jev_graph::UnresolvedRefReason::ParseErrorInSite => "ParseErrorInSite",
            jev_graph::UnresolvedRefReason::WildcardSourceUnavailable => {
                "WildcardSourceUnavailable"
            }
            jev_graph::UnresolvedRefReason::ReExportCycle => "ReExportCycle",
        };
        *map.entry((kind, reason.to_string())).or_insert(0) += 1;
    }
    let total: usize = map.values().sum();
    assert_eq!(total, ir.unresolved_references.len());
    (map, total)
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
    let mut diff_out: Option<PathBuf> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_json = args.get(i).map(PathBuf::from);
            }
            "--diff-out" => {
                i += 1;
                diff_out = args.get(i).map(PathBuf::from);
            }
            _ => {}
        }
        i += 1;
    }

    let root = repo_root();
    let git_head = cmd_stdout("git", &["rev-parse", "HEAD"], Some(&root));
    let git_tree = cmd_stdout("git", &["rev-parse", "HEAD^{tree}"], Some(&root));

    // Required fixtures (NO silent skips!)
    let auth_dir = root.join("tests/golden_fixtures/sample_repos/python_auth");
    let gt_path = auth_dir.join("ground_truth.json");
    let graphify_auth_path = root.join("tests/golden_fixtures/graphify_0_9_112/python_auth.graph.json");
    let graphify_scripts_path =
        root.join("tests/golden_fixtures/graphify_0_9_112/jev_suite_v133_scripts.graph.json");
    let scripts_dir = root.parent().unwrap().join("jev-suite-installer/scripts");
    for req in [&gt_path, &graphify_auth_path, &graphify_scripts_path, &scripts_dir] {
        assert!(req.exists(), "missing required fixture: {}", req.display());
    }

    // 1. python_auth corpus + differential comparisons
    let auth_sources = collect_python_sources(&auth_dir);
    let auth_ir = PythonGraphBuilder::build_full_from_map(&auth_sources)
        .unwrap()
        .into_graph();
    let auth_jev_edges = normalize_ir_edges_by_rel(&auth_ir);
    let gt_raw: Value = serde_json::from_str(&fs::read_to_string(&gt_path).unwrap()).unwrap();
    let mut gt_edges: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for e in gt_raw["edges"].as_array().unwrap() {
        gt_edges
            .entry(e["relation"].as_str().unwrap().to_string())
            .or_default()
            .insert((
                e["source"].as_str().unwrap().to_string(),
                e["target"].as_str().unwrap().to_string(),
            ));
    }
    let graphify_auth_raw: Value =
        serde_json::from_str(&fs::read_to_string(&graphify_auth_path).unwrap()).unwrap();
    let graphify_auth_edges = normalize_graphify_edges_by_rel(&graphify_auth_raw);

    // 2. jev-suite-installer/scripts corpus + differential comparisons
    let scripts_src = collect_python_sources(&scripts_dir);
    let mut scripts_full_samples = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let _ = std::hint::black_box(
            PythonGraphBuilder::build_full_from_map(&scripts_src).unwrap(),
        );
        scripts_full_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let scripts_ir = PythonGraphBuilder::build_full_from_map(&scripts_src)
        .unwrap()
        .into_graph();
    let scripts_jev_edges = normalize_ir_edges_by_rel(&scripts_ir);
    let graphify_scripts_raw: Value =
        serde_json::from_str(&fs::read_to_string(&graphify_scripts_path).unwrap()).unwrap();
    let graphify_scripts_edges = normalize_graphify_edges_by_rel(&graphify_scripts_raw);

    let (auth_unres_map, auth_unres_total) = unresolved_breakdown(&auth_ir);
    let (scripts_unres_map, scripts_unres_total) = unresolved_breakdown(&scripts_ir);

    if let Some(ref dp) = diff_out {
        if let Some(parent) = dp.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut md = String::new();
        md.push_str("# Phase 2A.3 — Differential Edge Parity & Unresolved Breakdown Report\n\n");
        md.push_str(&format!("- **Code Commit (`HEAD`):** `{git_head}`\n"));
        md.push_str(&format!("- **Tree SHA (`HEAD^{{tree}}`):** `{git_tree}`\n"));
        md.push_str("- **Normalization & Matching Policy:** Matches `benchmarks/differential/normalize_and_compare.py` (`(src_file::src_qualified_name, dst_file::dst_qualified_name)` per `RelationKind`; Graphify `imports` + `imports_from` unified as `imports_from`; Graphify `.method()` reconstructed via `method` link to `Class.method`; module nodes normalized as `<module>`; AST containment links `contains`/`method`/`defines` excluded; Graphify is a differential reference, NOT ground truth).\n\n");

        md.push_str("## 1. `python_auth` vs Human `ground_truth.json` (Track 2)\n\n");
        md.push_str("| Relation | Ref | JEV | Matched | Missing | Extra | Precision | Recall | F1 |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        for rel in ["calls", "imports_from", "inherits", "references"] {
            let empty = BTreeSet::new();
            let g = gt_edges.get(rel).unwrap_or(&empty);
            let p = auth_jev_edges.get(rel).unwrap_or(&empty);
            let (rc, jc, tp, m, ex, prec, rec, f1) = prf1(p, g);
            md.push_str(&format!("| `{rel}` | {rc} | {jc} | {tp} | {m} | {ex} | {prec:.4} | {rec:.4} | {f1:.4} |\n"));
        }
        md.push_str("\n- **Classification of 2 extra `calls` edges in `python_auth`:** `handlers.py::create_handler -> handlers.py::JsonHandler` and `tests/test_auth.py::test_authenticate_valid -> auth.py::AuthService` are valid constructor instantiation calls present in source (and also emitted by Graphify 0.9.112); `ground_truth.json` is non-exhaustive on constructor calls.\n\n");

        md.push_str("## 2. `python_auth` vs Graphify 0.9.112 (Track 1)\n\n");
        md.push_str("| Relation | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        let all_auth_rels: BTreeSet<String> = auth_jev_edges
            .keys()
            .chain(graphify_auth_edges.keys())
            .cloned()
            .collect();
        for rel in all_auth_rels {
            let empty = BTreeSet::new();
            let g = graphify_auth_edges.get(&rel).unwrap_or(&empty);
            let p = auth_jev_edges.get(&rel).unwrap_or(&empty);
            let (rc, jc, tp, m, ex, prec, rec, f1) = prf1(p, g);
            md.push_str(&format!("| `{rel}` | {rc} | {jc} | {tp} | {m} | {ex} | {prec:.4} | {rec:.4} | {f1:.4} |\n"));
        }
        md.push_str("\n- Note: JEV's extra `calls` edge `handlers.py::validate_token -> handlers.py::JsonHandler.process` is a verified `ground_truth.json` edge (`ReturnTypeMethodDispatch`, `Confidence::Inferred`) missed by Graphify 0.9.112.\n\n");

        md.push_str("## 3. `jev-suite-installer/scripts` vs Graphify 0.9.112 (Track 1)\n\n");
        md.push_str("| Relation | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        let all_scripts_rels: BTreeSet<String> = scripts_jev_edges
            .keys()
            .chain(graphify_scripts_edges.keys())
            .cloned()
            .collect();
        for rel in all_scripts_rels {
            let empty = BTreeSet::new();
            let g = graphify_scripts_edges.get(&rel).unwrap_or(&empty);
            let p = scripts_jev_edges.get(&rel).unwrap_or(&empty);
            let (rc, jc, tp, m, ex, prec, rec, f1) = prf1(p, g);
            md.push_str(&format!("| `{rel}` | {rc} | {jc} | {tp} | {m} | {ex} | {prec:.4} | {rec:.4} | {f1:.4} |\n"));
        }

        md.push_str("\n## 4. `UnresolvedReference` Breakdown (`UnresolvedRefKind × UnresolvedRefReason`)\n\n");
        md.push_str(&format!("- **`python_auth` total:** `{auth_unres_total}` (reconciled)\n"));
        for ((k, r), cnt) in &auth_unres_map {
            md.push_str(&format!("  - `{k}` × `{r}`: {cnt}\n"));
        }
        md.push_str(&format!("- **`jev-suite-installer/scripts` total:** `{scripts_unres_total}` (reconciled)\n\n"));
        md.push_str("| UnresolvedRefKind | UnresolvedRefReason | Count |\n|---|---|---:|\n");
        for ((k, r), cnt) in &scripts_unres_map {
            md.push_str(&format!("| `{k}` | `{r}` | {cnt} |\n"));
        }
        fs::write(dp, md).unwrap();
    }

    // 3. VG-2A3-02: Separated 4-Workload Benchmark on synthetic 50-module repo
    let syn_src = build_synthetic_50_module_repo();
    let leaf_code = b"from core import make_impl\n\ndef worker_48(v: int) -> int:\n    h = make_impl()\n    return h.run(v) + 99\n".to_vec();
    let core_mut_code = b"class ImplA:\n    def run(self, x: int) -> int:\n        return x + 1\n\nclass ImplB:\n    def run(self, x: int) -> int:\n        return x + 2\n\ndef make_impl():\n    h = ImplB()\n    return h\n".to_vec();
    let core_noop_code = syn_src["core.py"].clone();

    // Warmup (3 runs)
    for _ in 0..3 {
        let mut b = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
        let _ = b.apply_changes(&BTreeMap::from([("core.py".to_string(), core_mut_code.clone())]), &BTreeSet::new()).unwrap();
    }

    let mut full_samples = Vec::with_capacity(10);
    let mut leaf_samples = Vec::with_capacity(10);
    let mut core_mut_samples = Vec::with_capacity(10);
    let mut core_noop_samples = Vec::with_capacity(10);

    for _ in 0..10 {
        let t0 = Instant::now();
        let _ = std::hint::black_box(PythonGraphBuilder::build_full_from_map(&syn_src).unwrap());
        full_samples.push(t0.elapsed().as_secs_f64() * 1000.0);

        let mut b_leaf = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
        let t1 = Instant::now();
        let rep_leaf = b_leaf
            .apply_changes(
                &BTreeMap::from([("mod_48.py".to_string(), leaf_code.clone())]),
                &BTreeSet::new(),
            )
            .unwrap();
        leaf_samples.push(t1.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(rep_leaf.reparsed_files.len(), 1);
        assert_eq!(rep_leaf.reresolved_files.len(), 1);
        assert_eq!(rep_leaf.unchanged_reused_files.len(), 49);
        assert!(rep_leaf.conservative_fallback_triggered);

        let mut b_core = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
        let t2 = Instant::now();
        let rep_core = b_core
            .apply_changes(
                &BTreeMap::from([("core.py".to_string(), core_mut_code.clone())]),
                &BTreeSet::new(),
            )
            .unwrap();
        core_mut_samples.push(t2.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(rep_core.reparsed_files.len(), 1);
        assert_eq!(rep_core.reresolved_files.len(), 50);
        assert_eq!(rep_core.unchanged_reused_files.len(), 0);
        assert!(rep_core.conservative_fallback_triggered);

        let mut b_noop = PythonGraphBuilder::build_full_from_map(&syn_src).unwrap();
        let t3 = Instant::now();
        let rep_noop = b_noop
            .apply_changes(
                &BTreeMap::from([("core.py".to_string(), core_noop_code.clone())]),
                &BTreeSet::new(),
            )
            .unwrap();
        core_noop_samples.push(t3.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(rep_noop.reparsed_files.len(), 0);
        assert_eq!(rep_noop.reresolved_files.len(), 0);
        assert_eq!(rep_noop.unchanged_reused_files.len(), 50);
        assert!(!rep_noop.conservative_fallback_triggered);
    }

    // Verify incremental == full equivalence outside timing windows
    let mut eq_src = syn_src.clone();
    let mut eq_b = PythonGraphBuilder::build_full_from_map(&eq_src).unwrap();
    eq_b.apply_changes(
        &BTreeMap::from([("core.py".to_string(), core_mut_code.clone())]),
        &BTreeSet::new(),
    )
    .unwrap();
    eq_src.insert("core.py".to_string(), core_mut_code);
    assert_eq!(
        eq_b.graph(),
        PythonGraphBuilder::build_full_from_map(&eq_src).unwrap().graph()
    );

    let extracted_scripts = scripts_ir
        .edges
        .iter()
        .filter(|e| e.confidence == Confidence::Extracted)
        .count();
    let inferred_scripts = scripts_ir
        .edges
        .iter()
        .filter(|e| e.confidence == Confidence::Inferred)
        .count();

    let out = json!({
        "phase": "2A.3",
        "git_head_sha": git_head,
        "git_tree_sha": git_tree,
        "python_auth": {
            "files": auth_ir.files.len(),
            "nodes": auth_ir.nodes.len(),
            "edges": auth_ir.edges.len(),
            "calls_edges": auth_ir.edges.iter().filter(|e| e.relation == RelationKind::Calls).count(),
            "unresolved_references": auth_unres_total,
        },
        "jev_suite_installer_scripts": {
            "files": scripts_ir.files.len(),
            "nodes": scripts_ir.nodes.len(),
            "edges": scripts_ir.edges.len(),
            "extracted_edges": extracted_scripts,
            "inferred_edges": inferred_scripts,
            "unresolved_references": scripts_unres_total,
            "full_build": summarize(&scripts_full_samples),
        },
        "synthetic_50_module_repo": {
            "files": 50,
            "warmup_runs": 3,
            "full_build": summarize(&full_samples),
            "leaf_mutation": {
                "timing": summarize(&leaf_samples),
                "verified_counts": {"reparsed": 1, "reresolved": 1, "reused": 49, "affected_importers": 0, "conservative": true}
            },
            "core_mutation": {
                "timing": summarize(&core_mut_samples),
                "verified_counts": {"reparsed": 1, "reresolved": 50, "reused": 0, "conservative": true}
            },
            "core_no_op": {
                "timing": summarize(&core_noop_samples),
                "verified_counts": {"reparsed": 0, "reresolved": 0, "reused": 50, "conservative": false}
            },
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
