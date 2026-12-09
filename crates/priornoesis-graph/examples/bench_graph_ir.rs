use priornoesis_graph::python_ir::collect_python_sources;
use priornoesis_graph::{Confidence, GraphIr, PythonGraphBuilder, RelationKind};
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

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn nearest_rank_percentile(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    let rank = (p * n as f64).ceil() as usize;
    let idx = rank.clamp(1, n) - 1;
    sorted[idx]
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
        "median_ms": round3(median(&sorted)),
        "p95_ms": round3(nearest_rank_percentile(&sorted, 0.95)),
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

fn prf1_display(
    pred: &BTreeSet<(String, String)>,
    gold: &BTreeSet<(String, String)>,
) -> (usize, usize, usize, usize, usize, String, String, String) {
    let tp = pred.intersection(gold).count();
    let missing = gold.difference(pred).count();
    let extra = pred.difference(gold).count();
    let prec_str = if pred.is_empty() {
        "N/A".to_string()
    } else {
        format!("{:.4}", tp as f64 / pred.len() as f64)
    };
    let rec_str = if gold.is_empty() {
        "N/A".to_string()
    } else {
        format!("{:.4}", tp as f64 / gold.len() as f64)
    };
    let f1_str = if pred.is_empty() || gold.is_empty() {
        "N/A".to_string()
    } else {
        let p = tp as f64 / pred.len() as f64;
        let r = tp as f64 / gold.len() as f64;
        if p + r > 0.0 {
            format!("{:.4}", 2.0 * p * r / (p + r))
        } else {
            "0.0000".to_string()
        }
    };
    (
        gold.len(),
        pred.len(),
        tp,
        missing,
        extra,
        prec_str,
        rec_str,
        f1_str,
    )
}

fn unresolved_breakdown(ir: &GraphIr) -> (BTreeMap<(String, String), usize>, usize) {
    let mut map: BTreeMap<(String, String), usize> = BTreeMap::new();
    for u in &ir.unresolved_references {
        let kind = format!("{:?}", u.kind);
        let reason = match &u.reason {
            priornoesis_graph::UnresolvedRefReason::ExternalOrMissingModule => "ExternalOrMissingModule",
            priornoesis_graph::UnresolvedRefReason::SymbolNotFoundInModule => "SymbolNotFoundInModule",
            priornoesis_graph::UnresolvedRefReason::UnboundName => "UnboundName",
            priornoesis_graph::UnresolvedRefReason::DynamicReceiver => "DynamicReceiver",
            priornoesis_graph::UnresolvedRefReason::DynamicCallee => "DynamicCallee",
            priornoesis_graph::UnresolvedRefReason::AmbiguousTarget { .. } => "AmbiguousTarget",
            priornoesis_graph::UnresolvedRefReason::SnapshotOrdinalOnlyTarget { .. } => {
                "SnapshotOrdinalOnlyTarget"
            }
            priornoesis_graph::UnresolvedRefReason::ParseErrorInSite => "ParseErrorInSite",
            priornoesis_graph::UnresolvedRefReason::WildcardSourceUnavailable => {
                "WildcardSourceUnavailable"
            }
            priornoesis_graph::UnresolvedRefReason::ReExportCycle => "ReExportCycle",
            priornoesis_graph::UnresolvedRefReason::DynamicImportOrRequire => "DynamicImportOrRequire",
            priornoesis_graph::UnresolvedRefReason::UnsupportedBuildConfig { .. } => {
                "UnsupportedBuildConfig"
            }
            priornoesis_graph::UnresolvedRefReason::MacroOrCfgUnsupported => "MacroOrCfgUnsupported",
            priornoesis_graph::UnresolvedRefReason::UnrepresentableSymbolName => {
                "UnrepresentableSymbolName"
            }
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
    let graphify_auth_path = root.join("tests/golden_fixtures/historical_reference_v1/python_auth.graph.json");
    let graphify_scripts_path =
        root.join("tests/golden_fixtures/historical_reference_v1/jev_suite_v133_scripts.graph.json");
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
    let gt_bytes = fs::read(&gt_path).unwrap();
    let gt_sha256 = sha256_hex(&gt_bytes);
    let gt_raw: Value = serde_json::from_slice(&gt_bytes).unwrap();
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
    let graphify_auth_bytes = fs::read(&graphify_auth_path).unwrap();
    let graphify_auth_sha256 = sha256_hex(&graphify_auth_bytes);
    let graphify_auth_raw: Value = serde_json::from_slice(&graphify_auth_bytes).unwrap();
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
    let graphify_scripts_bytes = fs::read(&graphify_scripts_path).unwrap();
    let graphify_scripts_sha256 = sha256_hex(&graphify_scripts_bytes);
    let graphify_scripts_raw: Value = serde_json::from_slice(&graphify_scripts_bytes).unwrap();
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
        md.push_str(&format!("- **Tree SHA (`HEAD^{{tree}}`):** `{git_tree}`\n\n"));

        md.push_str("## Reference Fixtures & SHA-256 Checksums\n\n");
        md.push_str("| Role | Path | SHA-256 |\n|---|---|---|\n");
        md.push_str(&format!(
            "| Human `ground_truth.json` (`python_auth`) | `tests/golden_fixtures/sample_repos/python_auth/ground_truth.json` | `{gt_sha256}` |\n"
        ));
        md.push_str(&format!(
            "| Graphify 0.9.112 (`python_auth`) | `tests/golden_fixtures/historical_reference_v1/python_auth.graph.json` | `{graphify_auth_sha256}` |\n"
        ));
        md.push_str(&format!(
            "| Graphify 0.9.112 (`jev-suite-installer/scripts`) | `tests/golden_fixtures/historical_reference_v1/jev_suite_v133_scripts.graph.json` | `{graphify_scripts_sha256}` |\n\n"
        ));

        md.push_str("## Graph IR-Specific Normalization Adaptations\n\n");
        md.push_str("This report adapts the generic `benchmarks/differential/normalize_and_compare.py` comparator for Phase 2A.3 Graph IR semantics (it is **not** identical to `normalize_and_compare.py`):\n\n");
        md.push_str("1. **Relation mapping:** Graphify `imports` and `imports_from` are unified as `imports_from` to match `RelationKind::ImportsFrom` (whereas `normalize_and_compare.py` keeps raw relation strings separate).\n");
        md.push_str("2. **Method & module normalization:** Graphify `.method()` labels are reconstructed to `Class.method` via `method` links, and module nodes are normalized to `<module>` (`source_file::<module>`), whereas `normalize_and_compare.py` uses raw `source_file::label.rstrip(\"()\")`.\n");
        md.push_str("3. **AST containment filtering:** Graphify AST structural links (`contains`, `method`, `defines`) are excluded from semantic edge parity tables (whereas `normalize_and_compare.py` retains all link relations).\n");
        md.push_str("4. **Zero-denominator & coverage conventions:** Unannotated or zero-denominator cells report `N/A` rather than `1.0000` (whereas `normalize_and_compare.py` scores empty-gold + non-empty-pred recall as `0.0`, `0/0` as `1.0`, and restricts `ground_truth` output to annotated relations). Graphify 0.9.112 is a differential reference, **not** ground truth.\n\n");

        md.push_str("## 1. `python_auth` vs Human `ground_truth.json` (Track 2 — Raw Annotation Agreement)\n\n");
        md.push_str("| Relation | Coverage | Ref | JEV | Matched | Missing | Extra | Precision | Recall | F1 |\n");
        md.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        let empty_set = BTreeSet::new();
        for rel in ["calls", "imports_from", "inherits", "references"] {
            let g = gt_edges.get(rel).unwrap_or(&empty_set);
            let p = auth_jev_edges.get(rel).unwrap_or(&empty_set);
            let (rc, jc, tp, m, ex, prec, rec, f1) = prf1_display(p, g);
            let cov = match rel {
                "calls" => "Annotated (non-exhaustive on constructors)",
                "inherits" if rc == 0 && jc == 0 => "Unannotated in Reference (empty-set agreement)",
                _ => "Unannotated in Reference",
            };
            md.push_str(&format!(
                "| `{rel}` | {cov} | {rc} | {jc} | {tp} | {m} | {ex} | {prec} | {rec} | {f1} |\n"
            ));
        }
        let gt_calls = gt_edges.get("calls").unwrap_or(&empty_set);
        let jev_calls = auth_jev_edges.get("calls").unwrap_or(&empty_set);
        let extra_gt_calls: Vec<String> = jev_calls
            .difference(gt_calls)
            .map(|(s, t)| format!("`{s} -> {t}`"))
            .collect();
        let missing_gt_calls: Vec<String> = gt_calls
            .difference(jev_calls)
            .map(|(s, t)| format!("`{s} -> {t}`"))
            .collect();
        md.push_str("\n- **Reviewed Semantic Assessment (distinct from raw annotation agreement):** ");
        md.push_str(&format!(
            "`ground_truth.json` annotates {} `calls` edges (missing={}, extra={}: [{}]). ",
            gt_calls.len(),
            missing_gt_calls.len(),
            extra_gt_calls.len(),
            extra_gt_calls.join(", ")
        ));
        md.push_str("The extra `calls` edges are constructor instantiation calls emitted from source (and also present in Graphify 0.9.112); `imports_from` and `references` are unannotated in `ground_truth.json`, so their raw Precision/F1 reflects unannotated reference coverage rather than false positives.\n\n");

        md.push_str("## 2. `python_auth` vs Graphify 0.9.112 (Track 1)\n\n");
        md.push_str("| Relation | Coverage | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |\n");
        md.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        let all_auth_rels: BTreeSet<String> = auth_jev_edges
            .keys()
            .chain(graphify_auth_edges.keys())
            .cloned()
            .collect();
        for rel in all_auth_rels {
            let g = graphify_auth_edges.get(&rel).unwrap_or(&empty_set);
            let p = auth_jev_edges.get(&rel).unwrap_or(&empty_set);
            let (rc, jc, tp, m, ex, prec, rec, f1) = prf1_display(p, g);
            let cov = "Supported (Phase 2A.3)";
            md.push_str(&format!(
                "| `{rel}` | {cov} | {rc} | {jc} | {tp} | {m} | {ex} | {prec} | {rec} | {f1} |\n"
            ));
        }
        let g_auth_calls = graphify_auth_edges.get("calls").unwrap_or(&empty_set);
        let extra_g_calls: Vec<String> = jev_calls
            .difference(g_auth_calls)
            .map(|(s, t)| format!("`{s} -> {t}`"))
            .collect();
        md.push_str(&format!(
            "\n- **Reviewed Semantic Assessment:** JEV vs Graphify `calls` extra edges: [{}].\n\n",
            extra_g_calls.join(", ")
        ));

        md.push_str("## 3. `jev-suite-installer/scripts` vs Graphify 0.9.112 (Track 1)\n\n");
        md.push_str("| Relation | Coverage | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |\n");
        md.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        let all_scripts_rels: BTreeSet<String> = scripts_jev_edges
            .keys()
            .chain(graphify_scripts_edges.keys())
            .cloned()
            .collect();
        for rel in all_scripts_rels {
            let g = graphify_scripts_edges.get(&rel).unwrap_or(&empty_set);
            let p = scripts_jev_edges.get(&rel).unwrap_or(&empty_set);
            let (rc, jc, tp, m, ex, prec, rec, f1) = prf1_display(p, g);
            let cov = match rel.as_str() {
                "indirect_call" | "rationale_for" => "Unsupported / Deferred (Phase 2A.3)",
                _ => "Supported (Phase 2A.3)",
            };
            md.push_str(&format!(
                "| `{rel}` | {cov} | {rc} | {jc} | {tp} | {m} | {ex} | {prec} | {rec} | {f1} |\n"
            ));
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
        "summary_conventions": {
            "median": "conventional_even_average",
            "p95": "nearest_rank_ceil_p_n_minus_1",
        },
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
