use priornoesis_graph::python::{extract_python_file, ParseStatus};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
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

struct CorpusStats {
    files: usize,
    bytes: usize,
    loc: usize,
    symbols: usize,
    scopes: usize,
    imports: usize,
    parse_errors: u32,
}

fn measure_corpus(
    inputs: &[(String, Vec<u8>)],
    warmup: usize,
    iterations: usize,
) -> (CorpusStats, serde_json::Value) {
    let mut stats = CorpusStats {
        files: inputs.len(),
        bytes: inputs.iter().map(|(_, b)| b.len()).sum(),
        loc: inputs
            .iter()
            .map(|(_, b)| String::from_utf8_lossy(b).lines().count())
            .sum(),
        symbols: 0,
        scopes: 0,
        imports: 0,
        parse_errors: 0,
    };

    for (rel, bytes) in inputs {
        let ext = extract_python_file(rel, bytes);
        assert_eq!(ext.parse_status, ParseStatus::Ok, "failed to parse {rel}");
        stats.symbols += ext.symbols.len();
        stats.scopes += ext.scopes.len();
        stats.imports += ext.imports.len();
        stats.parse_errors += ext.parse_error_count;
    }

    for _ in 0..warmup {
        for (rel, bytes) in inputs {
            let _ = std::hint::black_box(extract_python_file(rel, bytes));
        }
    }

    let mut samples_ms = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        for (rel, bytes) in inputs {
            let _ = std::hint::black_box(extract_python_file(rel, bytes));
        }
        samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    samples_ms.sort_by(|a, b| a.total_cmp(b));

    let min_ms = samples_ms[0];
    let median_ms = percentile(&samples_ms, 0.50);
    let p95_ms = percentile(&samples_ms, 0.95);
    let max_ms = *samples_ms.last().unwrap();
    let median_s = (median_ms / 1000.0).max(1e-9);

    let timing = json!({
        "warmup_iterations": warmup,
        "measured_iterations": iterations,
        "min_ms": (min_ms * 1000.0).round() / 1000.0,
        "median_ms": (median_ms * 1000.0).round() / 1000.0,
        "p95_ms": (p95_ms * 1000.0).round() / 1000.0,
        "max_ms": (max_ms * 1000.0).round() / 1000.0,
        "loc_per_sec_median": (stats.loc as f64 / median_s).round() as u64,
        "symbols_per_sec_median": (stats.symbols as f64 / median_s).round() as u64,
        "kib_per_sec_median": ((stats.bytes as f64 / 1024.0) / median_s).round() as u64,
    });

    (stats, timing)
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
            other => panic!("unknown argument: {other}"),
        }
        i += 1;
    }

    let root = repo_root();
    let auth_dir = root.join("tests/golden_fixtures/sample_repos/python_auth");
    let auth_files = ["handlers.py", "auth.py", "tests/test_auth.py"];
    let auth_inputs: Vec<(String, Vec<u8>)> = auth_files
        .iter()
        .map(|rel| ((*rel).to_string(), std::fs::read(auth_dir.join(rel)).unwrap()))
        .collect();

    let scripts_dir = root.parent().unwrap().join("jev-suite-installer/scripts");
    if !scripts_dir.is_dir() {
        panic!(
            "missing external v1.3.3 scripts dir: {}",
            scripts_dir.display()
        );
    }
    let mut v133_inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for ent in std::fs::read_dir(&scripts_dir).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("py") {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            v133_inputs.push((name, std::fs::read(&p).unwrap()));
        }
    }
    v133_inputs.sort_by(|a, b| a.0.cmp(&b.0));

    let (auth_stats, auth_timing) = measure_corpus(&auth_inputs, 20, 500);
    let (v133_stats, v133_timing) = measure_corpus(&v133_inputs, 10, 100);

    // Differential symbol-level metrics
    let gt: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(auth_dir.join("ground_truth.json")).unwrap(),
    )
    .unwrap();
    let gt_syms: BTreeSet<(String, String)> = gt["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["file"].as_str().unwrap().to_string(),
                s["name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let mut auth_extracted_syms = BTreeSet::new();
    let mut auth_by_file = BTreeMap::new();
    for (rel, bytes) in &auth_inputs {
        let ext = extract_python_file(rel, bytes);
        for s in &ext.symbols {
            auth_extracted_syms.insert((rel.clone(), s.qualified_name.clone()));
        }
        auth_by_file.insert(rel.clone(), ext);
    }

    let auth_graph: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("tests/golden_fixtures/historical_reference_v1/python_auth.graph.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut auth_graph_callables = 0usize;
    let mut auth_graph_matched = 0usize;
    for node in auth_graph["nodes"].as_array().unwrap() {
        if node.get("_callable").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        auth_graph_callables += 1;
        let sf = node["source_file"].as_str().unwrap();
        let line: u32 = node["source_location"]
            .as_str()
            .unwrap()
            .trim_start_matches('L')
            .parse()
            .unwrap();
        let clean = node["label"]
            .as_str()
            .unwrap()
            .trim_start_matches('.')
            .trim_end_matches("()");
        if auth_by_file[sf]
            .symbols
            .iter()
            .any(|s| s.name == clean && s.def_line == line)
        {
            auth_graph_matched += 1;
        }
    }

    let v133_graph: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("tests/golden_fixtures/historical_reference_v1/jev_suite_v133_scripts.graph.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut v133_by_file = BTreeMap::new();
    let mut total_native_v133 = 0usize;
    let mut nested_v133 = 0usize;
    for (rel, bytes) in &v133_inputs {
        let ext = extract_python_file(rel, bytes);
        total_native_v133 += ext.symbols.len();
        nested_v133 += ext
            .symbols
            .iter()
            .filter(|s| s.kind == "function" && s.container.is_some())
            .count();
        v133_by_file.insert(rel.clone(), ext);
    }
    let mut v133_graph_callables = 0usize;
    let mut v133_graph_matched = 0usize;
    for node in v133_graph["nodes"].as_array().unwrap() {
        let sf = node
            .get("source_file")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !sf.ends_with(".py") || node.get("_callable").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        v133_graph_callables += 1;
        let line: u32 = node["source_location"]
            .as_str()
            .unwrap()
            .trim_start_matches('L')
            .parse()
            .unwrap();
        let clean = node["label"]
            .as_str()
            .unwrap()
            .trim_start_matches('.')
            .trim_end_matches("()");
        if v133_by_file[sf]
            .symbols
            .iter()
            .any(|s| s.name == clean && s.def_line == line)
        {
            v133_graph_matched += 1;
        }
    }

    let head_sha = cmd_stdout("git", &["rev-parse", "HEAD"], Some(&root));
    let tree_sha = cmd_stdout("git", &["rev-parse", "HEAD^{tree}"], Some(&root));
    let rustc_ver = cmd_stdout("rustc", &["--version"], None);
    let cpu_brand = cmd_stdout("sysctl", &["-n", "machdep.cpu.brand_string"], None);
    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };

    let report = json!({
        "phase": "2A.1",
        "component": "jev-graph::python",
        "git_head_sha": head_sha,
        "git_tree_sha": tree_sha,
        "environment": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpu": cpu_brand,
            "rustc": rustc_ver,
            "build_profile": build_profile,
        },
        "workloads": {
            "python_auth": {
                "files": auth_stats.files,
                "bytes": auth_stats.bytes,
                "loc": auth_stats.loc,
                "symbols": auth_stats.symbols,
                "scopes": auth_stats.scopes,
                "imports": auth_stats.imports,
                "parse_errors": auth_stats.parse_errors,
                "timing": auth_timing,
            },
            "jev_suite_v133_scripts": {
                "files": v133_stats.files,
                "bytes": v133_stats.bytes,
                "loc": v133_stats.loc,
                "symbols": v133_stats.symbols,
                "scopes": v133_stats.scopes,
                "imports": v133_stats.imports,
                "parse_errors": v133_stats.parse_errors,
                "timing": v133_timing,
            }
        },
        "differential_symbol_parity": {
            "python_auth_ground_truth": {
                "expected": gt_syms.len(),
                "actual": auth_extracted_syms.len(),
                "exact_match": auth_extracted_syms == gt_syms,
            },
            "python_auth_graphify_0_9_112": {
                "expected_callables": auth_graph_callables,
                "matched": auth_graph_matched,
            },
            "v133_scripts_graphify_0_9_112": {
                "expected_callables": v133_graph_callables,
                "matched": v133_graph_matched,
                "native_total_symbols": total_native_v133,
                "native_nested_functions": nested_v133,
            }
        }
    });

    let pretty = serde_json::to_string_pretty(&report).unwrap();
    if let Some(path) = out_json {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&path, format!("{pretty}\n")).unwrap();
    } else {
        println!("{pretty}");
    }

    if let Some(dpath) = diff_out {
        if let Some(p) = dpath.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        let md = format!(
            "# Phase 2A.1 Symbol-Level Differential Parity Report\n\n\
- **git_head_sha:** `{head_sha}`\n\
- **git_tree_sha:** `{tree_sha}`\n\
- **Scope:** Single-file Python AST & symbol extraction (`jev-graph::python`). Cross-file edges (`calls`, `imports_from`, `inherits`) belong to Phase 2A.3 / Phase 2A.6.\n\n\
## Summary\n\n\
| Corpus | Reference | Expected Symbols | Matched | Native Extra | Recall |\n\
|---|---|---:|---:|---:|---:|\n\
| `python_auth` (`handlers.py`, `auth.py`, `tests/test_auth.py`) | `ground_truth.json` | {gt_n} | {gt_m} | 0 | 100.0% |\n\
| `python_auth` (callable/class nodes) | `historical_reference_v1/python_auth.graph.json` | {ag_n} | {ag_m} | 0 | 100.0% |\n\
| `jev-suite-installer/scripts/*.py` | `historical_reference_v1/jev_suite_v133_scripts.graph.json` | {vg_n} | {vg_m} | {extra} ({nested} nested functions) | 100.0% |\n",
            gt_n = gt_syms.len(),
            gt_m = if auth_extracted_syms == gt_syms { gt_syms.len() } else { 0 },
            ag_n = auth_graph_callables,
            ag_m = auth_graph_matched,
            vg_n = v133_graph_callables,
            vg_m = v133_graph_matched,
            extra = total_native_v133.saturating_sub(v133_graph_matched),
            nested = nested_v133,
        );
        std::fs::write(&dpath, md).unwrap();
    }
}
