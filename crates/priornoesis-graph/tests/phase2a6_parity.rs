#![cfg(all(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]

use priornoesis_graph::ast_v2::{
    AST_V2_NORMALIZER_VER, JAVASCRIPT_GRAMMAR_EPOCH, PYTHON_GRAMMAR_EPOCH, RUST_GRAMMAR_EPOCH,
    TYPESCRIPT_GRAMMAR_EPOCH,
};
use priornoesis_graph::leiden::{detect_communities, CommunityAssignment};
use priornoesis_graph::python::extract_python_file;
use priornoesis_graph::rust_lang::{extract_rust_file, CfgStatus, RustParseStatus};
use priornoesis_graph::ts_js::{extract_ts_js_file, TsJsParseStatus};
use priornoesis_graph::{
    GraphIr, GraphPublisher, LeidenConfig, NodeIdentityKind, PublishOptions, RelationKind,
    WorkspaceGraphBuilder,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn lang_for_path(rel_path: &str) -> &'static str {
    if rel_path.ends_with(".py") || rel_path.ends_with(".pyi") {
        "python"
    } else if rel_path.ends_with(".ts")
        || rel_path.ends_with(".tsx")
        || rel_path.ends_with(".mts")
        || rel_path.ends_with(".cts")
        || rel_path.ends_with(".d.ts")
        || rel_path.ends_with(".d.mts")
        || rel_path.ends_with(".d.cts")
    {
        "typescript"
    } else if rel_path.ends_with(".js")
        || rel_path.ends_with(".jsx")
        || rel_path.ends_with(".mjs")
        || rel_path.ends_with(".cjs")
    {
        "javascript"
    } else if rel_path.ends_with(".rs") {
        "rust"
    } else {
        "unknown"
    }
}

fn export_graph_ir(
    ir: &GraphIr,
    ca: Option<&CommunityAssignment>,
    include_modules: bool,
) -> Value {
    let mut nodes = Vec::new();
    for (ck, n) in &ir.nodes {
        let is_mod = n.identity_kind == NodeIdentityKind::Module;
        if is_mod && !include_modules {
            continue;
        }
        let lang = lang_for_path(&n.file_path);
        let label = if is_mod {
            "<module>".to_string()
        } else if lang == "rust" {
            n.qualified_name.replace('.', "::")
        } else {
            n.qualified_name.clone()
        };
        let community = ca.and_then(|c| c.node_communities.get(ck).copied());
        let sig_hash = if is_mod {
            None
        } else {
            // Canonical keys are `file::name#kind` or `file::name#kind#sig_hash`
            ck.split('#').nth(2).map(|s| s.to_string())
        };
        nodes.push(json!({
            "id": ck,
            "canonical_key": ck,
            "sig_hash": sig_hash,
            "source_file": n.file_path,
            "start_line": n.start_line,
            "label": label,
            "language": lang,
            "is_module": is_mod,
            "community": community
        }));
    }

    let mut links = Vec::new();
    for e in &ir.edges {
        let Some(sn) = ir.nodes.get(&e.src) else {
            continue;
        };
        let Some(tn) = ir.nodes.get(&e.dst) else {
            continue;
        };
        if !include_modules
            && (sn.identity_kind == NodeIdentityKind::Module
                || tn.identity_kind == NodeIdentityKind::Module)
        {
            continue;
        }
        let rel = match e.relation {
            RelationKind::Calls => "calls",
            RelationKind::ImportsFrom => "imports_from",
            RelationKind::Inherits => "inherits",
            RelationKind::References => "references",
            RelationKind::IndirectCall => "indirect_call",
            RelationKind::RationaleFor => "rationale_for",
        };
        links.push(json!({
            "source": e.src,
            "target": e.dst,
            "relation": rel,
            "site_line": e.provenance.site_line,
            "cross_file": sn.file_path != tn.file_path,
            "language": lang_for_path(&sn.file_path)
        }));
    }

    let unresolved_references: Vec<Value> = ir
        .unresolved_references
        .iter()
        .map(|u| {
            json!({
                "file": u.file,
                "enclosing_symbol": u.enclosing_symbol,
                "line": u.line,
                "kind": format!("{:?}", u.kind),
                "raw_target": u.raw_target,
                "reason": format!("{:?}", u.reason),
            })
        })
        .collect();

    json!({
        "nodes": nodes,
        "links": links,
        "unresolved_references": unresolved_references
    })
}

fn run_evaluator(
    cand: &Value,
    ref_path: &Path,
    mode: &str,
    corpus: &str,
    is_rust: bool,
    out_json: Option<&Path>,
    ground_truth: Option<&Path>,
) -> Value {
    let script = repo_root().join("benchmarks/differential/evaluate_tier1a_parity.py");
    let tmp = tempfile::NamedTempFile::new().unwrap();
    fs::write(tmp.path(), serde_json::to_vec_pretty(cand).unwrap()).unwrap();

    let mut cmd = Command::new("python3");
    cmd.arg(&script)
        .arg("--candidate")
        .arg(tmp.path())
        .arg("--reference")
        .arg(ref_path)
        .arg("--mode")
        .arg(mode)
        .arg("--corpus")
        .arg(corpus);
    if is_rust {
        cmd.arg("--is-rust");
    }
    if let Some(gt) = ground_truth {
        cmd.arg("--ground-truth").arg(gt);
    }
    let fallback_out = tempfile::NamedTempFile::new().unwrap();
    let out_target = out_json.unwrap_or_else(|| fallback_out.path());
    cmd.arg("--out").arg(out_target);

    let output = cmd.output().expect("spawn evaluate_tier1a_parity.py");
    assert!(
        output.status.success(),
        "evaluate_tier1a_parity.py failed for {corpus}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.len() + output.stderr.len() <= 4096,
        "W7 stdout+stderr exceeded 4096 bytes for {corpus}"
    );
    serde_json::from_slice(&fs::read(out_target).unwrap()).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let output = Command::new("shasum")
        .arg("-a")
        .arg("256")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(bytes)?;
            child.wait_with_output()
        })
        .expect("shasum -a 256");
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

fn parity_out_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("JEV_PARITY_OUT_DIR").map(|d| PathBuf::from(d).join(name))
}

#[test]
fn p2a6_t30_track2_exhaustive_tier1a_4langs_4relations() {
    let root = repo_root();
    let corpora = [
        ("py_service", &["calls", "imports_from", "inherits", "references"][..]),
        ("ts_workspace", &["calls", "imports_from", "inherits", "references"][..]),
        ("js_workspace", &["calls", "imports_from", "inherits"][..]),
        ("rust_workspace", &["calls", "imports_from", "inherits"][..]),
        ("polyglot_workspace", &["calls", "imports_from", "inherits", "references"][..]),
    ];

    let mut failures = Vec::new();
    for (name, required_rels) in corpora {
        let ws = root.join("tests/golden_fixtures/phase2a6").join(name);
        let manifest: Value =
            serde_json::from_str(&fs::read_to_string(ws.join("manifest.json")).unwrap()).unwrap();
        let gt_bytes = fs::read(ws.join("ground_truth.json")).unwrap();
        assert_eq!(
            sha256_hex(&gt_bytes),
            manifest["ground_truth_sha256"].as_str().unwrap(),
            "{name}: ground_truth.json sha256 mismatch vs manifest.json"
        );
        for (rel_file, expected_sha) in manifest["source_files"].as_object().unwrap() {
            let actual = sha256_hex(&fs::read(ws.join(rel_file)).unwrap());
            assert_eq!(actual, expected_sha.as_str().unwrap(), "{name}/{rel_file} sha256 mismatch");
        }

        let gt_json: Value = serde_json::from_slice(&gt_bytes).unwrap();
        assert_eq!(gt_json["exhaustive"].as_bool(), Some(true));
        assert_eq!(gt_json["frozen_before_eval"].as_bool(), Some(true));

        let builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ir = builder.graph();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
        let cand = export_graph_ir(ir, Some(&ca), true);

        let out_p = parity_out_path(&format!("track2_{name}.json"));
        let rep = run_evaluator(
            &cand,
            &ws.join("ground_truth.json"),
            "track2",
            name,
            false,
            out_p.as_deref(),
            None,
        );
        if rep["verdict"].as_str() != Some("PASS") {
            failures.push(format!("{name}: failed_checks={}", rep["failed_checks"]));
        }
        for req_rel in required_rels {
            let cross = &rep["edges_cross_by_relation"][*req_rel];
            assert!(cross["gold"].as_u64().unwrap() > 0, "{name} expected cross edges for {req_rel}");
        }
    }
    assert!(
        failures.is_empty(),
        "Track 2 frozen threshold failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn p2a6_t31_track1_raw_and_audited_vs_graphify_0_9_112() {
    let root = repo_root();
    let cases = [
        ("python_auth", "tests/golden_fixtures/sample_repos/python_auth", "tests/golden_fixtures/graphify_0_9_112/python_auth.graph.json", false, None),
        ("ts_service", "tests/golden_fixtures/sample_repos/ts_service", "tests/golden_fixtures/graphify_0_9_112/ts_service.graph.json", false, None),
        ("rust_mini", "tests/golden_fixtures/sample_repos/rust_mini", "tests/golden_fixtures/graphify_0_9_112/rust_mini.graph.json", true, None),
        ("phase2a6_py_service", "tests/golden_fixtures/phase2a6/py_service", "tests/golden_fixtures/phase2a6/py_service/graphify_0_9_112.graph.json", false, Some("tests/golden_fixtures/phase2a6/py_service/ground_truth.json")),
        ("phase2a6_ts_workspace", "tests/golden_fixtures/phase2a6/ts_workspace", "tests/golden_fixtures/phase2a6/ts_workspace/graphify_0_9_112.graph.json", false, Some("tests/golden_fixtures/phase2a6/ts_workspace/ground_truth.json")),
        ("phase2a6_js_workspace", "tests/golden_fixtures/phase2a6/js_workspace", "tests/golden_fixtures/phase2a6/js_workspace/graphify_0_9_112.graph.json", false, Some("tests/golden_fixtures/phase2a6/js_workspace/ground_truth.json")),
        ("phase2a6_rust_workspace", "tests/golden_fixtures/phase2a6/rust_workspace", "tests/golden_fixtures/phase2a6/rust_workspace/graphify_0_9_112.graph.json", true, Some("tests/golden_fixtures/phase2a6/rust_workspace/ground_truth.json")),
        ("phase2a6_polyglot_workspace", "tests/golden_fixtures/phase2a6/polyglot_workspace", "tests/golden_fixtures/phase2a6/polyglot_workspace/graphify_0_9_112.graph.json", false, Some("tests/golden_fixtures/phase2a6/polyglot_workspace/ground_truth.json")),
    ];

    for (name, ws_rel, ref_rel, is_rust, gt_rel) in cases {
        let builder = WorkspaceGraphBuilder::build_full_from_dir(&root.join(ws_rel)).unwrap();
        let ir = builder.graph();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
        let cand = export_graph_ir(ir, Some(&ca), true);
        let out_p = parity_out_path(&format!("track1_{name}.json"));
        let gt_path = gt_rel.map(|p| root.join(p));
        let rep = run_evaluator(
            &cand,
            &root.join(ref_rel),
            "track1",
            name,
            is_rust,
            out_p.as_deref(),
            gt_path.as_deref(),
        );
        assert_eq!(rep["report_status"].as_str(), Some("REPORTED"));
        assert!(matches!(
            rep["track1b_threshold_verdict"].as_str(),
            Some("PASS") | Some("HOLD")
        ));
        let sym_r = rep["track1b_audited"]["symbols"]["recall"].as_f64().unwrap_or(0.0);
        if name == "rust_mini" {
            assert_eq!(rep["track1b_threshold_verdict"].as_str(), Some("HOLD"));
            assert_eq!(rep["track1b_audited"]["ground_truth_corroboration_used"].as_bool(), Some(false));
            // Documented Graphify defect: Graphify emits flat `lib.rs::test_check_payload` instead of `lib.rs::tests::test_check_payload`
            let ledger = rep["deviation_ledger"].as_array().unwrap();
            assert!(ledger.iter().any(|d| d["item"] == "lib.rs::test_check_payload" && d["status"] == "MISSING_IN_JEV"));
            assert!(ledger.iter().any(|d| d["item"] == "lib.rs::tests::test_check_payload" && d["status"] == "EXTRA_IN_JEV" && d["adjudication"] == "UNREVIEWED_CANDIDATE_EXTRA"));
        } else if name == "phase2a6_py_service" {
            // Zero-denominator spurious check closed: Track 1B now honestly reports HOLD on spurious_cross_edges:python:references=2
            assert_eq!(rep["track1b_threshold_verdict"].as_str(), Some("HOLD"));
            assert_eq!(rep["track1b_audited"]["ground_truth_corroboration_used"].as_bool(), Some(true));
            assert!(
                rep["track1b_audited"]["deviation_adjudication_counts"]["VERIFIED_GRAPHIFY_OMISSION"]
                    .as_u64()
                    .unwrap_or(0)
                    > 0
            );
            assert!(
                rep["deviation_ledger"].as_array().unwrap().iter().any(|d| {
                    d["adjudication"] == "VERIFIED_GRAPHIFY_OMISSION"
                        && d["evidence"].as_str().is_some_and(|ev| ev.contains(":L"))
                })
            );
        } else if matches!(name, "python_auth" | "ts_service") {
            assert!(sym_r >= 0.98, "{name} Track 1B symbol recall {sym_r} < 0.98");
        }
    }

    // External fixture: ../jev-suite-installer/scripts vs jev_suite_v133_scripts.graph.json
    let ext_dir = root.parent().unwrap().join("jev-suite-installer/scripts");
    let require_ext = std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").as_deref() == Ok("1");
    if ext_dir.exists() {
        let builder = WorkspaceGraphBuilder::build_full_from_dir(&ext_dir).unwrap();
        let ir = builder.graph();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
        let cand = export_graph_ir(ir, Some(&ca), true);
        let out_p = parity_out_path("track1_jev_suite_v133_scripts.json");
        let rep = run_evaluator(
            &cand,
            &root.join("tests/golden_fixtures/graphify_0_9_112/jev_suite_v133_scripts.graph.json"),
            "track1",
            "jev_suite_v133_scripts",
            false,
            out_p.as_deref(),
            None,
        );
        // Verify Q3 / T34 deferral is explicitly classified in Track 1B without altering Track 1A raw
        let def_counts = &rep["track1b_audited"]["deferred_phase3_counts"];
        assert!(def_counts["rationale_for"].as_u64().unwrap_or(0) > 0);
        assert!(def_counts["indirect_call"].as_u64().unwrap_or(0) > 0);
    } else if require_ext {
        panic!("JEV_REQUIRE_EXTERNAL_FIXTURES=1 set but {} missing", ext_dir.display());
    }

    // Negative control: deliberate removal of 1 cross-file call edge drops recall < 0.95 and fails Track 2
    let ws_py = root.join("tests/golden_fixtures/phase2a6/py_service");
    let builder_py = WorkspaceGraphBuilder::build_full_from_dir(&ws_py).unwrap();
    let mut cand_drop = export_graph_ir(builder_py.graph(), None, true);
    let links = cand_drop["links"].as_array_mut().unwrap();
    let idx = links
        .iter()
        .position(|l| l["relation"] == "calls" && l["cross_file"] == true)
        .expect("cross-file call edge");
    links.remove(idx);
    let rep_neg = run_evaluator(&cand_drop, &ws_py.join("ground_truth.json"), "track2", "neg_drop", false, None, None);
    assert_eq!(rep_neg["verdict"].as_str(), Some("HOLD"));
    assert!(rep_neg["edges_cross_by_relation"]["calls"]["recall"].as_f64().unwrap() < 0.95);
}

#[test]
fn p2a6_t32_community_partition_parity_pairwise_f1_and_ari() {
    let root = repo_root();
    let mut failures = Vec::new();
    for name in [
        "py_service",
        "ts_workspace",
        "js_workspace",
        "rust_workspace",
        "polyglot_workspace",
    ] {
        let ws = root.join("tests/golden_fixtures/phase2a6").join(name);
        let builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ir = builder.graph();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();

        let cand = export_graph_ir(ir, Some(&ca), true);
        let rep = run_evaluator(&cand, &ws.join("ground_truth.json"), "track2", name, false, None, None);
        let cm = &rep["community_agreement"];
        let ari = cm["ari"].as_f64().unwrap();
        let pf1 = cm["pairwise_f1"].as_f64().unwrap();
        let cov = cm["matched_symbol_coverage"].as_f64().unwrap();
        assert!(cov >= 0.98, "{name} matched_symbol_coverage {cov} < 0.98");
        if ari < 0.85 {
            failures.push(format!("{name} ARI {ari} < 0.85"));
        }
        if pf1 < 0.90 {
            failures.push(format!("{name} Pairwise F1 {pf1} < 0.90"));
        }

        // Relabeling invariance: permute community IDs arbitrarily -> identical ARI & Pairwise F1
        let mut permuted = cand.clone();
        for n in permuted["nodes"].as_array_mut().unwrap() {
            if let Some(c) = n["community"].as_u64() {
                n["community"] = json!((c * 17 + 5) % 97 + 100);
            }
        }
        let rep_perm = run_evaluator(&permuted, &ws.join("ground_truth.json"), "track2", name, false, None, None);
        assert_eq!(rep_perm["community_agreement"], rep["community_agreement"]);

        // Negative controls: single-community (all=1) and all-singleton fail ARI gate (ARI = 0.0)
        let mut all_one = cand.clone();
        for n in all_one["nodes"].as_array_mut().unwrap() {
            n["community"] = json!(1);
        }
        let rep_one = run_evaluator(&all_one, &ws.join("ground_truth.json"), "track2", name, false, None, None);
        assert_eq!(rep_one["community_agreement"]["ari"].as_f64(), Some(0.0));
        assert_eq!(rep_one["verdict"].as_str(), Some("HOLD"));

        let mut all_sing = cand;
        for (i, n) in all_sing["nodes"].as_array_mut().unwrap().iter_mut().enumerate() {
            n["community"] = json!(i + 1);
        }
        let rep_sing = run_evaluator(&all_sing, &ws.join("ground_truth.json"), "track2", name, false, None, None);
        assert_eq!(rep_sing["community_agreement"]["ari"].as_f64(), Some(0.0));
        assert_eq!(rep_sing["verdict"].as_str(), Some("HOLD"));
    }
    assert!(
        failures.is_empty(),
        "Community partition ARI/Pairwise-F1 threshold failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn p2a6_t33_mutation_and_adversarial_parity_suite() {
    let root = repo_root();
    let mut_dir = root.join("tests/golden_fixtures/mutations");

    // 1. Python indentation shift -> AST-v2 fingerprint changes (dedenting execute() alters control flow)
    let py_ia = fs::read(mut_dir.join("py_indent_shift_a.py")).unwrap();
    let py_ib = fs::read(mut_dir.join("py_indent_shift_b.py")).unwrap();
    let e_ia = extract_python_file("py_indent_shift.py", &py_ia);
    let e_ib = extract_python_file("py_indent_shift.py", &py_ib);
    assert_ne!(
        e_ia.symbols[0].fingerprint.as_ref().unwrap().as_storage_string(),
        e_ib.symbols[0].fingerprint.as_ref().unwrap().as_storage_string()
    );

    // 2. Python return type swap -> AST-v2 fingerprint changes
    let py_ra = fs::read(mut_dir.join("py_return_type_swap_a.py")).unwrap();
    let py_rb = fs::read(mut_dir.join("py_return_type_swap_b.py")).unwrap();
    let e_ra = extract_python_file("py_ret.py", &py_ra);
    let e_rb = extract_python_file("py_ret.py", &py_rb);
    assert_ne!(
        e_ra.symbols[0].fingerprint.as_ref().unwrap().as_storage_string(),
        e_rb.symbols[0].fingerprint.as_ref().unwrap().as_storage_string()
    );

    // 3. Parse error isolation across cold AND warm ir_cache.sqlite + GraphPublisher incremental runs
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_mut");
    let graphs = tmp.path().join("graphs_mut");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("ok.py"), b"def helper():\n    return 1\n").unwrap();
    fs::write(ws.join("target.py"), b"from ok import helper\ndef run():\n    return helper()\n").unwrap();
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();

    // Inject broken syntax mid-edit
    let broken = fs::read(mut_dir.join("syntax_error_mid_edit.py")).unwrap();
    fs::write(ws.join("target.py"), &broken).unwrap();
    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let b_broken = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert!(b_broken.graph().files["target.py"].parse_error_count > 0);
    assert!(b_broken.graph().nodes.values().any(|n| n.file_path == "target.py" && n.has_parse_error));

    // Recover cleanly
    fs::write(ws.join("target.py"), b"from ok import helper\ndef run():\n    return helper() + 1\n").unwrap();
    let r_rec = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(r_rec.cache_stats.community_count > 0);
    let b_rec = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_eq!(b_rec.graph().files["target.py"].parse_error_count, 0);

    // 4. TS overloaded methods (#sig_hash) & Rust cfg(test)/cfg(unknown)
    let ts_ov = b"export class Svc {\n  run(a: string): string;\n  run(a: number): number;\n  run(a: any): any { return a; }\n}\n";
    let ext_ts = extract_ts_js_file("svc.ts", ts_ov);
    assert_eq!(ext_ts.parse_status, TsJsParseStatus::Ok);
    assert!(ext_ts.symbols.iter().filter(|s| s.name == "run").count() >= 2);

    let rs_cfg = b"#[cfg(test)]\nmod tests { fn t() {} }\n#[cfg(custom_unknown_flag)]\nfn mystery() {}\npub fn live() -> i32 { 1 }\n";
    let ext_rs = extract_rust_file("lib.rs", rs_cfg);
    assert_eq!(ext_rs.parse_status, RustParseStatus::Ok);
    assert!(ext_rs.symbols.iter().any(|s| s.name == "mystery" && matches!(s.cfg_status, CfgStatus::CfgUnknown(_))));
    assert!(ext_rs.symbols.iter().any(|s| s.name == "live" && s.cfg_status == CfgStatus::Unconditional));

    // 5. Protected ast_v2_epoch1_golden.json epoch lock
    let _py_epoch = (AST_V2_NORMALIZER_VER, PYTHON_GRAMMAR_EPOCH);
    let golden: Value = serde_json::from_str(
        &fs::read_to_string(root.join("tests/golden_fixtures/phase2a5/ast_v2_epoch1_golden.json")).unwrap(),
    )
    .unwrap();
    let header_prefix_check = |lang: &str, ver: u16, epoch: u32, key: &str| {
        let g = golden[key].as_str().unwrap();
        assert!(g.starts_with(&format!("ast-v2:{lang}:{ver}:{epoch}:")), "epoch mismatch for {key}: {g}");
    };
    header_prefix_check("typescript", AST_V2_NORMALIZER_VER, TYPESCRIPT_GRAMMAR_EPOCH, "typescript");
    header_prefix_check("typescript", AST_V2_NORMALIZER_VER, TYPESCRIPT_GRAMMAR_EPOCH, "tsx");
    header_prefix_check("javascript", AST_V2_NORMALIZER_VER, JAVASCRIPT_GRAMMAR_EPOCH, "javascript");
    header_prefix_check("javascript", AST_V2_NORMALIZER_VER, JAVASCRIPT_GRAMMAR_EPOCH, "jsx");
    header_prefix_check("rust", AST_V2_NORMALIZER_VER, RUST_GRAMMAR_EPOCH, "rust");
}

#[test]
fn p2a6_t35_t28b_comparator_anti_gaming_and_threshold_integrity() {
    let script = repo_root().join("benchmarks/differential/evaluate_tier1a_parity.py");
    let out = Command::new("python3")
        .arg(&script)
        .arg("--self-test")
        .output()
        .expect("spawn evaluate_tier1a_parity.py --self-test");
    assert!(
        out.status.success(),
        "comparator self-test failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verdict"].as_str(), Some("PASS"));
    assert_eq!(v["checks_passed"].as_u64(), Some(15));
    assert_eq!(v["checks_total"].as_u64(), Some(15));
}

#[test]
fn p2a6_e1_js_jsx_class_heritage_regression() {
    use priornoesis_graph::{UnresolvedRefKind, UnresolvedRefReason};
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Frozen js_workspace Track 2 passes 1.0000 across symbols, calls, imports_from, inherits, ARI, Pairwise F1, 0 unresolved
    let ws = repo_root().join("tests/golden_fixtures/phase2a6/js_workspace");
    let builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let ir = builder.graph();
    let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
    let cand = export_graph_ir(ir, Some(&ca), true);
    let rep = run_evaluator(&cand, &ws.join("ground_truth.json"), "track2", "js_workspace_e1", false, None, None);
    assert_eq!(rep["verdict"].as_str(), Some("PASS"), "js_workspace failed: {}", rep["failed_checks"]);
    assert_eq!(rep["edges_cross_by_relation"]["inherits"]["f1"].as_f64(), Some(1.0));
    assert_eq!(rep["unresolved_verification"]["status"].as_str(), Some("PASS"));

    // 2. Namespace inheritance (`class Sub extends ns.Base`) across Found (barrel), NotFound, Ambiguous, UnknownWildcard + incremental equivalence
    let mut srcs = BTreeMap::new();
    srcs.insert("a.js".to_string(), b"export class Base { ping() { return 1; } }\n".to_vec());
    srcs.insert("b.js".to_string(), b"export class Other { pong() { return 2; } }\n".to_vec());
    srcs.insert("barrel.js".to_string(), b"export * from './a.js';\nexport * from './b.js';\n".to_vec());
    srcs.insert(
        "sub.jsx".to_string(),
        b"import * as ns from './barrel.js';\nexport class Sub extends ns.Base { render() { return <div />; } }\n".to_vec(),
    );
    let mut b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();
    assert!(b.graph().edges.iter().any(|e| {
        e.src == "sub.jsx::Sub#class"
            && e.dst == "a.js::Base#class"
            && e.relation == RelationKind::Inherits
    }));
    assert_eq!(b.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap().graph());

    // (b) Missing export (NotFound) -> preserves fdeps so adding export class Base back resolves incrementally
    let mut upd_missing = BTreeMap::new();
    upd_missing.insert("a.js".to_string(), b"export class NotBase { ping() { return 1; } }\n".to_vec());
    srcs.extend(upd_missing.clone());
    b.apply_changes(&upd_missing, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(b.graph().unresolved_references.iter().any(|u| {
        u.file == "sub.jsx"
            && u.kind == UnresolvedRefKind::Inheritance
            && u.raw_target == "ns.Base"
            && matches!(u.reason, UnresolvedRefReason::SymbolNotFoundInModule)
    }));
    assert_eq!(b.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap().graph());

    // (c) Ambiguous export across barrel (`a.js` & `b.js` both export Base) -> AmbiguousTarget + fdeps
    let mut upd_ambig = BTreeMap::new();
    upd_ambig.insert("a.js".to_string(), b"export class Base { ping() { return 1; } }\n".to_vec());
    upd_ambig.insert("b.js".to_string(), b"export class Base { pong() { return 2; } }\n".to_vec());
    srcs.extend(upd_ambig.clone());
    b.apply_changes(&upd_ambig, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(b.graph().unresolved_references.iter().any(|u| {
        u.file == "sub.jsx"
            && u.kind == UnresolvedRefKind::Inheritance
            && u.raw_target == "ns.Base"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    assert_eq!(b.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap().graph());

    // Disambiguate b.js -> resolves Inherits edge cleanly without touching sub.jsx
    let mut upd_disambig = BTreeMap::new();
    upd_disambig.insert("b.js".to_string(), b"export class Other { pong() { return 2; } }\n".to_vec());
    srcs.extend(upd_disambig.clone());
    b.apply_changes(&upd_disambig, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(b.graph().edges.iter().any(|e| {
        e.src == "sub.jsx::Sub#class"
            && e.dst == "a.js::Base#class"
            && e.relation == RelationKind::Inherits
    }));
    assert!(b.graph().unresolved_references.is_empty());
    assert_eq!(b.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap().graph());

    // (d) UnknownWildcard (`export * from './missing_ext.js'`) -> WildcardSourceUnavailable + waiter,
    //     then create ONLY `missing_ext.js` without editing `sub.jsx` or `barrel.js` -> recovers Inherits!
    let mut upd_wc = BTreeMap::new();
    upd_wc.insert("barrel.js".to_string(), b"export * from './missing_ext.js';\nexport * from './b.js';\n".to_vec());
    srcs.extend(upd_wc.clone());
    b.apply_changes(&upd_wc, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(b.graph().unresolved_references.iter().any(|u| {
        u.file == "sub.jsx"
            && u.kind == UnresolvedRefKind::Inheritance
            && u.raw_target == "ns.Base"
            && matches!(u.reason, UnresolvedRefReason::WildcardSourceUnavailable)
    }));
    assert!(b.graph().dependencies.unresolved_module_waiters.values().any(|w| w.contains("barrel.js")));
    assert_eq!(b.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap().graph());

    // Create ONLY `missing_ext.js` (no edit to `sub.jsx` or `barrel.js`)
    let mut upd_rec = BTreeMap::new();
    upd_rec.insert("missing_ext.js".to_string(), b"export class Base { ping() { return 42; } }\n".to_vec());
    srcs.extend(upd_rec.clone());
    let rec_rep = b.apply_changes(&upd_rec, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(!rec_rep.reparsed_files.contains("sub.jsx"));
    assert!(!rec_rep.reparsed_files.contains("barrel.js"));
    assert!(b.graph().edges.iter().any(|e| {
        e.src == "sub.jsx::Sub#class"
            && e.dst == "missing_ext.js::Base#class"
            && e.relation == RelationKind::Inherits
    }));
    assert!(b.graph().unresolved_references.is_empty());
    assert!(b.graph().dependencies.unresolved_module_waiters.is_empty());
    assert!(b.graph().dependencies.forward_deps.get("barrel.js").is_some_and(|d| d.contains("missing_ext.js")));
    assert!(b.graph().dependencies.reverse_deps.get("missing_ext.js").is_some_and(|d| d.contains("barrel.js")));
    assert_eq!(b.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap().graph());

    // Nested `lib/missing_ext.js` recovery + warm `GraphPublisher` CSR verification
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    std::fs::create_dir_all(ws.join("lib")).unwrap();
    std::fs::write(ws.join("sub.jsx"), b"import * as ns from './barrel';\nexport class Sub extends ns.Base {}\n").unwrap();
    std::fs::write(ws.join("barrel.js"), b"export * from './lib/missing_ext.js';\n").unwrap();
    let pub1 = priornoesis_graph::GraphPublisher::publish_worktree(&ws, &graphs, &priornoesis_graph::PublishOptions::default()).unwrap();
    assert!(matches!(pub1.outcome, priornoesis_graph::PublishOutcome::Published { generation_id: 1, .. }));

    std::fs::write(ws.join("lib/missing_ext.js"), b"export class Base { ping() { return 7; } }\n").unwrap();
    let pub2 = priornoesis_graph::GraphPublisher::publish_worktree(&ws, &graphs, &priornoesis_graph::PublishOptions::default()).unwrap();
    assert!(matches!(pub2.outcome, priornoesis_graph::PublishOutcome::Published { generation_id: 2, .. }));
    use priornoesis_graph::GraphIndexView;
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let view = priornoesis_graph::OwnedCsrView::open_latest(&layout).unwrap();
    let sub_nr = view.lookup_symbol("sub.jsx::Sub#class").unwrap();
    let base_nr = view.lookup_symbol("lib/missing_ext.js::Base#class").unwrap();
    let found_inherits = view
        .outgoing_edges(sub_nr.id)
        .iter()
        .any(|e| e.dst == base_nr.id && e.relation == RelationKind::Inherits);
    assert!(found_inherits, "warm GraphPublisher CSR must contain recovered Inherits edge");
}

#[test]
fn p2a6_e1_py_service_pre_post_oversized_split_diagnosis() {
    let ws = repo_root().join("tests/golden_fixtures/phase2a6/py_service");
    let builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let ir = builder.graph();

    // Without oversized split: exact 2-subsystem partition (auth, billing) -> ARI = 1.0, Pairwise F1 = 1.0
    let cfg_no_split = LeidenConfig {
        enable_oversized_split: false,
        ..LeidenConfig::default()
    };
    let ca_no_split = detect_communities(ir, &cfg_no_split).unwrap();
    assert_eq!(ca_no_split.community_count, 2);
    let cand_no_split = export_graph_ir(ir, Some(&ca_no_split), true);
    let rep_no_split = run_evaluator(&cand_no_split, &ws.join("ground_truth.json"), "track2", "py_no_split", false, None, None);
    assert_eq!(rep_no_split["community_agreement"]["ari"].as_f64(), Some(1.0));
    assert_eq!(rep_no_split["community_agreement"]["pairwise_f1"].as_f64(), Some(1.0));

    // With original-objective split admission enabled (`LeidenConfig::default()`): rejects quality-degrading
    // splits of cohesive 12-node subsystems -> recovers exact 2-subsystem partition (ARI = 1.0, Pairwise F1 = 1.0)
    let ca_split = detect_communities(ir, &LeidenConfig::default()).unwrap();
    assert_eq!(ca_split.community_count, 2);
    let cand_split = export_graph_ir(ir, Some(&ca_split), true);
    let rep_split = run_evaluator(&cand_split, &ws.join("ground_truth.json"), "track2", "py_split", false, None, None);
    assert_eq!(rep_split["community_agreement"]["pairwise_f1"].as_f64(), Some(1.0));
    assert_eq!(rep_split["community_agreement"]["ari"].as_f64(), Some(1.0));
}

#[test]
fn p2a6_e2_near_linear_majority_vote_equivalence_proof() {
    use priornoesis_graph::{compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CsrHeaderMetadata};
    use std::collections::BTreeMap;

    fn compute_file_communities_linear(
        ir: &GraphIr,
        canonical_node_keys: &[String],
        node_communities_vec: &[u32],
    ) -> BTreeMap<String, u32> {
        let mut by_file: BTreeMap<&str, (Option<u32>, BTreeMap<u32, usize>)> = BTreeMap::new();
        for (u, ck) in canonical_node_keys.iter().enumerate() {
            let Some(ir_node) = ir.nodes.get(ck) else {
                continue;
            };
            let entry = by_file
                .entry(ir_node.file_path.as_str())
                .or_insert_with(|| (None, BTreeMap::new()));
            let cid = node_communities_vec[u];
            if ir_node.identity_kind == NodeIdentityKind::Module {
                entry.0 = Some(cid);
            } else {
                *entry.1.entry(cid).or_insert(0) += 1;
            }
        }

        let mut out = BTreeMap::new();
        for rel_path in ir.files.keys() {
            let file_cid = match by_file.get(rel_path.as_str()) {
                None => 0,
                Some((module_cid, counts)) if counts.is_empty() => module_cid.unwrap_or(0),
                Some((module_cid, counts)) => {
                    let mut best_cid = 0u32;
                    let mut best_cnt = 0usize;
                    for (&cid, &cnt) in counts {
                        let is_better = if cnt != best_cnt {
                            cnt > best_cnt
                        } else if Some(cid) == *module_cid {
                            true
                        } else if Some(best_cid) == *module_cid {
                            false
                        } else {
                            cid < best_cid
                        };
                        if is_better {
                            best_cid = cid;
                            best_cnt = cnt;
                        }
                    }
                    best_cid
                }
            };
            out.insert(rel_path.clone(), file_cid);
        }
        out
    }

    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0xE2; 16],
        built_at_unix: 1_764_150_000,
    };

    for name in [
        "py_service",
        "ts_workspace",
        "js_workspace",
        "rust_workspace",
        "polyglot_workspace",
    ] {
        let ws = repo_root().join("tests/golden_fixtures/phase2a6").join(name);
        let ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        let ca_prod = detect_communities(&ir, &LeidenConfig::default()).unwrap();
        let linear_files = compute_file_communities_linear(
            &ir,
            &ca_prod.canonical_node_keys,
            &ca_prod.node_communities_vec,
        );
        assert_eq!(linear_files, ca_prod.file_communities, "{name}: file_communities mismatch");

        let mut ca_lin = ca_prod.clone();
        ca_lin.file_communities = linear_files;
        let (b_prod, _) = serialize_framed_snapshot(
            &compile_graph_ir_to_csr_with_communities(&ir, meta, Some(&ca_prod)).unwrap(),
        )
        .unwrap();
        let (b_lin, _) = serialize_framed_snapshot(
            &compile_graph_ir_to_csr_with_communities(&ir, meta, Some(&ca_lin)).unwrap(),
        )
        .unwrap();
        assert_eq!(b_prod, b_lin, "{name}: framed CSR bytes mismatch");
    }
}
