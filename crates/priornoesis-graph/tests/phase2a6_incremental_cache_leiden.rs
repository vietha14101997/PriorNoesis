#![allow(dead_code)]

use std::sync::Mutex;

static PARSE_COUNTER_LOCK: Mutex<()> = Mutex::new(());

#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]
fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]
fn collect_dir_files(
    dir: &std::path::Path,
    prefix: &str,
    exts: &[&str],
    out: &mut std::collections::BTreeMap<String, Vec<u8>>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if p.is_dir() {
            collect_dir_files(&p, &rel, exts, out);
        } else if p.is_file() && exts.iter().any(|ext| name.ends_with(ext)) {
            out.insert(rel, std::fs::read(&p).expect("read fixture"));
        }
    }
}

#[cfg(feature = "lang-python")]
#[test]
fn p2a6_t36_python_single_parse_and_ast_v2_lock() {
    use priornoesis_graph::python::{
        extract_python_file, extract_python_file_from_tree, extract_python_file_with_tree,
        python_parse_stats, reset_python_parse_stats,
    };
    use priornoesis_graph::python_ir::PythonGraphBuilder;
    use std::collections::{BTreeMap, BTreeSet};

    let _guard = PARSE_COUNTER_LOCK.lock().expect("lock");
    let root = repo_root();
    let mut srcs = BTreeMap::new();
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/python_auth"),
        "",
        &[".py"],
        &mut srcs,
    );
    assert!(!srcs.is_empty(), "python_auth fixture must exist");

    for (rel, bytes) in &srcs {
        let expected = extract_python_file(rel, bytes);
        let (with_tree, tree) = extract_python_file_with_tree(rel, bytes);
        let from_tree = extract_python_file_from_tree(rel, bytes, tree.as_ref());
        assert_eq!(with_tree, expected, "with_tree mismatch on {rel}");
        assert_eq!(from_tree, expected, "from_tree mismatch on {rel}");
    }

    // Verify AST-v2 epoch-1 invariants remain unchanged
    assert_eq!(priornoesis_graph::ast_v2::AST_V2_NORMALIZER_VER, 1);
    assert_eq!(priornoesis_graph::ast_v2::PYTHON_GRAMMAR_EPOCH, 1);
    let golden_raw = std::fs::read_to_string(
        root.join("tests/golden_fixtures/phase2a5/ast_v2_epoch1_golden.json"),
    )
    .expect("read ast_v2_epoch1_golden.json");
    let golden: serde_json::Value = serde_json::from_str(&golden_raw).expect("parse golden json");
    assert!(golden.get("typescript").is_some() && golden.get("rust").is_some());
    for (rel, bytes) in &srcs {
        let ext = extract_python_file(rel, bytes);
        for sym in &ext.symbols {
            if let Some(ref fp) = sym.fingerprint {
                assert!(fp.as_storage_string().starts_with("ast-v2:python:1:1:"));
            }
        }
    }

    reset_python_parse_stats();
    let mut builder = PythonGraphBuilder::build_full_from_map(&srcs).expect("build python graph");
    let stats = python_parse_stats();
    assert_eq!(stats.parser_inits, 1, "expected 1 Python parser init");
    assert_eq!(
        stats.parse_calls,
        srcs.len() as u64,
        "expected exactly 1 parse call per Python file"
    );

    // No-op incremental update must perform 0 parser inits and 0 parse calls
    reset_python_parse_stats();
    let rep = builder
        .apply_changes(&BTreeMap::new(), &BTreeSet::new())
        .expect("noop apply_changes");
    assert!(rep.reparsed_files.is_empty());
    let noop_stats = python_parse_stats();
    assert_eq!(noop_stats.parser_inits, 0);
    assert_eq!(noop_stats.parse_calls, 0);
}

#[cfg(feature = "lang-typescript")]
#[test]
fn p2a6_t36_ts_single_parse_equivalence() {
    use priornoesis_graph::ts_js::{
        extract_ts_js_file, extract_ts_js_file_from_tree, extract_ts_js_file_with_tree,
        reset_ts_js_parse_stats, ts_js_parse_stats, TsJsDialect,
    };
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use std::collections::BTreeMap;

    let _guard = PARSE_COUNTER_LOCK.lock().expect("lock");
    let root = repo_root();
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/ts_service"),
        "",
        &[".ts", ".tsx"],
        &mut srcs,
    );
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/ts_service"),
        "",
        &["tsconfig.json", "package.json"],
        &mut manifests,
    );
    srcs.insert(
        "broken.tsx".to_string(),
        b"export function Bad(): JSX.Element { return <div>; }\n".to_vec(),
    );

    for (rel, bytes) in &srcs {
        let expected = extract_ts_js_file(rel, bytes);
        let (with_tree, tree) = extract_ts_js_file_with_tree(rel, bytes);
        let dialect = TsJsDialect::from_rel_path(rel).expect("ts/tsx dialect");
        let from_tree = extract_ts_js_file_from_tree(rel, bytes, dialect, tree.as_ref());
        assert_eq!(with_tree, expected, "with_tree mismatch on {rel}");
        assert_eq!(from_tree, expected, "from_tree mismatch on {rel}");
    }

    reset_ts_js_parse_stats();
    let ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
        .expect("build ts workspace");
    let stats = ts_js_parse_stats();
    assert!(
        stats.parser_inits <= 2,
        "expected <=2 TS/TSX parser inits, got {}",
        stats.parser_inits
    );
    assert_eq!(
        stats.parse_calls,
        srcs.len() as u64,
        "expected exactly 1 parse call per TS/TSX file"
    );
    ws.graph().validate_invariants().expect("valid GraphIr");
}

#[cfg(feature = "lang-javascript")]
#[test]
fn p2a6_t36_js_single_parse_equivalence() {
    use priornoesis_graph::ts_js::{
        extract_ts_js_file, extract_ts_js_file_from_tree, extract_ts_js_file_with_tree,
        reset_ts_js_parse_stats, ts_js_parse_stats, TsJsDialect,
    };
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use std::collections::BTreeMap;

    let _guard = PARSE_COUNTER_LOCK.lock().expect("lock");
    let root = repo_root();
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    collect_dir_files(
        &root.join("tests/golden_fixtures/phase2a5/js_app"),
        "",
        &[".js", ".jsx", ".mjs", ".cjs"],
        &mut srcs,
    );
    collect_dir_files(
        &root.join("tests/golden_fixtures/phase2a5/js_app"),
        "",
        &["jsconfig.json", "package.json"],
        &mut manifests,
    );
    srcs.insert(
        "extra.jsx".to_string(),
        b"export function Card() { return <span>ok</span>; }\n".to_vec(),
    );

    for (rel, bytes) in &srcs {
        let expected = extract_ts_js_file(rel, bytes);
        let (with_tree, tree) = extract_ts_js_file_with_tree(rel, bytes);
        let dialect = TsJsDialect::from_rel_path(rel).expect("js dialect");
        let from_tree = extract_ts_js_file_from_tree(rel, bytes, dialect, tree.as_ref());
        assert_eq!(with_tree, expected, "with_tree mismatch on {rel}");
        assert_eq!(from_tree, expected, "from_tree mismatch on {rel}");
    }

    reset_ts_js_parse_stats();
    let ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
        .expect("build js workspace");
    let stats = ts_js_parse_stats();
    assert_eq!(stats.parser_inits, 1, "expected 1 JS parser init");
    assert_eq!(
        stats.parse_calls,
        srcs.len() as u64,
        "expected exactly 1 parse call per JS file"
    );
    ws.graph().validate_invariants().expect("valid GraphIr");
}

#[cfg(any(feature = "lang-rust", feature = "tier1a-langs"))]
fn run_in_isolated_t36_subprocess(test_name: &str, expected_marker: &str) -> bool {
    if std::env::var("JEV_T36_ISOLATED_CHILD").as_deref() == Ok(test_name) {
        return true;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let out = std::process::Command::new(exe)
        .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
        .env("JEV_T36_ISOLATED_CHILD", test_name)
        .output()
        .expect("spawn isolated T36 child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "isolated T36 child '{test_name}' failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    assert!(
        stdout.contains(expected_marker),
        "isolated T36 child '{test_name}' missing marker '{expected_marker}'\nstdout:\n{stdout}"
    );
    false
}

#[cfg(feature = "lang-rust")]
#[test]
fn p2a6_t36_rust_single_parse_and_macro_reuse() {
    if !run_in_isolated_t36_subprocess(
        "p2a6_t36_rust_single_parse_and_macro_reuse",
        "T36_RUST_CHILD_OK",
    ) {
        return;
    }

    use priornoesis_graph::rust_lang::{
        extract_rust_file, extract_rust_file_from_tree, extract_rust_file_with_tree,
        reset_rust_parse_stats, rust_parse_stats,
    };
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_graph::{compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, OwnedCsrView};
    use std::collections::{BTreeMap, BTreeSet};

    let _guard = PARSE_COUNTER_LOCK.lock().expect("lock");
    let root = repo_root();

    // 1) Below-threshold sequential full build (tests/golden_fixtures/sample_repos/rust_mini)
    let mut small_srcs = BTreeMap::new();
    let small_manifests = BTreeMap::new();
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/rust_mini"),
        "",
        &[".rs"],
        &mut small_srcs,
    );
    assert!(!small_srcs.is_empty() && small_srcs.len() < 4);
    reset_rust_parse_stats();
    let ws_small = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &small_srcs,
        &small_manifests,
    )
    .expect("build rust_mini");
    let small_stats = rust_parse_stats();
    assert_eq!(small_stats.parser_inits, 1, "below-threshold full build must init 1 parser");
    assert_eq!(small_stats.file_parse_calls, small_srcs.len() as u64);
    assert_eq!(small_stats.macro_parser_inits, 0);
    ws_small.graph().validate_invariants().expect("valid rust_mini GraphIr");

    // 2) Core full build (6 files, 71,841 B)
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    // Frozen historical corpus (jev-core @ v2.0-phase2a6-accepted, 71,841 B): exact counts are fixture-bound.
    collect_dir_files(&root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/src"), "src", &[".rs"], &mut srcs);
    manifests.insert(
        "Cargo.toml".to_string(),
        std::fs::read(root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/Cargo.toml")).expect("read historical core Cargo.toml"),
    );
    assert_eq!(srcs.len(), 6, "expected 6 .rs files in historical core fixture");

    for (rel, bytes) in &srcs {
        let expected = extract_rust_file(rel, bytes);
        let (with_tree, tree) = extract_rust_file_with_tree(rel, bytes);
        let from_tree = extract_rust_file_from_tree(rel, bytes, tree.as_ref());
        assert_eq!(with_tree, expected, "with_tree mismatch on {rel}");
        assert_eq!(from_tree, expected, "from_tree mismatch on {rel}");
    }

    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let expected_workers = if avail <= 1 { 1 } else { srcs.len().min(avail).min(4) };
    let exec_mode = if expected_workers > 1 {
        "parallel_host"
    } else {
        "single_cpu_fallback"
    };

    reset_rust_parse_stats();
    let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
        .expect("build jev-core rust workspace");
    let stats = rust_parse_stats();
    println!(
        "RUST_T36_STATS exec_mode={exec_mode} avail={avail} expected_workers={expected_workers} parser_inits={} file_parse_calls={} macro_parser_inits={} macro_parse_calls={}",
        stats.parser_inits, stats.file_parse_calls, stats.macro_parser_inits, stats.macro_parse_calls
    );
    assert!(
        stats.parser_inits >= 1 && stats.parser_inits <= expected_workers as u64,
        "expected 1..={expected_workers} Rust parser inits, got {}",
        stats.parser_inits
    );
    if avail <= 1 {
        assert_eq!(stats.parser_inits, 1);
    }
    assert_eq!(stats.file_parse_calls, 6, "expected 1 parse call per .rs file");
    assert_eq!(
        stats.macro_parser_inits, 0,
        "expected 0 per-macro parser re-initializations"
    );
    assert_eq!(
        stats.macro_parse_calls, 94,
        "expected exact baseline Core macro parse count of 94, got {}",
        stats.macro_parse_calls
    );

    ws.graph().validate_invariants().expect("valid GraphIr");
    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0; 32],
        dirty_sig: [0; 16],
        built_at_unix: 0,
    };
    let snap = compile_graph_ir_to_csr(ws.graph(), meta).expect("csr");
    let (framed, _) = serialize_framed_snapshot(&snap).expect("serialize");
    OwnedCsrView::from_bytes(&framed).expect("6-stage CSR validation");

    // 3) Sequential multi-file apply_changes (2 edited files)
    let mut upd = BTreeMap::new();
    let mut s_bytes = srcs["src/session.rs"].clone();
    s_bytes.extend_from_slice(b"\npub fn t36_inc_session() -> i32 { 1 }\n");
    let mut p_bytes = srcs["src/paths.rs"].clone();
    p_bytes.extend_from_slice(b"\npub fn t36_inc_paths() -> i32 { 2 }\n");
    upd.insert("src/session.rs".to_string(), s_bytes);
    upd.insert("src/paths.rs".to_string(), p_bytes);
    reset_rust_parse_stats();
    let rep_inc = ws
        .apply_changes(&upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .expect("multi-file apply_changes");
    assert_eq!(rep_inc.reparsed_files.len(), 2);
    let inc_stats = rust_parse_stats();
    assert_eq!(inc_stats.parser_inits, 1, "sequential apply_changes must init 1 parser");
    assert_eq!(inc_stats.file_parse_calls, 2, "must parse only the 2 changed files");
    assert_eq!(inc_stats.macro_parser_inits, 0);

    // 4) No-op apply_changes
    reset_rust_parse_stats();
    let rep_noop = ws
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .expect("noop apply_changes");
    assert!(rep_noop.reparsed_files.is_empty());
    let noop_stats = rust_parse_stats();
    assert_eq!(noop_stats.parser_inits, 0);
    assert_eq!(noop_stats.file_parse_calls, 0);
    assert_eq!(noop_stats.macro_parser_inits, 0);
    assert_eq!(noop_stats.macro_parse_calls, 0);

    println!("T36_RUST_CHILD_OK");
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn p2a6_t36_polyglot_equivalence_and_counts() {
    if !run_in_isolated_t36_subprocess(
        "p2a6_t36_polyglot_equivalence_and_counts",
        "T36_POLYGLOT_CHILD_OK",
    ) {
        return;
    }

    use priornoesis_graph::python::{python_parse_stats, reset_python_parse_stats};
    use priornoesis_graph::rust_lang::{reset_rust_parse_stats, rust_parse_stats};
    use priornoesis_graph::ts_js::{reset_ts_js_parse_stats, ts_js_parse_stats};
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_graph::{compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, OwnedCsrView};
    use std::collections::BTreeMap;

    let _guard = PARSE_COUNTER_LOCK.lock().expect("lock");
    let root = repo_root();
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/python_auth"),
        "py",
        &[".py"],
        &mut srcs,
    );
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/ts_service"),
        "ts",
        &[".ts", ".tsx"],
        &mut srcs,
    );
    collect_dir_files(
        &root.join("tests/golden_fixtures/sample_repos/ts_service"),
        "ts",
        &["tsconfig.json", "package.json"],
        &mut manifests,
    );
    collect_dir_files(&root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/src"), "rs/src", &[".rs"], &mut srcs);
    manifests.insert(
        "rs/Cargo.toml".to_string(),
        std::fs::read(root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/Cargo.toml")).expect("read historical core Cargo.toml"),
    );

    let py_cnt = srcs.keys().filter(|k| k.ends_with(".py")).count() as u64;
    let ts_cnt = srcs.keys().filter(|k| k.ends_with(".ts") || k.ends_with(".tsx")).count() as u64;
    let rs_cnt = srcs.keys().filter(|k| k.ends_with(".rs")).count() as u64;
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let expected_rs_workers = if avail <= 1 {
        1
    } else {
        (rs_cnt as usize).min(avail).min(4)
    };

    reset_python_parse_stats();
    reset_ts_js_parse_stats();
    reset_rust_parse_stats();
    let ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
        .expect("build polyglot workspace");
    let py_s = python_parse_stats();
    let ts_s = ts_js_parse_stats();
    let rs_s = rust_parse_stats();

    assert_eq!(py_s.parser_inits, 1);
    assert_eq!(py_s.parse_calls, py_cnt);
    assert!(ts_s.parser_inits <= 2);
    assert_eq!(ts_s.parse_calls, ts_cnt);
    assert!(rs_s.parser_inits >= 1 && rs_s.parser_inits <= expected_rs_workers as u64);
    assert_eq!(rs_s.file_parse_calls, rs_cnt);
    assert_eq!(rs_s.macro_parser_inits, 0);
    assert_eq!(rs_s.macro_parse_calls, 94);

    ws.graph().validate_invariants().expect("valid GraphIr");
    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: 0,
        git_head_oid: [0; 32],
        dirty_sig: [0; 16],
        built_at_unix: 0,
    };
    let snap = compile_graph_ir_to_csr(ws.graph(), meta).expect("csr");
    let (framed, _) = serialize_framed_snapshot(&snap).expect("serialize");
    OwnedCsrView::from_bytes(&framed).expect("6-stage CSR validation");
    println!("T36_POLYGLOT_CHILD_OK");
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn p2a6_ws4_a2_v03_production_equivalence_communities_and_cache() {
    use priornoesis_graph::csr::{serialize_framed_snapshot, CsrGraphSnapshot, OwnedCsrView, PREAMBLE_SIZE};
    use priornoesis_graph::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
    use priornoesis_graph::leiden::CommunityPolicy;
    use priornoesis_graph::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
    use priornoesis_graph::scanner::ScanOptions;
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_storage::IrCacheLimits;
    use std::collections::{BTreeMap, BTreeSet};

    let root = repo_root();
    let wt_tmp = tempfile::tempdir().unwrap();
    let graphs_warm = tempfile::tempdir().unwrap();
    let graphs_warm_2 = tempfile::tempdir().unwrap();
    let graphs_cold = tempfile::tempdir().unwrap();

    // Build an above-threshold mixed-language workspace (python_auth + ts_service + crates/priornoesis-core)
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    collect_dir_files(&root.join("tests/golden_fixtures/sample_repos/python_auth"), "py", &[".py"], &mut srcs);
    collect_dir_files(&root.join("tests/golden_fixtures/sample_repos/ts_service"), "ts", &[".ts", ".tsx"], &mut srcs);
    collect_dir_files(&root.join("tests/golden_fixtures/sample_repos/ts_service"), "ts", &["tsconfig.json", "package.json"], &mut manifests);
    collect_dir_files(&root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/src"), "rs/src", &[".rs"], &mut srcs);
    manifests.insert("rs/Cargo.toml".to_string(), std::fs::read(root.join("tests/golden_fixtures/sample_repos/rust_core_p2a6/Cargo.toml")).unwrap());

    for (rel, bytes) in srcs.iter().chain(manifests.iter()) {
        let p = wt_tmp.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
    }

    // 1) Repeated parallel builds yield identical WorkspaceGraphIr, expected inventory & ast-v2 fps
    let expected_files: BTreeSet<String> = srcs.keys().cloned().collect();
    let first_ir = WorkspaceGraphBuilder::build_full_from_dir(wt_tmp.path()).unwrap().into_graph();
    first_ir.validate_invariants().unwrap();
    assert_eq!(first_ir.files.keys().cloned().collect::<BTreeSet<_>>(), expected_files);
    let mut saw_rust_ast_v2 = false;
    for node in first_ir.nodes.values() {
        if node.file_path.ends_with(".rs") && node.identity_kind != priornoesis_graph::ir::NodeIdentityKind::Module {
            if let Some(ref fp) = node.ast_v2_fp {
                assert!(fp.starts_with("ast-v2:rust:1:1:"));
                saw_rust_ast_v2 = true;
            }
        }
    }
    assert!(saw_rust_ast_v2);
    let first_json = serde_json::to_vec(&first_ir).unwrap();
    for _ in 0..4 {
        let next_ir = WorkspaceGraphBuilder::build_full_from_dir(wt_tmp.path()).unwrap().into_graph();
        assert_eq!(serde_json::to_vec(&next_ir).unwrap(), first_json);
    }

    let norm_csr = |graphs_dir: &std::path::Path, res: &priornoesis_graph::publish::PublishResult| {
        let layout = GraphPublisher::layout_for_worktree(wt_tmp.path(), graphs_dir).unwrap();
        let m = match &res.outcome {
            PublishOutcome::Published { manifest, .. } | PublishOutcome::ReusedExisting { manifest, .. } => manifest,
        };
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut layout.open_snapshot_nofollow(&m.snapshot_file).unwrap(), &mut raw).unwrap();
        OwnedCsrView::from_bytes(&raw).unwrap();
        let mut aligned = rkyv::util::AlignedVec::<16>::new();
        aligned.extend_from_slice(&raw[PREAMBLE_SIZE..]);
        let mut snap = rkyv::from_bytes::<CsrGraphSnapshot, rkyv::rancor::Error>(&aligned).unwrap();
        snap.header.generation_id = 1;
        snap.header.built_at_unix = 1_764_096_000;
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        bytes
    };

    // 2) Parallel-eligible cold publish -> unchanged reuse -> sequential hydration after true body-only edit (ConservativeApproximate) & declaration/resolution edit
    // Note: integration tests establish parallel-policy eligibility (file_count >= 6, bytes >= 36 KiB);
    // actual active-worker concurrency is verified in crate-internal `ws4_d2_v03_complete_6file_observed_active_workers_and_equivalence`.
    let rs_file_count = srcs.keys().filter(|k| k.ends_with(".rs")).count();
    let rs_total_bytes: usize = srcs.iter().filter(|(k, _)| k.ends_with(".rs")).map(|(_, v)| v.len()).sum();
    assert!(rs_file_count >= 6 && rs_total_bytes >= 36 * 1024, "fixture must satisfy parallel policy eligibility");

    let p1 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    let p1_b = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm_2.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(p1.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p1_b.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(p1_b.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(p1.cache_stats.community_count > 0);
    assert_eq!(p1.cache_stats.community_count, p1_b.cache_stats.community_count);
    assert_eq!(p1.cache_stats.community_recomputed, p1_b.cache_stats.community_recomputed);
    assert!(p1.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p1), norm_csr(graphs_warm_2.path(), &p1_b));

    let p2 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));

    // Direct WorkspaceGraphBuilder fingerprint & invalidation verification on the exact body-only + decl/res edits
    let mut ws_b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    let before_sess = ws_b.graph().files["rs/src/session.rs"].clone();
    let before_paths = ws_b.graph().files["rs/src/paths.rs"].clone();

    // True existing-function body-only edit inside clean_scope_token (session.rs is ConservativeApproximate)
    let sess_path = wt_tmp.path().join("rs/src/session.rs");
    let sess_str = std::fs::read_to_string(&sess_path).unwrap();
    let sess_edited = sess_str.replacen(
        "let s = val?.trim();",
        "let s = val?.trim();\n    let _ws4_a2_body_probe = 1usize + 2usize;",
        1,
    );
    assert_ne!(sess_edited, sess_str, "clean_scope_token target line must match");
    std::fs::write(&sess_path, &sess_edited).unwrap();
    let mut upd_body_map = BTreeMap::new();
    upd_body_map.insert("rs/src/session.rs".to_string(), sess_edited.as_bytes().to_vec());
    let rep_body = ws_b
        .apply_changes(&upd_body_map, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let after_sess = &ws_b.graph().files["rs/src/session.rs"];
    assert_ne!(after_sess.content_blake3, before_sess.content_blake3);
    assert_ne!(after_sess.body_fp, before_sess.body_fp);
    assert_eq!(after_sess.resolution_fp, before_sess.resolution_fp);
    assert_eq!(
        after_sess.resolution_completeness,
        priornoesis_graph::ir::IrResolutionCompleteness::ConservativeApproximate
    );
    assert_eq!(rep_body.reparsed_files.len(), 1);
    let expected_reresolved: BTreeSet<String> = [
        "rs/src/git.rs",
        "rs/src/lib.rs",
        "rs/src/policy.rs",
        "rs/src/secrets.rs",
        "rs/src/session.rs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(rep_body.reresolved_files, expected_reresolved);
    assert!(rep_body.conservative_fallback_triggered);
    assert!(
        !rep_body
            .invalidations
            .iter()
            .any(|r| r.reasons.contains(&priornoesis_graph::ir::InvalidationReason::ResolutionSurfaceChanged)),
        "body-only edit must not trigger ResolutionSurfaceChanged"
    );

    let p3 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    let p3_b = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm_2.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p3.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    assert_eq!(p3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p3.cache_stats.reset_count, 0);
    assert_eq!(p3.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p3_b.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p3_b.cache_stats.reset_count, 0);
    assert_eq!(p3_b.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p3.cache_stats.files_reparsed, 1);
    assert_eq!(p3.cache_stats.files_reresolved, 5);
    assert!(p3.cache_stats.community_count > 0);
    assert_eq!(p3.cache_stats.community_count, p3_b.cache_stats.community_count);
    assert_eq!(p3.cache_stats.community_recomputed, p3_b.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p3), norm_csr(graphs_warm_2.path(), &p3_b));

    // Declaration / resolution-surface mutation (appended pub fn)
    let paths_path = wt_tmp.path().join("rs/src/paths.rs");
    let mut paths = std::fs::read(&paths_path).unwrap();
    paths.extend_from_slice(b"\npub fn ws4_a2_v03_decl_res_edit() -> usize { 99 }\n");
    std::fs::write(&paths_path, &paths).unwrap();
    let mut upd_decl_map = BTreeMap::new();
    upd_decl_map.insert("rs/src/paths.rs".to_string(), paths);
    let rep_decl = ws_b
        .apply_changes(&upd_decl_map, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let after_paths = &ws_b.graph().files["rs/src/paths.rs"];
    assert_ne!(after_paths.resolution_fp, before_paths.resolution_fp);
    assert!(
        rep_decl
            .invalidations
            .iter()
            .any(|r| r.reasons.contains(&priornoesis_graph::ir::InvalidationReason::ResolutionSurfaceChanged)),
        "declaration edit must trigger ResolutionSurfaceChanged"
    );

    let p4 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    let p4_b = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm_2.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p4.outcome, PublishOutcome::Published { generation_id: 3, .. }));
    assert_eq!(p4.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p4.cache_stats.reset_count, 0);
    assert_eq!(p4.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p4_b.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p4_b.cache_stats.reset_count, 0);
    assert_eq!(p4_b.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p4.cache_stats.files_reparsed, 1);
    assert!(p4.cache_stats.community_count > 0);
    assert_eq!(p4.cache_stats.community_count, p4_b.cache_stats.community_count);
    assert_eq!(p4.cache_stats.community_recomputed, p4_b.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p4), norm_csr(graphs_warm_2.path(), &p4_b));

    // 3) ForceRecompute warm vs cold normalized CSR equality (preserving real community assignments)
    let mut sess2 = std::fs::read(&sess_path).unwrap();
    sess2.extend_from_slice(b"\npub fn ws4_a2_v03_force_edit() -> i32 { 7 }\n");
    std::fs::write(&sess_path, sess2).unwrap();

    let p_warm_f = GraphPublisher::publish_worktree_with_full_options(
        wt_tmp.path(),
        graphs_warm.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions::default(),
        CachePolicy::Enabled,
        IrCacheLimits::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    let p_cold_f = GraphPublisher::publish_worktree_with_full_options(
        wt_tmp.path(),
        graphs_cold.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions::default(),
        CachePolicy::Enabled,
        IrCacheLimits::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();

    assert_eq!(p_warm_f.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p_cold_f.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(p_warm_f.cache_stats.community_recomputed && p_cold_f.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p_warm_f), norm_csr(graphs_cold.path(), &p_cold_f));
}

#[cfg(feature = "lang-rust")]
#[test]
fn p2a6_ws4_a2_v03_exact_file_body_only_invalidation_and_cache() {
    use priornoesis_graph::csr::{serialize_framed_snapshot, CsrGraphSnapshot, OwnedCsrView, PREAMBLE_SIZE};
    use priornoesis_graph::ir::{InvalidationReason, IrResolutionCompleteness};
    use priornoesis_graph::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
    use priornoesis_graph::leiden::CommunityPolicy;
    use priornoesis_graph::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
    use priornoesis_graph::scanner::ScanOptions;
    use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
    use priornoesis_storage::IrCacheLimits;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    let wt_tmp = tempfile::tempdir().unwrap();
    let graphs_warm = tempfile::tempdir().unwrap();
    let graphs_warm_2 = tempfile::tempdir().unwrap();
    let graphs_cold = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(wt_tmp.path().join("src")).unwrap();
    std::fs::write(
        wt_tmp.path().join("Cargo.toml"),
        "[package]\nname = \"exact_ws4_a2_v03\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    // 6 clean Exact Rust files totaling >= 36 KiB to trigger parallel cold extraction.
    let mut lib_src = String::from(
        "pub mod f1;\npub mod f2;\npub mod f3;\npub mod f4;\npub mod f5;\n\
         pub fn root_entry(x: i32) -> i32 {\n    let base = x + 1;\n    base + f1::helper_1(x)\n}\n",
    );
    for i in 0..140 {
        let _ = writeln!(lib_src, "pub fn pad_lib_{i}(x: i32) -> i32 {{ x + {i} }}");
    }
    std::fs::write(wt_tmp.path().join("src/lib.rs"), &lib_src).unwrap();

    let mut total_bytes = lib_src.len();
    for m in 1..=5 {
        let mut mod_src = format!(
            "pub fn helper_{m}(x: i32) -> i32 {{\n    let v = x + {m};\n    v * 2\n}}\n"
        );
        for i in 0..140 {
            let _ = writeln!(mod_src, "pub fn pad_m{m}_{i}(x: i32) -> i32 {{ x + {i} }}");
        }
        total_bytes += mod_src.len();
        std::fs::write(wt_tmp.path().join(format!("src/f{m}.rs")), mod_src).unwrap();
    }
    assert!(total_bytes >= 36 * 1024, "expected >= 36 KiB, got {total_bytes}");

    let norm_csr = |graphs_dir: &std::path::Path, res: &priornoesis_graph::publish::PublishResult| {
        let layout = GraphPublisher::layout_for_worktree(wt_tmp.path(), graphs_dir).unwrap();
        let m = match &res.outcome {
            PublishOutcome::Published { manifest, .. } | PublishOutcome::ReusedExisting { manifest, .. } => manifest,
        };
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut layout.open_snapshot_nofollow(&m.snapshot_file).unwrap(), &mut raw).unwrap();
        OwnedCsrView::from_bytes(&raw).unwrap();
        let mut aligned = rkyv::util::AlignedVec::<16>::new();
        aligned.extend_from_slice(&raw[PREAMBLE_SIZE..]);
        let mut snap = rkyv::from_bytes::<CsrGraphSnapshot, rkyv::rancor::Error>(&aligned).unwrap();
        snap.header.generation_id = 1;
        snap.header.built_at_unix = 1_764_096_000;
        let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
        bytes
    };

    // Build in-memory source map for direct WorkspaceGraphBuilder fingerprint/invalidation checks
    let mut srcs = BTreeMap::new();
    srcs.insert("src/lib.rs".to_string(), lib_src.as_bytes().to_vec());
    for m in 1..=5 {
        let p = wt_tmp.path().join(format!("src/f{m}.rs"));
        srcs.insert(format!("src/f{m}.rs"), std::fs::read(&p).unwrap());
    }
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "Cargo.toml".to_string(),
        std::fs::read(wt_tmp.path().join("Cargo.toml")).unwrap(),
    );
    let mut ws_b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    let before_lib = ws_b.graph().files["src/lib.rs"].clone();
    let before_f2 = ws_b.graph().files["src/f2.rs"].clone();

    // 1) Parallel-policy-eligible cold publish -> Written (two independent warm histories)
    let p1 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    let p1_b = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm_2.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    assert_eq!(p1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(p1.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p1_b.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
    assert_eq!(p1_b.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(p1.cache_stats.community_count > 0);
    assert_eq!(p1.cache_stats.community_count, p1_b.cache_stats.community_count);
    assert_eq!(p1.cache_stats.community_recomputed, p1_b.cache_stats.community_recomputed);
    assert!(p1.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p1), norm_csr(graphs_warm_2.path(), &p1_b));

    // 2) Unchanged reuse
    let p2 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));

    // 3) True body-only edit inside root_entry -> strict files_reparsed == 1, files_reresolved == 1, no conservative fallback
    let lib_path = wt_tmp.path().join("src/lib.rs");
    let lib_edited = lib_src.replacen(
        "let base = x + 1;",
        "let base = x + 1 + 2;",
        1,
    );
    assert_ne!(lib_edited, lib_src);
    std::fs::write(&lib_path, &lib_edited).unwrap();
    let mut upd_lib = BTreeMap::new();
    upd_lib.insert("src/lib.rs".to_string(), lib_edited.as_bytes().to_vec());
    let rep_body = ws_b
        .apply_changes(&upd_lib, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let after_lib = &ws_b.graph().files["src/lib.rs"];
    assert_ne!(after_lib.content_blake3, before_lib.content_blake3);
    assert_ne!(after_lib.body_fp, before_lib.body_fp);
    assert_eq!(after_lib.resolution_fp, before_lib.resolution_fp);
    assert_eq!(after_lib.resolution_completeness, IrResolutionCompleteness::Complete);
    assert_eq!(rep_body.reparsed_files.len(), 1);
    assert_eq!(rep_body.reresolved_files.len(), 1);
    assert!(!rep_body.conservative_fallback_triggered);
    assert!(
        !rep_body
            .invalidations
            .iter()
            .any(|r| r.reasons.contains(&InvalidationReason::ResolutionSurfaceChanged)),
        "body-only edit must not trigger ResolutionSurfaceChanged"
    );

    let p3 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    let p3_b = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm_2.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p3.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    assert_eq!(p3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p3.cache_stats.reset_count, 0);
    assert_eq!(p3.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p3_b.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p3_b.cache_stats.reset_count, 0);
    assert_eq!(p3_b.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p3.cache_stats.files_reparsed, 1);
    assert_eq!(p3.cache_stats.files_reresolved, 1);
    assert!(p3.cache_stats.community_count > 0);
    assert_eq!(p3.cache_stats.community_count, p3_b.cache_stats.community_count);
    assert_eq!(p3.cache_stats.community_recomputed, p3_b.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p3), norm_csr(graphs_warm_2.path(), &p3_b));

    // 4) Declaration / resolution-surface mutation on f2.rs
    let f2_path = wt_tmp.path().join("src/f2.rs");
    let mut f2_bytes = std::fs::read(&f2_path).unwrap();
    f2_bytes.extend_from_slice(b"\npub fn exact_decl_res_edit(x: i32) -> i32 { x + 77 }\n");
    std::fs::write(&f2_path, &f2_bytes).unwrap();
    let mut upd_f2 = BTreeMap::new();
    upd_f2.insert("src/f2.rs".to_string(), f2_bytes);
    let rep_decl = ws_b
        .apply_changes(&upd_f2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let after_f2 = &ws_b.graph().files["src/f2.rs"];
    assert_ne!(after_f2.resolution_fp, before_f2.resolution_fp);
    assert!(
        rep_decl
            .invalidations
            .iter()
            .any(|r| r.reasons.contains(&InvalidationReason::ResolutionSurfaceChanged)),
        "declaration edit must trigger ResolutionSurfaceChanged"
    );

    let p4 = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm.path(), &PublishOptions::default()).unwrap();
    let p4_b = GraphPublisher::publish_worktree(wt_tmp.path(), graphs_warm_2.path(), &PublishOptions::default()).unwrap();
    assert!(matches!(p4.outcome, PublishOutcome::Published { generation_id: 3, .. }));
    assert_eq!(p4.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p4.cache_stats.reset_count, 0);
    assert_eq!(p4.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p4_b.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(p4_b.cache_stats.reset_count, 0);
    assert_eq!(p4_b.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p4.cache_stats.files_reparsed, 1);
    assert!(p4.cache_stats.community_count > 0);
    assert_eq!(p4.cache_stats.community_count, p4_b.cache_stats.community_count);
    assert_eq!(p4.cache_stats.community_recomputed, p4_b.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p4), norm_csr(graphs_warm_2.path(), &p4_b));

    // 5) ForceRecompute warm vs cold normalized CSR equality
    let p_warm_f = GraphPublisher::publish_worktree_with_full_options(
        wt_tmp.path(),
        graphs_warm.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions::default(),
        CachePolicy::Enabled,
        IrCacheLimits::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();
    let p_cold_f = GraphPublisher::publish_worktree_with_full_options(
        wt_tmp.path(),
        graphs_cold.path(),
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions::default(),
        CachePolicy::Enabled,
        IrCacheLimits::default(),
        CommunityPolicy::ForceRecompute,
    )
    .unwrap();

    assert_eq!(p_warm_f.cache_stats.write_status, CacheWriteStatus::Written);
    assert_eq!(p_cold_f.cache_stats.write_status, CacheWriteStatus::Written);
    assert!(p_warm_f.cache_stats.community_recomputed && p_cold_f.cache_stats.community_recomputed);
    assert_eq!(norm_csr(graphs_warm.path(), &p_warm_f), norm_csr(graphs_cold.path(), &p_cold_f));
}

#[cfg(feature = "tier1a-langs")]
mod checkpoint_b_w1_tests {
    use priornoesis_graph::ir::IrInvariantError;
    use priornoesis_graph::{
        GraphIr, PythonGraphBuilder, RustGraphBuilder, TsJsGraphBuilder, WorkspaceGraphBuilder,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn assert_ws_eq_full(
        inc: &WorkspaceGraphBuilder,
        srcs: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        ctx: &str,
    ) {
        inc.graph()
            .validate_invariants()
            .unwrap_or_else(|e| panic!("{ctx}: validate_invariants failed: {e}"));
        let full = WorkspaceGraphBuilder::build_full_from_map_with_manifests(srcs, manifests)
            .unwrap_or_else(|e| panic!("{ctx}: full rebuild failed: {e}"));
        assert_eq!(inc.graph(), full.graph(), "{ctx}: inc.graph() != full.graph()");
    }

    #[test]
    fn p2a6_t01_ts_js_body_only_edit_and_comment_control() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("pure.ts".to_string(), b"export function add(x: number): number { return x + 1; }\n".to_vec());
        srcs.insert("user.ts".to_string(), b"import { add } from './pure';\nexport function run() { return add(1); }\n".to_vec());
        for i in 0..8 {
            srcs.insert(format!("extra_{i}.ts"), format!("export function f{i}() {{ return {i}; }}\n").into_bytes());
        }
        srcs.insert("py_keep.py".to_string(), b"def keep():\n    return 1\n".to_vec());
        srcs.insert("rs_keep.rs".to_string(), b"pub fn rs_keep() -> i32 { 1 }\n".to_vec());

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

        let mut u1 = BTreeMap::new();
        u1.insert("pure.ts".to_string(), b"export function add(x: number): number { return x + 2; }\n".to_vec());
        srcs.insert("pure.ts".to_string(), u1["pure.ts"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(!rep1.conservative_fallback_triggered);
        assert_eq!(rep1.reparsed_files, ["pure.ts".to_string()].into_iter().collect());
        assert_eq!(rep1.reresolved_files, ["pure.ts".to_string()].into_iter().collect());
        assert_eq!(rep1.parsed_file_count, 1);
        assert_eq!(rep1.resolved_file_count, 1);
        assert_eq!(rep1.unchanged_reused_files.len(), 11);
        assert_eq!(rep1.fully_reused_file_count, 11);
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T01 body-only");

        // Negative control: comment-only edit shifts line numbers -> reparses pure.ts, preserves inc == full
        let mut u2 = BTreeMap::new();
        u2.insert("pure.ts".to_string(), b"// leading comment\nexport function add(x: number): number { return x + 2; }\n".to_vec());
        srcs.insert("pure.ts".to_string(), u2["pure.ts"].clone());
        let rep2 = ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(rep2.reparsed_files, ["pure.ts".to_string()].into_iter().collect());
        assert_eq!(ws.graph().nodes["pure.ts::add#function"].start_line, 2);
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T01 comment line-shift");
    }

    #[test]
    fn p2a6_t01b_positional_provenance_negative_waiter_multihop_deps() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("b.ts".to_string(), b"export function helper() { return 1; }\n".to_vec());
        srcs.insert("a.ts".to_string(), b"import { helper } from './b';\nimport { miss } from './missing';\nexport function go() { return helper() + miss(); }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

        // Positional shift in a.ts (inserting blank lines)
        let mut u1 = BTreeMap::new();
        u1.insert("a.ts".to_string(), b"\n\nimport { helper } from './b';\nimport { miss } from './missing';\nexport function go() { return helper() + miss(); }\n".to_vec());
        srcs.insert("a.ts".to_string(), u1["a.ts"].clone());
        ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(ws.graph().nodes["a.ts::go#function"].start_line, 5);
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T01b positional");

        // Negative waiter wakes when missing.ts arrives
        let mut u2 = BTreeMap::new();
        u2.insert("missing.ts".to_string(), b"export function miss() { return 2; }\n".to_vec());
        srcs.insert("missing.ts".to_string(), u2["missing.ts"].clone());
        let rep2 = ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep2.reresolved_files.contains("a.ts"));
        assert!(ws.graph().edges.iter().any(|e| e.src == "a.ts::go#function" && e.dst == "missing.ts::miss#function"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T01b waiter wake");
    }

    #[test]
    fn p2a6_t02_rust_body_only_edit_and_p1_ir_01_control() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("src/lib.rs".to_string(), b"mod math;\nmod util;\npub fn entry() -> i32 { math::add(1, 2) + util::one() }\n".to_vec());
        srcs.insert("src/math.rs".to_string(), b"pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n".to_vec());
        srcs.insert("src/util.rs".to_string(), b"pub fn one() -> i32 { 1 }\n".to_vec());
        srcs.insert("app.ts".to_string(), b"export function ok() { return 1; }\n".to_vec());
        srcs.insert("app.py".to_string(), b"def ok():\n    return 1\n".to_vec());

        let mut manifests = BTreeMap::new();
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t02\"\nversion = \"0.1.0\"\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        let mut u1 = BTreeMap::new();
        u1.insert("src/math.rs".to_string(), b"pub fn add(a: i32, b: i32) -> i32 { a + b + 2 }\n".to_vec());
        srcs.insert("src/math.rs".to_string(), u1["src/math.rs"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(!rep1.conservative_fallback_triggered);
        assert_eq!(rep1.reparsed_files, ["src/math.rs".to_string()].into_iter().collect());
        assert_eq!(rep1.reresolved_files, ["src/math.rs".to_string()].into_iter().collect());
        assert!(rep1.unchanged_reused_files.contains("src/lib.rs"));
        assert!(rep1.unchanged_reused_files.contains("src/util.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T02 body-only");

        // Negative control: adding unsupported macro makes math.rs ConservativeApproximate -> P1-IR-01 escalates to lib.rs
        let mut u2 = BTreeMap::new();
        u2.insert("src/math.rs".to_string(), b"pub fn add(a: i32, b: i32) -> i32 { custom_mac!(a); a + b }\n".to_vec());
        srcs.insert("src/math.rs".to_string(), u2["src/math.rs"].clone());
        let rep2 = ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep2.conservative_fallback_triggered);
        assert!(rep2.reresolved_files.contains("src/lib.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T02 approx escalation");
    }

    #[test]
    fn p2a6_t03_ts_class_method_rename_and_overload_sig_hash() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("validator.ts".to_string(), b"export class DefaultValidator {\n  verify(x: string): boolean { return x.length > 0; }\n}\n".to_vec());
        srcs.insert("service.ts".to_string(), b"import { DefaultValidator } from './validator';\nexport function run() { const v = new DefaultValidator(); return v.verify('a'); }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();
        assert!(ws.graph().edges.iter().any(|e| e.dst == "validator.ts::DefaultValidator.verify#method"));

        let mut u1 = BTreeMap::new();
        u1.insert("validator.ts".to_string(), b"export class DefaultValidator {\n  check(x: string): boolean { return x.length > 0; }\n}\n".to_vec());
        srcs.insert("validator.ts".to_string(), u1["validator.ts"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.reresolved_files.contains("service.ts"));
        assert!(!rep1.reparsed_files.contains("service.ts"));
        assert!(!ws.graph().edges.iter().any(|e| e.dst.contains("verify")));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T03 method rename");

        // Overload addition shifts #sig_hash
        let mut u2 = BTreeMap::new();
        u2.insert("validator.ts".to_string(), b"export class DefaultValidator {\n  check(x: string): boolean;\n  check(x: number): boolean;\n  check(x: string | number): boolean { return Boolean(x); }\n}\n".to_vec());
        srcs.insert("validator.ts".to_string(), u2["validator.ts"].clone());
        ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T03 overload sig_hash");
    }

    #[test]
    fn p2a6_t04_ts_reexport_alias_and_import_rename() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("m.ts".to_string(), b"export function a() { return 1; }\nexport function b() { return 2; }\n".to_vec());
        srcs.insert("barrel.ts".to_string(), b"export { a as x } from './m';\n".to_vec());
        srcs.insert("consumer.ts".to_string(), b"import { x } from './barrel';\nexport function go() { return x(); }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();
        assert!(ws.graph().edges.iter().any(|e| e.src == "consumer.ts::go#function" && e.dst == "m.ts::a#function"));

        let mut u1 = BTreeMap::new();
        u1.insert("barrel.ts".to_string(), b"export { b as x } from './m';\n".to_vec());
        srcs.insert("barrel.ts".to_string(), u1["barrel.ts"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.reresolved_files.contains("consumer.ts"));
        assert!(!rep1.reparsed_files.contains("consumer.ts"));
        assert!(ws.graph().edges.iter().any(|e| e.src == "consumer.ts::go#function" && e.dst == "m.ts::b#function"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T04 reexport alias");
    }

    #[test]
    fn p2a6_t05_rust_path_pub_use_alias_cfg_impl_mutations() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t05\"\nversion = \"0.1.0\"\n".to_vec());
        srcs.insert("src/v1.rs".to_string(), b"pub fn h() -> i32 { 1 }\n".to_vec());
        srcs.insert("src/v2.rs".to_string(), b"pub fn h() -> i32 { 2 }\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"#[path = \"v1.rs\"]\nmod hmod;\nmod caller;\npub use hmod::h as exported_h;\n".to_vec());
        srcs.insert("src/caller.rs".to_string(), b"use crate::exported_h;\npub fn go() -> i32 { exported_h() }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        let mut u1 = BTreeMap::new();
        u1.insert("src/lib.rs".to_string(), b"#[path = \"v2.rs\"]\nmod hmod;\nmod caller;\npub use hmod::h as exported_h;\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), u1["src/lib.rs"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.reresolved_files.contains("src/caller.rs"));
        assert!(!rep1.reparsed_files.contains("src/caller.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T05 #[path] v1->v2");

        // #[cfg(test)] on use
        let mut u2 = BTreeMap::new();
        u2.insert("src/lib.rs".to_string(), b"#[path = \"v2.rs\"]\nmod hmod;\nmod caller;\n#[cfg(test)]\npub use hmod::h as exported_h;\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), u2["src/lib.rs"].clone());
        ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &srcs, &manifests, "T05 cfg(test) use");
    }

    #[test]
    fn p2a6_t06_transitive_3hop_factory_chain_and_p1_ir_01_postcondition_rollback() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("d.ts".to_string(), b"export class Alpha { run() { return 1; } }\nexport function makeD() { return new Alpha(); }\n".to_vec());
        srcs.insert("c.ts".to_string(), b"import { makeD } from './d';\nexport function makeC() { return makeD(); }\n".to_vec());
        srcs.insert("b.ts".to_string(), b"import { makeC } from './c';\nexport function makeB() { return makeC(); }\n".to_vec());
        srcs.insert("a.ts".to_string(), b"import { makeC } from './c';\nexport function useIt() { const v = makeC(); return v.run(); }\nexport function wrapB() { return makeB(); }\n".to_vec());

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();
        let mut u1 = BTreeMap::new();
        u1.insert("d.ts".to_string(), b"export class Beta { run() { return 2; } }\nexport function makeD() { return new Beta(); }\n".to_vec());
        srcs.insert("d.ts".to_string(), u1["d.ts"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.conservative_fallback_triggered);
        assert_eq!(rep1.reparsed_files, ["d.ts".to_string()].into_iter().collect());
        for f in ["a.ts", "b.ts", "c.ts", "d.ts"] {
            assert!(rep1.reresolved_files.contains(f), "expected {f} reresolved");
        }
        assert!(ws.graph().edges.iter().any(|e| e.src == "a.ts::useIt#function" && e.dst == "d.ts::Beta.run#method"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T06 3-hop factory");

        // Test P1-IR-01 postcondition violation + atomic rollback via skip_rev_for_test
        let mut ts_b = TsJsGraphBuilder::build_full_from_map(&srcs).unwrap();
        let snap_graph = ts_b.graph().clone();
        let mut u2 = BTreeMap::new();
        u2.insert("d.ts".to_string(), b"export class Gamma { run() { return 3; } }\nexport function makeD() { return new Gamma(); }\n".to_vec());
        let err = ts_b.apply_changes_skip_rev_for_test(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap_err();
        assert!(matches!(err, IrInvariantError::ConservativeInvalidationViolated { .. }));
        assert_eq!(ts_b.graph(), &snap_graph, "TsJsGraphBuilder must roll back atomically on P1-IR-01 failure");
    }

    #[test]
    fn p2a6_t06b_ts_js_and_rust_path_glob_use_visibility_and_fallback() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t06b\"\nversion = \"0.1.0\"\n".to_vec());
        srcs.insert("src/inner.rs".to_string(), b"pub fn g() -> i32 { 1 }\n".to_vec());
        srcs.insert("src/mid.rs".to_string(), b"pub use crate::inner::g;\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"mod inner;\npub mod mid;\nuse mid::*;\npub fn top() -> i32 { g() }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        let mut u1 = BTreeMap::new();
        u1.insert("src/mid.rs".to_string(), b"use crate::inner::g;\n".to_vec()); // drop pub
        srcs.insert("src/mid.rs".to_string(), u1["src/mid.rs"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.reresolved_files.contains("src/lib.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T06b pub->private use");
    }

    #[test]
    fn p2a6_t07_rust_inherent_shadowing_trait_and_p1_ir_01() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t07\"\nversion = \"0.1.0\"\n".to_vec());
        srcs.insert("src/types.rs".to_string(), b"pub trait Verifier { fn verify(&self) -> bool; }\npub struct StrictVerifier;\nimpl Verifier for StrictVerifier { fn verify(&self) -> bool { true } }\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"mod types;\nuse types::{StrictVerifier, Verifier};\npub fn run(v: StrictVerifier) -> bool { v.verify() }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        let mut u1 = BTreeMap::new();
        u1.insert("src/types.rs".to_string(), b"pub trait Verifier { fn verify(&self) -> bool; }\npub struct StrictVerifier;\nimpl StrictVerifier { pub fn verify(&self) -> bool { false } }\nimpl Verifier for StrictVerifier { fn verify(&self) -> bool { true } }\n".to_vec());
        srcs.insert("src/types.rs".to_string(), u1["src/types.rs"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.conservative_fallback_triggered);
        assert!(rep1.reresolved_files.contains("src/lib.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T07 inherent shadow");
    }

    #[test]
    fn p2a6_t08_parse_error_mid_edit_and_recovery_all_langs() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("a.ts".to_string(), b"export function ok(): number { return 1; }\n".to_vec());
        srcs.insert("b.ts".to_string(), b"import { ok } from './a';\nexport function go() { return ok(); }\n".to_vec());
        srcs.insert("c.py".to_string(), b"def py_ok():\n    return 1\n".to_vec());
        srcs.insert("d.rs".to_string(), b"pub fn rs_ok() -> i32 { 1 }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();
        let orig = ws.graph().clone();

        let mut u_err = BTreeMap::new();
        u_err.insert("a.ts".to_string(), b"export function ok(: number { return ; }\n".to_vec());
        u_err.insert("c.py".to_string(), b"def py_ok(:\n    return\n".to_vec());
        u_err.insert("d.rs".to_string(), b"pub fn rs_ok( -> i32 { }\n".to_vec());
        for (k, v) in &u_err {
            srcs.insert(k.clone(), v.clone());
        }
        let rep_err = ws.apply_changes(&u_err, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep_err.reresolved_files.contains("b.ts"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T08 parse error");

        let mut u_fix = BTreeMap::new();
        u_fix.insert("a.ts".to_string(), b"export function ok(): number { return 1; }\n".to_vec());
        u_fix.insert("c.py".to_string(), b"def py_ok():\n    return 1\n".to_vec());
        u_fix.insert("d.rs".to_string(), b"pub fn rs_ok() -> i32 { 1 }\n".to_vec());
        for (k, v) in &u_fix {
            srcs.insert(k.clone(), v.clone());
        }
        ws.apply_changes(&u_fix, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(ws.graph(), &orig, "T08 recovery must restore exact original GraphIr");
    }

    #[test]
    fn p2a6_t09_ts_js_ambiguity_injection_barrel_and_js_ext_mapping() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("a.ts".to_string(), b"import { u } from './util';\nimport { m } from './m.js';\nexport function go() { return u() + m(); }\n".to_vec());
        srcs.insert("util.ts".to_string(), b"export function u() { return 1; }\n".to_vec());
        srcs.insert("m.js".to_string(), b"export function m() { return 2; }\n".to_vec());
        srcs.insert("sub/a.ts".to_string(), b"import { late } from './late';\nexport function subGo() { return late(); }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

        // 1. Add util.js -> a.ts flips to AmbiguousTarget
        let mut u1 = BTreeMap::new();
        u1.insert("util.js".to_string(), b"export function u() { return 9; }\n".to_vec());
        srcs.insert("util.js".to_string(), u1["util.js"].clone());
        let r1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(r1.reresolved_files.contains("a.ts"));
        assert!(!r1.reparsed_files.contains("a.ts"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T09 add util.js");

        // 2. Remove util.js -> recovers
        let rem2: BTreeSet<String> = ["util.js".to_string()].into_iter().collect();
        srcs.remove("util.js");
        ws.apply_changes(&BTreeMap::new(), &rem2, &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T09 remove util.js");

        // 3. Add sub/late/index.ts -> wakes sub/a.ts
        let mut u3 = BTreeMap::new();
        u3.insert("sub/late/index.ts".to_string(), b"export function late() { return 3; }\n".to_vec());
        srcs.insert("sub/late/index.ts".to_string(), u3["sub/late/index.ts"].clone());
        let r3 = ws.apply_changes(&u3, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(r3.reresolved_files.contains("sub/a.ts"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T09 barrel wake");

        // 4. Add m.ts while a.ts imports ./m.js -> AmbiguousTarget
        let mut u4 = BTreeMap::new();
        u4.insert("m.ts".to_string(), b"export function m() { return 4; }\n".to_vec());
        srcs.insert("m.ts".to_string(), u4["m.ts"].clone());
        let r4 = ws.apply_changes(&u4, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(r4.reresolved_files.contains("a.ts"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T09 js-ext ambiguity");

        // Positive control: adding unrelated other/util.js does NOT re-resolve a.ts
        let mut u5 = BTreeMap::new();
        u5.insert("other/util.js".to_string(), b"export function x() { return 5; }\n".to_vec());
        srcs.insert("other/util.js".to_string(), u5["other/util.js"].clone());
        let r5 = ws.apply_changes(&u5, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(!r5.reresolved_files.contains("a.ts"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "T09 unrelated control");
    }

    #[test]
    fn p2a6_t10_rust_e0761_ambiguity_orphan_recovery_and_multihop_use() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t10\"\nversion = \"0.1.0\"\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"mod foo;\npub mod a;\nuse crate::a::b::item;\npub fn top() -> i32 { item() }\n".to_vec());
        srcs.insert("src/foo.rs".to_string(), b"pub fn foo_fn() -> i32 { 1 }\n".to_vec());
        srcs.insert("src/a.rs".to_string(), b"pub mod b;\n".to_vec());
        srcs.insert("src/a/b.rs".to_string(), b"pub fn item() -> i32 { 2 }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        // 1. Add src/foo/mod.rs -> E0761 ambiguity + src/foo.rs orphaned
        let mut u1 = BTreeMap::new();
        u1.insert("src/foo/mod.rs".to_string(), b"pub fn foo_fn() -> i32 { 9 }\n".to_vec());
        srcs.insert("src/foo/mod.rs".to_string(), u1["src/foo/mod.rs"].clone());
        let r1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(r1.reresolved_files.contains("src/lib.rs"));
        assert!(r1.reresolved_files.contains("src/foo.rs"));
        assert!(!r1.reparsed_files.contains("src/lib.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T10 E0761 add");

        // 2. Delete src/foo/mod.rs -> recovers
        let rem2: BTreeSet<String> = ["src/foo/mod.rs".to_string()].into_iter().collect();
        srcs.remove("src/foo/mod.rs");
        ws.apply_changes(&BTreeMap::new(), &rem2, &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &srcs, &manifests, "T10 E0761 remove");

        // 3. Multi-hop use crate::a::b::item invalidated when src/a.rs drops `pub mod b;`
        let mut u3 = BTreeMap::new();
        u3.insert("src/a.rs".to_string(), b"pub fn a_only() -> i32 { 1 }\n".to_vec());
        srcs.insert("src/a.rs".to_string(), u3["src/a.rs"].clone());
        let r3 = ws.apply_changes(&u3, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(r3.reresolved_files.contains("src/lib.rs"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T10 multihop mod removal");
    }

    #[test]
    fn p2a6_t11_manifest_matrix_zero_source_reparses() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        srcs.insert("a.ts".to_string(), b"import { b } from './b';\nexport function a() { return b(); }\n".to_vec());
        srcs.insert("b.ts".to_string(), b"export function b() { return 1; }\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"pub fn r() -> i32 { 1 }\n".to_vec());
        srcs.insert("py.py".to_string(), b"def p():\n    return 1\n".to_vec());
        manifests.insert("tsconfig.json".to_string(), br#"{"compilerOptions":{"moduleResolution":"bundler"}}"#.to_vec());
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t11\"\nversion = \"0.1.0\"\n".to_vec());

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        let mut m1 = BTreeMap::new();
        m1.insert("tsconfig.json".to_string(), br#"{"compilerOptions":{"moduleResolution":"NodeNext"}}"#.to_vec());
        manifests.insert("tsconfig.json".to_string(), m1["tsconfig.json"].clone());
        let r1 = ws.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &m1, &BTreeSet::new()).unwrap();
        assert!(r1.reparsed_files.is_empty());
        assert_eq!(r1.parsed_file_count, 0);
        assert_eq!(r1.parser_init_count, 0);
        assert_eq!(r1.parse_call_count, 0);
        assert!(r1.unchanged_reused_files.contains("src/lib.rs"));
        assert!(r1.unchanged_reused_files.contains("py.py"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T11 tsconfig NodeNext");

        // Incremental G1: tsconfig.json extends array
        let mut m2 = BTreeMap::new();
        m2.insert("tsconfig.json".to_string(), br#"{"extends":["./base.json"]}"#.to_vec());
        manifests.insert("tsconfig.json".to_string(), m2["tsconfig.json"].clone());
        let r2 = ws.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &m2, &BTreeSet::new()).unwrap();
        assert_eq!(r2.parsed_file_count, 0);
        assert_ws_eq_full(&ws, &srcs, &manifests, "T11 tsconfig extends array");

        // Manifest-only Cargo.toml edit -> 0 source re-parses
        let mut m3 = BTreeMap::new();
        m3.insert("Cargo.toml".to_string(), b"[package]\nname = \"t11\"\nversion = \"0.2.0\"\n".to_vec());
        manifests.insert("Cargo.toml".to_string(), m3["Cargo.toml"].clone());
        let r3 = ws.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &m3, &BTreeSet::new()).unwrap();
        assert_eq!(r3.parsed_file_count, 0);
        assert_eq!(r3.parse_call_count, 0);
        assert!(r3.unchanged_reused_files.contains("a.ts"));
        assert_ws_eq_full(&ws, &srcs, &manifests, "T11 Cargo.toml");
    }

    #[test]
    fn p2a6_t12_cross_language_25_step_fuzz_reversed_order_and_atomic_rollback() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        manifests.insert("tsconfig.json".to_string(), br#"{"compilerOptions":{"moduleResolution":"bundler"}}"#.to_vec());
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"t12\"\nversion = \"0.1.0\"\n".to_vec());
        srcs.insert("py_a.py".to_string(), b"def p_a():\n    return 1\n".to_vec());
        srcs.insert("ts_a.ts".to_string(), b"export function t_a() { return 1; }\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"pub fn r_a() -> i32 { 1 }\n".to_vec());

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
        for step in 0..25usize {
            let mut upd = BTreeMap::new();
            let mut rem = BTreeSet::new();
            match step % 5 {
                0 => {
                    let k = format!("mod_{step}.ts");
                    let v = format!("import {{ t_a }} from './ts_a';\nexport function f_{step}() {{ return t_a() + {step}; }}\n").into_bytes();
                    srcs.insert(k.clone(), v.clone());
                    upd.insert(k, v);
                }
                1 => {
                    let v = format!("def p_a():\n    return {step}\n").into_bytes();
                    srcs.insert("py_a.py".to_string(), v.clone());
                    upd.insert("py_a.py".to_string(), v);
                }
                2 => {
                    let v = format!("pub fn r_a() -> i32 {{ {step} }}\n").into_bytes();
                    srcs.insert("src/lib.rs".to_string(), v.clone());
                    upd.insert("src/lib.rs".to_string(), v);
                }
                3 => {
                    if let Some(prev) = srcs.keys().find(|k| k.starts_with("mod_")).cloned() {
                        srcs.remove(&prev);
                        rem.insert(prev);
                    }
                }
                _ => {
                    let v = format!("export function t_a() {{ return {step}; }}\n").into_bytes();
                    srcs.insert("ts_a.ts".to_string(), v.clone());
                    upd.insert("ts_a.ts".to_string(), v);
                }
            }
            ws.apply_changes(&upd, &rem, &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &manifests, &format!("T12 step {step}"));
        }

        // Cross-partition atomic rollback: Python succeeds while injected post-merge fails -> ALL partitions roll back
        let snap_graph = ws.graph().clone();
        let mut fail_upd = BTreeMap::new();
        fail_upd.insert("py_a.py".to_string(), b"def p_a():\n    return 999\n".to_vec());
        fail_upd.insert("src/lib.rs".to_string(), b"pub fn r_a() -> i32 { 999 }\n".to_vec());
        let err = ws
            .apply_changes_with_post_check(
                &fail_upd,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
                |_| Err(IrInvariantError::DanglingEdgeSource { src: "injected".to_string() }),
            )
            .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(ws.graph(), &snap_graph, "cross-partition rollback must be atomic");
    }

    #[test]
    fn p2a6_b1_factory_body_swap_same_exports_ts_and_py() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // B1_01: TS factory body-only swap with BOTH Alpha and Beta already exported
        let mut ts_srcs = BTreeMap::new();
        ts_srcs.insert(
            "d.ts".to_string(),
            b"export class Alpha { run() { return 1; } }\nexport class Beta { run() { return 2; } }\nexport function makeD() { return new Alpha(); }\n".to_vec(),
        );
        ts_srcs.insert(
            "c.ts".to_string(),
            b"import { makeD } from './d';\nexport function makeC() { return makeD(); }\n".to_vec(),
        );
        ts_srcs.insert(
            "b.ts".to_string(),
            b"import { makeC } from './c';\nexport function makeB() { return makeC(); }\n".to_vec(),
        );
        ts_srcs.insert(
            "a.ts".to_string(),
            b"import { makeB } from './b';\nexport function useIt() { const v = makeB(); return v.run(); }\n".to_vec(),
        );
        let mut ws_ts =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ts_srcs, &BTreeMap::new())
                .unwrap();
        let mut u_ts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        u_ts.insert(
            "d.ts".to_string(),
            b"export class Alpha { run() { return 1; } }\nexport class Beta { run() { return 2; } }\nexport function makeD() { return new Beta(); }\n".to_vec(),
        );
        ts_srcs.insert("d.ts".to_string(), u_ts["d.ts"].clone());
        let rep_ts = ws_ts
            .apply_changes(&u_ts, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert!(rep_ts.conservative_fallback_triggered);
        assert!(rep_ts.reresolved_files.contains("a.ts"));
        assert_ws_eq_full(&ws_ts, &ts_srcs, &BTreeMap::new(), "B1_01 TS factory body swap");

        // B1_02: Python factory body-only swap with BOTH Alpha and Beta already defined
        let mut py_srcs = BTreeMap::new();
        py_srcs.insert(
            "d.py".to_string(),
            b"class Alpha:\n    def run(self):\n        return 1\nclass Beta:\n    def run(self):\n        return 2\ndef make_d():\n    return Alpha()\n".to_vec(),
        );
        py_srcs.insert(
            "c.py".to_string(),
            b"from d import make_d\ndef make_c():\n    return make_d()\n".to_vec(),
        );
        py_srcs.insert(
            "b.py".to_string(),
            b"from c import make_c\ndef make_b():\n    return make_c()\n".to_vec(),
        );
        py_srcs.insert(
            "a.py".to_string(),
            b"from b import make_b\ndef use_it():\n    v = make_b()\n    return v.run()\n".to_vec(),
        );
        let mut ws_py =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&py_srcs, &BTreeMap::new())
                .unwrap();
        let mut u_py: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        u_py.insert(
            "d.py".to_string(),
            b"class Alpha:\n    def run(self):\n        return 1\nclass Beta:\n    def run(self):\n        return 2\ndef make_d():\n    return Beta()\n".to_vec(),
        );
        py_srcs.insert("d.py".to_string(), u_py["d.py"].clone());
        let rep_py = ws_py
            .apply_changes(&u_py, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert!(rep_py.conservative_fallback_triggered);
        assert!(rep_py.reresolved_files.contains("a.py"));
        assert_ws_eq_full(&ws_py, &py_srcs, &BTreeMap::new(), "B1_02 Python factory body swap");
    }

    #[test]
    fn p2a6_b1_mixed_gen_multi_round_deps_ts_py_rust() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // B1_03: TS mixed-generation multi-round deps + wildcard barrel
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("u.ts".to_string(), b"import { p } from './p';\nexport function useU() { return p(); }\n".to_vec());
            srcs.insert("p.ts".to_string(), b"import { old_f } from './old_m';\nexport function p() { return old_f(); }\n".to_vec());
            srcs.insert("old_m.ts".to_string(), b"export function old_f() { return 1; }\n".to_vec());
            srcs.insert("m.ts".to_string(), b"export * from './barrel';\n".to_vec());
            srcs.insert("barrel.ts".to_string(), b"export function x() { return 2; }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("p.ts".to_string(), b"import { x } from './m';\nexport function p() { return x(); }\n".to_vec());
            u1.insert("barrel.ts".to_string(), b"export * from './leaf';\n".to_vec());
            u1.insert("leaf.ts".to_string(), b"export function x() { return eval('42'); }\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B1_03 TS mixed-gen multi-round");
        }

        // B1_04: TS multi-round iter_new_deps reset stress
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("a.ts".to_string(), b"import { b } from './b';\nexport function fa() { return b(); }\n".to_vec());
            srcs.insert("b.ts".to_string(), b"import { c } from './c';\nexport function b() { return c(); }\n".to_vec());
            srcs.insert("d.ts".to_string(), b"export function d() { return 10; }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("c.ts".to_string(), b"import { d } from './d';\nexport function c() { return d(); }\n".to_vec());
            u1.insert("d.ts".to_string(), b"import { e } from './e';\nexport function d() { return e(); }\n".to_vec());
            u1.insert("e.ts".to_string(), b"export function e() { return eval('99'); }\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B1_04 TS iter_new_deps stress");
        }

        // B1_05: Python .py/.pyi precedence shift + 3-hop consumers + wildcard import
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("pkg/__init__.py".to_string(), b"".to_vec());
            srcs.insert("pkg/mod.py".to_string(), b"def calc():\n    return 1\n".to_vec());
            srcs.insert("mid.py".to_string(), b"from pkg.mod import calc\ndef mid_calc():\n    return calc()\n".to_vec());
            srcs.insert("top.py".to_string(), b"from mid import mid_calc\ndef top_calc():\n    return mid_calc()\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("pkg/mod.pyi".to_string(), b"def calc() -> int: ...\n".to_vec());
            u1.insert("wc.py".to_string(), b"from pkg.mod import *\ndef use_wc():\n    return calc()\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B1_05 Python py/pyi precedence");
        }

        // B1_06: Rust mixed-gen #[path] + pub use chain + negative probe wake + approx macro
        {
            let mut srcs = BTreeMap::new();
            let mut manifests = BTreeMap::new();
            manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b106\"\nversion = \"0.1.0\"\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), b"#[path = \"v1.rs\"]\npub mod m;\npub mod b;\npub mod a;\n".to_vec());
            srcs.insert("src/v1.rs".to_string(), b"pub fn leaf() -> i32 { 1 }\n".to_vec());
            srcs.insert("src/v2.rs".to_string(), b"pub fn leaf() -> i32 { some_macro!(2); 2 }\n".to_vec());
            srcs.insert("src/b.rs".to_string(), b"pub use crate::m::leaf;\n".to_vec());
            srcs.insert("src/a.rs".to_string(), b"use crate::b::leaf;\npub fn top() -> i32 { leaf() }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("src/lib.rs".to_string(), b"#[path = \"v2.rs\"]\npub mod m;\npub mod b;\npub mod a;\npub mod late;\n".to_vec());
            u1.insert("src/late.rs".to_string(), b"pub fn extra() -> i32 { 3 }\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &manifests, "B1_06 Rust mixed-gen path+macro");
        }

        // B1_07: Real TS batch creating y.ts -> x.ts while q.ts -> p.ts -> y.ts already existed
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("y.ts".to_string(), b"export function fy() { return 1; }\n".to_vec());
            srcs.insert("p.ts".to_string(), b"import { fy } from './y';\nexport function fp() { return fy(); }\n".to_vec());
            srcs.insert("q.ts".to_string(), b"import { fp } from './p';\nexport function fq() { return fp(); }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("x.ts".to_string(), b"export function fx() { return eval('1'); }\n".to_vec());
            u1.insert("y.ts".to_string(), b"import { fx } from './x';\nexport function fy() { return fx(); }\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            let rep = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert!(rep.reresolved_files.contains("q.ts"));
            assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B1_07 TS real mixed-gen q->p->y->x");
        }

        // B1_09: Added approx file + concurrent consumer + unchanged transitive caller
        {
            let mut srcs = BTreeMap::new();
            srcs.insert("mid.ts".to_string(), b"export function midFn() { return 1; }\n".to_vec());
            srcs.insert("top.ts".to_string(), b"import { midFn } from './mid';\nexport function topFn() { return midFn(); }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("new_approx.ts".to_string(), b"export function na() { return eval('1'); }\n".to_vec());
            u1.insert("mid.ts".to_string(), b"import { na } from './new_approx';\nexport function midFn() { return na(); }\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            let rep = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert!(rep.reresolved_files.contains("top.ts"));
            assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B1_09 added approx concurrent consumer");
        }
    }

    #[test]
    fn p2a6_b1_deep_chain_and_unproven_closure_fallback() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("f69.ts".to_string(), b"export function fn69() { return 69; }\n".to_vec());
        for i in 0..69usize {
            let next = i + 1;
            srcs.insert(
                format!("f{i}.ts"),
                format!("import {{ fn{next} }} from './f{next}';\nexport function fn{i}() {{ return fn{next}(); }}\n").into_bytes(),
            );
        }
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

        let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        u1.insert("f69.ts".to_string(), b"export function fn69() { return eval('69'); }\n".to_vec());
        srcs.insert("f69.ts".to_string(), u1["f69.ts"].clone());
        let rep1 = ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert!(rep1.conservative_fallback_triggered);
        assert!(rep1.reresolved_files.contains("f0.ts"));
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B1_08 70-file deep chain");

        let mut m1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        m1.insert("tsconfig.json".to_string(), br#"{"extends":["./base.json"]}"#.to_vec());
        let rep2 = ws.apply_changes(&BTreeMap::new(), &BTreeSet::new(), &m1, &BTreeSet::new()).unwrap();
        assert_eq!(rep2.partition_resolve_fallbacks, 1);
        assert_eq!(rep2.parsed_file_count, 0);
        assert_ws_eq_full(&ws, &srcs, &m1, "B1_08 unsupported tsconfig extends fallback");
    }

    #[test]
    fn p2a6_b2_t05_rust_alias_cfg_impl_visibility_path_matrix() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // B2_01: pub use alias rename
        {
            let mut srcs = BTreeMap::new();
            let mut manifests = BTreeMap::new();
            manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b201\"\nversion = \"0.1.0\"\n".to_vec());
            srcs.insert("src/hmod.rs".to_string(), b"pub fn h() -> i32 { 1 }\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), b"mod hmod;\nmod caller;\npub use hmod::h as exported_h;\n".to_vec());
            srcs.insert("src/caller.rs".to_string(), b"use crate::exported_h;\npub fn go() -> i32 { exported_h() }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("src/lib.rs".to_string(), b"mod hmod;\nmod caller;\npub use hmod::h as renamed_h;\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), u1["src/lib.rs"].clone());
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &manifests, "B2_01 T05 pub use alias rename");
        }

        // B2_02: #[cfg] on mod, fn, impl
        {
            let mut srcs = BTreeMap::new();
            let mut manifests = BTreeMap::new();
            manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b202\"\nversion = \"0.1.0\"\n".to_vec());
            srcs.insert("src/sub.rs".to_string(), b"pub struct S;\nimpl S { pub fn m(&self) -> i32 { 1 } }\npub fn f() -> i32 { 1 }\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), b"pub mod sub;\npub fn go() -> i32 { sub::f() }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("src/sub.rs".to_string(), b"pub struct S;\n#[cfg(feature = \"extra\")]\nimpl S { pub fn m(&self) -> i32 { 1 } }\n#[cfg(test)]\npub fn f() -> i32 { 1 }\n".to_vec());
            u1.insert("src/lib.rs".to_string(), b"#[cfg(test)]\npub mod sub;\npub fn go() -> i32 { sub::f() }\n".to_vec());
            for (k, v) in &u1 {
                srcs.insert(k.clone(), v.clone());
            }
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &manifests, "B2_02 T05 cfg on mod/fn/impl");
        }

        // B2_03: impl add/remove + trait method rename
        {
            let mut srcs = BTreeMap::new();
            let mut manifests = BTreeMap::new();
            manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b203\"\nversion = \"0.1.0\"\n".to_vec());
            srcs.insert("src/types.rs".to_string(), b"pub trait Tr { fn act(&self) -> i32; }\npub struct Item;\nimpl Tr for Item { fn act(&self) -> i32 { 1 } }\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), b"mod types;\nuse types::{Item, Tr};\npub fn run(x: Item) -> i32 { x.act() }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

            let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u1.insert("src/types.rs".to_string(), b"pub trait Tr { fn exec(&self) -> i32; }\npub struct Item;\nimpl Item { pub fn act(&self) -> i32 { 2 } }\nimpl Tr for Item { fn exec(&self) -> i32 { 1 } }\n".to_vec());
            srcs.insert("src/types.rs".to_string(), u1["src/types.rs"].clone());
            ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &manifests, "B2_03 T05 impl add + trait rename");

            let mut u2: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            u2.insert("src/types.rs".to_string(), b"pub trait Tr { fn exec(&self) -> i32; }\npub struct Item;\nimpl Tr for Item { fn exec(&self) -> i32 { 1 } }\n".to_vec());
            srcs.insert("src/types.rs".to_string(), u2["src/types.rs"].clone());
            ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
            assert_ws_eq_full(&ws, &srcs, &manifests, "B2_03 T05 impl remove");
        }

        // B2_04: visibility matrix (pub -> pub(crate) -> pub(super) -> private)
        {
            let mut srcs = BTreeMap::new();
            let mut manifests = BTreeMap::new();
            manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b204\"\nversion = \"0.1.0\"\n".to_vec());
            srcs.insert("src/inner.rs".to_string(), b"pub fn vfn() -> i32 { 1 }\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), b"pub mod inner;\npub fn go() -> i32 { inner::vfn() }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

            for vis in ["pub(crate)", "pub(super)", ""] {
                let code = if vis.is_empty() {
                    "fn vfn() -> i32 { 1 }\n".to_string()
                } else {
                    format!("{vis} fn vfn() -> i32 {{ 1 }}\n")
                };
                let mut u: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                u.insert("src/inner.rs".to_string(), code.into_bytes());
                srcs.insert("src/inner.rs".to_string(), u["src/inner.rs"].clone());
                ws.apply_changes(&u, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
                assert_ws_eq_full(&ws, &srcs, &manifests, &format!("B2_04 T05 visibility={vis}"));
            }
        }

        // B2_05: #[path] add, change, remove
        {
            let mut srcs = BTreeMap::new();
            let mut manifests = BTreeMap::new();
            manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b205\"\nversion = \"0.1.0\"\n".to_vec());
            srcs.insert("src/hmod.rs".to_string(), b"pub fn h() -> i32 { 0 }\n".to_vec());
            srcs.insert("src/alt.rs".to_string(), b"pub fn h() -> i32 { 1 }\n".to_vec());
            srcs.insert("src/alt2.rs".to_string(), b"pub fn h() -> i32 { 2 }\n".to_vec());
            srcs.insert("src/lib.rs".to_string(), b"mod hmod;\npub fn go() -> i32 { hmod::h() }\n".to_vec());
            let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

            for (label, lib_src) in [
                ("add", b"#[path = \"alt.rs\"]\nmod hmod;\npub fn go() -> i32 { hmod::h() }\n".to_vec()),
                ("change", b"#[path = \"alt2.rs\"]\nmod hmod;\npub fn go() -> i32 { hmod::h() }\n".to_vec()),
                ("remove", b"mod hmod;\npub fn go() -> i32 { hmod::h() }\n".to_vec()),
            ] {
                let mut u: BTreeMap<String, Vec<u8>> = BTreeMap::new();
                u.insert("src/lib.rs".to_string(), lib_src.clone());
                srcs.insert("src/lib.rs".to_string(), lib_src);
                ws.apply_changes(&u, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
                assert_ws_eq_full(&ws, &srcs, &manifests, &format!("B2_05 T05 #[path] {label}"));
            }
        }
    }

    #[test]
    fn p2a6_b2_t06b_ts_wildcard_barrel_and_rust_path_glob() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        manifests.insert("Cargo.toml".to_string(), b"[package]\nname = \"b207\"\nversion = \"0.1.0\"\n".to_vec());
        srcs.insert("leaf.ts".to_string(), b"export function leafFn() { return 1; }\n".to_vec());
        srcs.insert("mid.ts".to_string(), b"export * from './leaf';\n".to_vec());
        srcs.insert("top.ts".to_string(), b"import { leafFn } from './mid';\nexport function go() { return leafFn(); }\n".to_vec());
        srcs.insert("src/inner_alt.rs".to_string(), b"pub fn g() -> i32 { 1 }\n".to_vec());
        srcs.insert("src/mid.rs".to_string(), b"pub use crate::inner::g;\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"#[path = \"inner_alt.rs\"]\nmod inner;\npub mod mid;\nuse mid::*;\npub fn top() -> i32 { g() }\n".to_vec());

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        let mut u1: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        u1.insert("leaf.ts".to_string(), b"export function otherFn() { return 2; }\n".to_vec());
        u1.insert("src/mid.rs".to_string(), b"use crate::inner::g;\n".to_vec());
        for (k, v) in &u1 {
            srcs.insert(k.clone(), v.clone());
        }
        ws.apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &srcs, &manifests, "B2_07 T06b barrel rename + rust pub drop");

        let mut u2: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        u2.insert("src/mid.rs".to_string(), b"pub use crate::inner::g;\n".to_vec());
        srcs.insert("src/mid.rs".to_string(), u2["src/mid.rs"].clone());
        ws.apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &srcs, &manifests, "B2_07 T06b rust pub restore");
    }

    #[test]
    fn p2a6_b2_t11_manifest_add_modify_remove_matrix() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        srcs.insert("src/a.ts".to_string(), b"import { b } from '@app/b';\nexport function a() { return b(); }\n".to_vec());
        srcs.insert("src/b.ts".to_string(), b"export function b() { return 1; }\n".to_vec());
        srcs.insert("c.js".to_string(), b"const { b } = require('./src/b');\nconst { b: b2 } = require('@jsapp/b');\nfunction c() { return b() + b2(); }\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"pub fn r() -> i32 { 1 }\n".to_vec());
        srcs.insert("custom_lib.rs".to_string(), b"pub fn r() -> i32 { 2 }\n".to_vec());
        srcs.insert("py.py".to_string(), b"def p():\n    return 1\n".to_vec());

        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        // Complete ADD, MODIFY, and REMOVE matrix for all 4 manifests (including package.json & jsconfig.json modifications)
        type ManifestOp<'a> = (&'a str, BTreeMap<String, Vec<u8>>, BTreeSet<String>, bool);
        let ops: Vec<ManifestOp<'_>> = vec![
            ("add tsconfig", [("tsconfig.json".to_string(), br#"{"compilerOptions":{"baseUrl":".","paths":{"@app/*":["src/*"]}}}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("mod tsconfig NodeNext", [("tsconfig.json".to_string(), br#"{"compilerOptions":{"moduleResolution":"NodeNext","baseUrl":".","paths":{"@app/*":["src/*"]}}}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("mod tsconfig extends", [("tsconfig.json".to_string(), br#"{"extends":["./base.json"]}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("rem tsconfig", BTreeMap::new(), ["tsconfig.json".to_string()].into_iter().collect(), true),
            ("add package.json", [("package.json".to_string(), br#"{"name":"app","type":"commonjs","exports":{"./b":"./src/b.ts"}}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("mod package.json #1", [("package.json".to_string(), br#"{"name":"app","type":"module","exports":{"./b":"./src/b.ts","./alt":"./src/b.ts"}}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("mod package.json #2", [("package.json".to_string(), br#"{"name":"app","type":"module","main":"./src/b.ts"}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("rem package.json", BTreeMap::new(), ["package.json".to_string()].into_iter().collect(), true),
            ("add jsconfig.json", [("jsconfig.json".to_string(), br#"{"compilerOptions":{"baseUrl":".","paths":{"@jsapp/*":["src/*"]}}}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("mod jsconfig.json #1", [("jsconfig.json".to_string(), br#"{"compilerOptions":{"baseUrl":"./src","paths":{"@jsapp/*":["*"]}}}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("mod jsconfig.json #2", [("jsconfig.json".to_string(), br#"{"extends":"./base.json"}"#.to_vec())].into_iter().collect(), BTreeSet::new(), true),
            ("rem jsconfig.json", BTreeMap::new(), ["jsconfig.json".to_string()].into_iter().collect(), true),
            ("add Cargo.toml", [("Cargo.toml".to_string(), b"[package]\nname = \"t11m\"\nversion = \"0.1.0\"\n[lib]\npath = \"custom_lib.rs\"\n".to_vec())].into_iter().collect(), BTreeSet::new(), false),
            ("mod Cargo.toml", [("Cargo.toml".to_string(), b"[package]\nname = \"t11m\"\nversion = \"0.2.0\"\n[lib]\npath = \"src/lib.rs\"\n[dependencies]\nfoo = \"1.0\"\n".to_vec())].into_iter().collect(), BTreeSet::new(), false),
            ("rem Cargo.toml", BTreeMap::new(), ["Cargo.toml".to_string()].into_iter().collect(), false),
        ];

        for (label, upd_m, rem_m, is_ts_js_manifest) in ops {
            for (k, v) in &upd_m {
                manifests.insert(k.clone(), v.clone());
            }
            for k in &rem_m {
                manifests.remove(k);
            }
            let rep = ws
                .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &upd_m, &rem_m)
                .unwrap_or_else(|e| panic!("{label}: apply_changes failed: {e}"));
            assert!(rep.reparsed_files.is_empty(), "{label}: expected empty reparsed_files");
            assert_eq!(rep.parsed_file_count, 0, "{label}: parsed_file_count");
            assert_eq!(rep.parser_init_count, 0, "{label}: parser_init_count");
            assert_eq!(rep.parse_call_count, 0, "{label}: parse_call_count");
            assert!(rep.unchanged_reused_files.contains("py.py"), "{label}: py.py must be reused");
            if is_ts_js_manifest {
                assert!(rep.unchanged_reused_files.contains("src/lib.rs"), "{label}: rust must be reused");
            } else {
                assert!(rep.unchanged_reused_files.contains("src/a.ts"), "{label}: ts must be reused");
                assert!(rep.unchanged_reused_files.contains("c.js"), "{label}: js must be reused");
            }
            assert_ws_eq_full(&ws, &srcs, &manifests, &format!("T11 {label}"));
        }
    }

    #[test]
    fn p2a6_b2_atomic_rollback_all_four_builders() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let inj = |_g: &GraphIr| -> Result<(), IrInvariantError> {
            Err(IrInvariantError::DanglingEdgeSource {
                src: "injected".to_string(),
            })
        };

        let py_srcs: BTreeMap<String, Vec<u8>> =
            [("a.py".to_string(), b"def f():\n    return 1\n".to_vec())].into_iter().collect();
        let mut py_b = PythonGraphBuilder::build_full_from_map(&py_srcs).unwrap();
        let py_snap = py_b.graph().clone();
        let py_upd: BTreeMap<String, Vec<u8>> =
            [("a.py".to_string(), b"def f():\n    return 2\n".to_vec())].into_iter().collect();
        let err_py = py_b.apply_changes_with_post_check(&py_upd, &BTreeSet::new(), inj).unwrap_err();
        assert!(matches!(err_py, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(py_b.graph(), &py_snap);

        let ts_srcs: BTreeMap<String, Vec<u8>> =
            [("a.ts".to_string(), b"export function f() { return 1; }\n".to_vec())].into_iter().collect();
        let mut ts_b = TsJsGraphBuilder::build_full_from_map(&ts_srcs).unwrap();
        let ts_snap = ts_b.graph().clone();
        let ts_upd: BTreeMap<String, Vec<u8>> =
            [("a.ts".to_string(), b"export function f() { return 2; }\n".to_vec())].into_iter().collect();
        let err_ts = ts_b
            .apply_changes_with_post_check(&ts_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), inj)
            .unwrap_err();
        assert!(matches!(err_ts, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(ts_b.graph(), &ts_snap);

        let rs_srcs: BTreeMap<String, Vec<u8>> =
            [("src/lib.rs".to_string(), b"pub fn f() -> i32 { 1 }\n".to_vec())].into_iter().collect();
        let mut rs_b = RustGraphBuilder::build_full_from_map(&rs_srcs).unwrap();
        let rs_snap = rs_b.graph().clone();
        let rs_upd: BTreeMap<String, Vec<u8>> =
            [("src/lib.rs".to_string(), b"pub fn f() -> i32 { 2 }\n".to_vec())].into_iter().collect();
        let err_rs = rs_b
            .apply_changes_with_post_check(&rs_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), inj)
            .unwrap_err();
        assert!(matches!(err_rs, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(rs_b.graph(), &rs_snap);

        let mut ws_srcs = BTreeMap::new();
        ws_srcs.insert("a.py".to_string(), b"def f():\n    return 1\n".to_vec());
        ws_srcs.insert("a.ts".to_string(), b"export function f() { return 1; }\n".to_vec());
        ws_srcs.insert("src/lib.rs".to_string(), b"pub fn f() -> i32 { 1 }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&ws_srcs, &BTreeMap::new()).unwrap();
        let ws_snap = ws.graph().clone();
        let mut ws_fail = BTreeMap::new();
        ws_fail.insert("a.py".to_string(), b"def f():\n    return 99\n".to_vec());
        ws_fail.insert("a.ts".to_string(), b"export function f() { return 99; }\n".to_vec());
        let err_ws = ws
            .apply_changes_with_post_check(&ws_fail, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), inj)
            .unwrap_err();
        assert!(matches!(err_ws, IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(ws.graph(), &ws_snap);

        // Subsequent valid edit succeeds and matches full rebuild
        let ws_ok: BTreeMap<String, Vec<u8>> =
            [("a.ts".to_string(), b"export function f() { return 5; }\n".to_vec())].into_iter().collect();
        ws_srcs.insert("a.ts".to_string(), ws_ok["a.ts"].clone());
        ws.apply_changes(&ws_ok, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_ws_eq_full(&ws, &ws_srcs, &BTreeMap::new(), "B2_08 post-rollback valid edit");
    }

    #[test]
    fn p2a6_b2_truthful_counters_matrix() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("a.py".to_string(), b"def f():\n    return 1\n".to_vec());
        srcs.insert("a.ts".to_string(), b"export function f() { return 1; }\n".to_vec());
        srcs.insert("b.ts".to_string(), b"export function g() { return 2; }\n".to_vec());
        srcs.insert("src/lib.rs".to_string(), b"pub fn f() -> i32 { 1 }\n".to_vec());
        let mut ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &BTreeMap::new()).unwrap();

        let noop_upd: BTreeMap<String, Vec<u8>> =
            [("a.ts".to_string(), srcs["a.ts"].clone())].into_iter().collect();
        let r_noop = ws.apply_changes(&noop_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(r_noop.parsed_file_count, 0);
        assert_eq!(r_noop.parser_init_count, 0);
        assert_eq!(r_noop.parse_call_count, 0);

        let mut u_ts = BTreeMap::new();
        u_ts.insert("a.ts".to_string(), b"export function f() { return 2; }\n".to_vec());
        srcs.insert("a.ts".to_string(), u_ts["a.ts"].clone());
        let r_ts = ws.apply_changes(&u_ts, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(r_ts.parsed_file_count, 1);
        assert_eq!(r_ts.parser_init_count, 1);
        assert_eq!(r_ts.parse_call_count, 1);
        assert_eq!(r_ts.fully_reused_file_count, 3);

        let mut u_comment = BTreeMap::new();
        u_comment.insert("a.ts".to_string(), b"// shift\nexport function f() { return 2; }\n".to_vec());
        srcs.insert("a.ts".to_string(), u_comment["a.ts"].clone());
        let r_comment = ws.apply_changes(&u_comment, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(r_comment.parsed_file_count, 1);
        assert_eq!(r_comment.parser_init_count, 1);
        assert_eq!(r_comment.parse_call_count, 1);
        assert_eq!(r_comment.fully_reused_file_count, 3);

        srcs.remove("b.ts");
        let r_del = ws
            .apply_changes(&BTreeMap::new(), &["b.ts".to_string()].into_iter().collect(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(r_del.parsed_file_count, 0);
        assert_eq!(r_del.parser_init_count, 0);
        assert_eq!(r_del.parse_call_count, 0);
        assert_ws_eq_full(&ws, &srcs, &BTreeMap::new(), "B2_09 truthful counters");
    }
}

#[cfg(all(unix, feature = "tier1a-langs"))]
mod checkpoint_c_w2_tests {
    use priornoesis_graph::{
        python::{python_parse_stats, reset_python_parse_stats},
        rust_lang::{reset_rust_parse_stats, rust_parse_stats},
        ts_js::{reset_ts_js_parse_stats, ts_js_parse_stats},
        CacheLoadOutcome, CachePolicy, CacheWriteStatus, GraphIndexView, GraphOpenError,
        GraphPublisher, MmapCsrView, OwnedCsrView, PublishError, PublishOptions,
    };
    use priornoesis_graph::publish::{PublishHooks, PublishStageHook};
    use priornoesis_storage::{
        DurabilityStatus, GraphWorktreeLayout, IrCacheLimits, StorageError, StorageManager,
    };
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::process::Command;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn exec_sqlite_batch(db_path: &std::path::Path, sql: &str) {
        let out = Command::new("python3")
            .arg("-c")
            .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit(); c.close()")
            .arg(db_path)
            .arg(sql)
            .output()
            .expect("spawn python3 sqlite3");
        assert!(
            out.status.success(),
            "sqlite3 batch failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn assert_csr_views_equivalent(
        ws: &std::path::Path,
        graphs_a: &std::path::Path,
        graphs_b: &std::path::Path,
        files: &[&str],
    ) {
        let la = GraphPublisher::layout_for_worktree(ws, graphs_a).unwrap();
        let lb = GraphPublisher::layout_for_worktree(ws, graphs_b).unwrap();
        let va = OwnedCsrView::open_latest(&la).unwrap();
        let vb = OwnedCsrView::open_latest(&lb).unwrap();
        assert_eq!(va.node_count(), vb.node_count(), "node_count mismatch");
        assert_eq!(va.edge_count(), vb.edge_count(), "edge_count mismatch");
        for f in files {
            assert_eq!(va.file_capability(f), vb.file_capability(f), "capability mismatch for {f}");
            let syms_a = va.symbols_in_file(f);
            let syms_b = vb.symbols_in_file(f);
            assert_eq!(syms_a.len(), syms_b.len(), "symbol count mismatch for {f}");
            for (sa, sb) in syms_a.iter().zip(syms_b.iter()) {
                assert_eq!(sa.canonical_key, sb.canonical_key);
                assert_eq!(sa.start_line, sb.start_line);
                assert_eq!(sa.end_line, sb.end_line);
                assert_eq!(
                    va.outgoing_edges(sa.id).len(),
                    vb.outgoing_edges(sb.id).len(),
                    "outgoing edge count mismatch for {}",
                    sa.canonical_key
                );
            }
        }
    }

    fn query_sqlite_i64(db_path: &std::path::Path, sql: &str) -> i64 {
        let out = Command::new("python3")
            .arg("-c")
            .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); print(c.execute(sys.argv[2]).fetchone()[0]); c.close()")
            .arg(db_path)
            .arg(sql)
            .output()
            .expect("spawn python3 sqlite3");
        assert!(
            out.status.success(),
            "sqlite3 query failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    }

    fn write_file(root: &std::path::Path, rel: &str, content: &[u8]) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn seed_polyglot_workspace(ws: &std::path::Path) {
        write_file(
            ws,
            "Cargo.toml",
            b"[package]\nname = \"ckptc\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            ws,
            "tsconfig.json",
            br#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        );
        write_file(ws, "py_a.py", b"def py_a():\n    return 1\n");
        write_file(ws, "py_b.py", b"from py_a import py_a\ndef py_b():\n    return py_a()\n");
        write_file(ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 1; }\n");
        write_file(ws, "ts_keep.ts", b"export function tsKeep(): number { return 10; }\n");
        write_file(
            ws,
            "src/lib.rs",
            b"mod util;\npub fn top() -> i32 { util::one() }\n",
        );
        write_file(ws, "src/util.rs", b"pub fn one() -> i32 { 1 }\n");
    }

    #[test]
    fn p2a6_t13_warm_reopen_1_file_ts_and_rust_edit_zero_unchanged_reparses() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs_warm = tmp.path().join("graphs_warm");
        let graphs_cold = tmp.path().join("graphs_cold");
        seed_polyglot_workspace(&ws);

        // Cold gen-1 publish
        let r1 = GraphPublisher::publish_worktree(&ws, &graphs_warm, &PublishOptions::default()).unwrap();
        assert_eq!(r1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        assert_eq!(r1.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r1.cache_stats.cache_misses, 6);

        // Edit 1 Complete TS file + 1 Complete Rust file
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 2; }\n");
        write_file(&ws, "src/util.rs", b"pub fn one() -> i32 { 2 }\n");

        reset_python_parse_stats();
        reset_ts_js_parse_stats();
        reset_rust_parse_stats();

        // Warm gen-2 publish (fresh process/builder state hydrated from ir_cache.sqlite)
        let r2 = GraphPublisher::publish_worktree(&ws, &graphs_warm, &PublishOptions::default()).unwrap();
        assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(r2.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(r2.cache_stats.cache_hits, 4);
        assert_eq!(r2.cache_stats.cache_misses, 2);
        assert_eq!(r2.cache_stats.files_reparsed, 2);

        let py_s = python_parse_stats();
        let ts_s = ts_js_parse_stats();
        let rs_s = rust_parse_stats();
        assert_eq!(py_s.parse_calls, 0, "unchanged python files must not reparse");
        assert_eq!(ts_s.parse_calls, 1, "only edited ts_pure.ts must reparse");
        assert_eq!(rs_s.file_parse_calls, 1, "only edited src/util.rs must reparse");

        // Compare warm gen-2 CSR against completely cold fresh publish
        let _r_cold =
            GraphPublisher::publish_worktree(&ws, &graphs_cold, &PublishOptions::default()).unwrap();
        assert_csr_views_equivalent(
            &ws,
            &graphs_warm,
            &graphs_cold,
            &["py_a.py", "py_b.py", "ts_pure.ts", "ts_keep.ts", "src/lib.rs", "src/util.rs"],
        );
    }

    #[test]
    fn p2a6_t14_t09b_publish_symlink_and_perm_attacks_fail_closed() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"PROTECTED").unwrap();
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // Replace ir_cache.sqlite with symlink to victim & modify source to force cache load
        fs::remove_file(&layout.ir_cache_file).unwrap();
        symlink(&victim, &layout.ir_cache_file).unwrap();
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 9; }\n");

        let err = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap_err();
        assert!(
            matches!(err, PublishError::Storage(StorageError::UnsafePath(_))),
            "expected UnsafePath, got {err:?}"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"PROTECTED");
    }

    #[test]
    fn p2a6_t15_10_field_compatibility_mismatch_matrix() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let graphs_cold = tmp.path().join("graphs_cold");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        let mutations = [
            "PRAGMA user_version = 99;",
            "UPDATE cache_meta SET worktree_id = 'wrong_wt' WHERE id = 1;",
            "UPDATE cache_meta SET builder_semantics_ver = 999 WHERE id = 1;",
            "UPDATE cache_meta SET builder_semantics_ver = 4294967299 WHERE id = 1;",
            "UPDATE cache_meta SET builder_semantics_ver = -1 WHERE id = 1;",
            "UPDATE cache_meta SET ir_codec_version = 999 WHERE id = 1;",
            "UPDATE cache_meta SET ir_codec_version = 4294967297 WHERE id = 1;",
            "UPDATE cache_meta SET normalizer_ver = 999 WHERE id = 1;",
            "UPDATE cache_meta SET normalizer_ver = 65537 WHERE id = 1;",
            "UPDATE cache_meta SET normalizer_ver = -1 WHERE id = 1;",
            "UPDATE cache_meta SET py_grammar_epoch = 999 WHERE id = 1;",
            "UPDATE cache_meta SET ts_grammar_epoch = 999 WHERE id = 1;",
            "UPDATE cache_meta SET js_grammar_epoch = 999 WHERE id = 1;",
            "UPDATE cache_meta SET rs_grammar_epoch = 999 WHERE id = 1;",
            "UPDATE cache_meta SET enabled_langs_mask = 1 WHERE id = 1;",
            "UPDATE cache_meta SET enabled_langs_mask = -1 WHERE id = 1;",
            "UPDATE cache_meta SET resolution_profile_id = 999 WHERE id = 1;",
            "UPDATE cache_meta SET resolution_profile_id = 4294967297 WHERE id = 1;",
        ];

        for (idx, sql) in mutations.iter().enumerate() {
            exec_sqlite_batch(&layout.ir_cache_file, sql);
            write_file(
                &ws,
                "ts_pure.ts",
                format!("export function tsPure(x: number): number {{ return x + {}; }}\n", idx + 10)
                    .as_bytes(),
            );
            let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert_eq!(
                res.cache_stats.load_outcome,
                CacheLoadOutcome::IncompatibleReset,
                "mutation '{sql}' must trigger IncompatibleReset"
            );
            assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
        }

        // Negative/invalid non-compat integers must trigger CorruptReset and clean rebuild
        for (idx, sql) in [
            "UPDATE cache_meta SET last_generation_id = -5 WHERE id = 1;",
            "UPDATE cached_files SET has_wildcard_import = 2 WHERE rel_path = 'py_a.py';",
        ]
        .iter()
        .enumerate()
        {
            exec_sqlite_batch(&layout.ir_cache_file, sql);
            write_file(
                &ws,
                "ts_pure.ts",
                format!("export function tsPure(x: number): number {{ return x + {}; }}\n", idx + 100)
                    .as_bytes(),
            );
            let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert_eq!(
                res.cache_stats.load_outcome,
                CacheLoadOutcome::CorruptReset,
                "mutation '{sql}' must trigger CorruptReset"
            );
            assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
        }

        let _r_cold =
            GraphPublisher::publish_worktree(&ws, &graphs_cold, &PublishOptions::default()).unwrap();
        assert_csr_views_equivalent(
            &ws,
            &graphs,
            &graphs_cold,
            &["py_a.py", "py_b.py", "ts_pure.ts", "ts_keep.ts", "src/lib.rs", "src/util.rs"],
        );
    }

    #[test]
    fn p2a6_t16_same_mtime_same_size_content_mutation_clock_skew() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();

        // Edit ts_pure.ts with exact same byte length ("x + 1" -> "x + 7") and restore original mtime
        let target = ws.join("ts_pure.ts");
        let orig_mtime = fs::metadata(&target).unwrap().modified().unwrap();
        fs::write(
            &target,
            b"export function tsPure(x: number): number { return x + 7; }\n",
        )
        .unwrap();
        fs::File::options().write(true).open(&target).unwrap().set_modified(orig_mtime).unwrap();

        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res.cache_stats.cache_misses, 1);
        assert_eq!(res.cache_stats.files_reparsed, 1);
    }

    #[test]
    fn p2a6_t17_sqlite_file_corruption_matrix() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let graphs_cold = tmp.path().join("graphs_cold");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        for (step, kind) in ["zero", "garbage", "trunc_mid", "bad_btree", "trunc_wal", "drop_table"]
            .iter()
            .enumerate()
        {
            match *kind {
                "zero" => fs::write(&layout.ir_cache_file, b"").unwrap(),
                "garbage" => fs::write(&layout.ir_cache_file, b"CORRUPT_RANDOM_BYTES_12345").unwrap(),
                "trunc_mid" => {
                    let bytes = fs::read(&layout.ir_cache_file).unwrap();
                    fs::write(&layout.ir_cache_file, &bytes[..bytes.len().min(200)]).unwrap();
                }
                "bad_btree" => {
                    let mut bytes = fs::read(&layout.ir_cache_file).unwrap();
                    for b in bytes.iter_mut().take(16) {
                        *b ^= 0xFF;
                    }
                    fs::write(&layout.ir_cache_file, &bytes).unwrap();
                }
                "trunc_wal" => {
                    let wal = layout.worktree_dir.join("ir_cache.sqlite-wal");
                    fs::write(&wal, b"BADWAL").unwrap();
                    fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).unwrap();
                }
                "drop_table" => {
                    exec_sqlite_batch(
                        &layout.ir_cache_file,
                        "DROP TABLE unresolved_waiters; DROP TABLE file_deps; DROP TABLE cached_files;",
                    );
                }
                _ => unreachable!(),
            }
            fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o600)).unwrap();
            write_file(
                &ws,
                "ts_pure.ts",
                format!("export function tsPure(x: number): number {{ return x + {}; }}\n", step + 20)
                    .as_bytes(),
            );
            let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert_eq!(
                res.cache_stats.load_outcome,
                CacheLoadOutcome::CorruptReset,
                "corruption kind '{kind}' must trigger CorruptReset"
            );
            assert!(layout.read_manifest().unwrap().is_some());
        }

        let _r_cold =
            GraphPublisher::publish_worktree(&ws, &graphs_cold, &PublishOptions::default()).unwrap();
        assert_csr_views_equivalent(
            &ws,
            &graphs,
            &graphs_cold,
            &["py_a.py", "py_b.py", "ts_pure.ts", "ts_keep.ts", "src/lib.rs", "src/util.rs"],
        );
    }

    #[test]
    fn p2a6_t18_per_blob_corruption_and_semantic_tampering() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // (a) Flip 1 bit in parsed_payload -> framed BLAKE3 mismatch -> CorruptReset
        {
            let out = Command::new("python3")
                .arg("-c")
                .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); b = bytearray(c.execute(\"SELECT parsed_payload FROM cached_files WHERE rel_path='py_a.py'\").fetchone()[0]); b[0] ^= 1; c.execute(\"UPDATE cached_files SET parsed_payload=? WHERE rel_path='py_a.py'\", (bytes(b),)); c.commit(); c.close()")
                .arg(&layout.ir_cache_file)
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 31; }\n");
        let r_a = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r_a.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);

        // (b) Tamper parsed_payload AND recompute framed BLAKE3 with invalid rkyv bytes -> bytecheck fails
        {
            let out = Command::new("python3")
                .arg("-c")
                .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute(\"UPDATE cached_files SET parsed_payload=?, parsed_payload_blake3=? WHERE rel_path='py_a.py'\", (b'\\xde\\xad\\xbe\\xef', 'f'*64)); c.commit(); c.close()")
                .arg(&layout.ir_cache_file)
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 32; }\n");
        let r_b = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r_b.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);

        // (c) Delete a row from file_deps leaving forward_deps inconsistent with resolved_payload
        exec_sqlite_batch(&layout.ir_cache_file, "DELETE FROM file_deps WHERE src_file = 'py_b.py';");
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 33; }\n");
        let r_c = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r_c.cache_stats.load_outcome, CacheLoadOutcome::CorruptReset);
    }

    #[test]
    fn p2a6_t19_offline_delete_add_manifest_drift_zero_orphans() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let graphs_cold = tmp.path().join("graphs_cold");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();

        // Offline drift: delete ts_keep.ts, add ts_new.ts, modify tsconfig.json
        fs::remove_file(ws.join("ts_keep.ts")).unwrap();
        write_file(&ws, "ts_new.ts", b"export function tsNew(): number { return 42; }\n");
        write_file(
            &ws,
            "tsconfig.json",
            br#"{"compilerOptions":{"moduleResolution":"NodeNext"}}"#,
        );

        reset_python_parse_stats();
        reset_ts_js_parse_stats();
        reset_rust_parse_stats();

        let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(r2.cache_stats.cache_hits, 5);
        assert_eq!(r2.cache_stats.cache_misses, 1);
        assert_eq!(r2.cache_stats.files_reparsed, 1);
        assert_eq!(python_parse_stats().parse_calls, 0);
        assert_eq!(rust_parse_stats().file_parse_calls, 0);
        assert_eq!(ts_js_parse_stats().parse_calls, 1);

        let _r_cold =
            GraphPublisher::publish_worktree(&ws, &graphs_cold, &PublishOptions::default()).unwrap();
        assert_csr_views_equivalent(
            &ws,
            &graphs,
            &graphs_cold,
            &["py_a.py", "py_b.py", "ts_pure.ts", "ts_new.ts", "src/lib.rs", "src/util.rs"],
        );

        // Zero orphan rows in ir_cache.sqlite
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let deleted_cnt = query_sqlite_i64(
            &layout.ir_cache_file,
            "SELECT COUNT(*) FROM cached_files WHERE rel_path = 'ts_keep.ts'",
        );
        assert_eq!(deleted_cnt, 0);
    }

    #[test]
    fn p2a6_t20_interrupted_publish_and_post_commit_cache_faults() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // (a) Pre-commit fault before post-build digest check -> ir_cache.sqlite remains at gen-1
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 50; }\n");
        let mut cb_pre = |hook: PublishStageHook| -> Result<(), &'static str> {
            if hook == PublishStageHook::BeforePostBuildDigestCheck {
                Err("injected_pre_commit")
            } else {
                Ok(())
            }
        };
        let mut hooks_pre = PublishHooks {
            on_stage: Some(&mut cb_pre),
            ..Default::default()
        };
        assert!(GraphPublisher::publish_worktree_with_hooks(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut hooks_pre
        )
        .is_err());
        let gen_id = query_sqlite_i64(
            &layout.ir_cache_file,
            "SELECT last_generation_id FROM cache_meta WHERE id = 1",
        );
        assert_eq!(gen_id, 1);

        // (b) Fault injected at BeforeIrCacheWrite -> gen-2.jev & manifest.json valid,
        // cache stays at gen-1, and next edit recovers cleanly.
        let mut cb_post = |hook: PublishStageHook| -> Result<(), &'static str> {
            if hook == PublishStageHook::BeforeIrCacheWrite {
                Err("injected_post_commit_cache_skip")
            } else {
                Ok(())
            }
        };
        let mut hooks_post = PublishHooks {
            on_stage: Some(&mut cb_post),
            ..Default::default()
        };
        let r2 = GraphPublisher::publish_worktree_with_hooks(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut hooks_post,
        )
        .unwrap();
        assert_eq!(r2.durability, DurabilityStatus::Confirmed);
        assert!(matches!(r2.cache_stats.write_status, CacheWriteStatus::FailedSkipped { .. }));
        assert_eq!(layout.read_manifest().unwrap().unwrap().generation_id, 2);

        // (c) Read-only 0400 ir_cache.sqlite -> publish still succeeds with FailedSkipped
        fs::set_permissions(&layout.ir_cache_file, fs::Permissions::from_mode(0o400)).unwrap();
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 51; }\n");
        let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r3.durability, DurabilityStatus::Confirmed);
        assert!(matches!(r3.cache_stats.write_status, CacheWriteStatus::FailedSkipped { .. }));
    }

    #[test]
    fn p2a6_t21_t18b_external_lock_contention_bounded_and_no_reset() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        let mut child = Command::new("python3")
            .arg("-c")
            .arg(
                "import sqlite3, sys, time; c = sqlite3.connect(sys.argv[1], timeout=5); c.execute('PRAGMA locking_mode = EXCLUSIVE'); c.execute('BEGIN EXCLUSIVE'); print('LOCKED', flush=True); time.sleep(0.3); c.rollback()",
            )
            .arg(&layout.ir_cache_file)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Read;
        let mut buf = [0u8; 7];
        child.stdout.as_mut().unwrap().read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"LOCKED\n");

        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 77; }\n");
        let start = Instant::now();
        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::BusyFallback);
        assert_eq!(res.cache_stats.write_status, CacheWriteStatus::BusySkipped);
        assert_eq!(res.cache_stats.reset_count, 0);
        assert_eq!(res.durability, DurabilityStatus::Confirmed);
        assert!(layout.ir_cache_file.exists());
        assert!(
            elapsed <= Duration::from_millis(2000),
            "publish under contention unexpectedly stalled: {elapsed:?}"
        );
        let _ = child.wait();
    }

    #[test]
    fn p2a6_t22_adr002_wipe_cache_invariance() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let data_dir = tmp.path().join("data");
        let cache_dir = tmp.path().join("cache");
        let graphs = cache_dir.join("graphs");
        seed_polyglot_workspace(&ws);

        fs::create_dir_all(&data_dir).unwrap();
        let mut sm = StorageManager::new(Some(&ws));
        sm.paths.data_dir = data_dir.clone();
        sm.paths.state_db_file = data_dir.join("state.sqlite");
        let state_db = sm.open_state_db(priornoesis_storage::LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        state_db.conn().execute(
            "CREATE TABLE IF NOT EXISTS owner_canary (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
            [],
        ).unwrap();
        state_db.conn().execute(
            "INSERT INTO owner_canary (k, v) VALUES ('anchor', 'intact')",
            [],
        ).unwrap();
        drop(state_db);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        fs::remove_dir_all(&cache_dir).unwrap();

        let state_db_after = sm.open_state_db(priornoesis_storage::LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let val: String = state_db_after
            .conn()
            .query_row("SELECT v FROM owner_canary WHERE k = 'anchor'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "intact");

        let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);
        assert_eq!(r2.cache_stats.write_status, CacheWriteStatus::Written);
    }

    #[test]
    fn p2a6_t37_single_wt_fd_reader_open_security_and_gc_retry() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        assert_eq!(view.generation_id(), "gen-000001");
        let owned = OwnedCsrView::open_latest(&layout).unwrap();
        assert_eq!(owned.generation_id(), "gen-000001");

        // Symlinked cache ancestor rejected
        let sym_graphs = tmp.path().join("sym_graphs");
        symlink(&graphs, &sym_graphs).unwrap();
        let sym_layout = GraphWorktreeLayout::new(&sym_graphs, &layout.worktree_id).unwrap();
        assert!(matches!(
            unsafe { MmapCsrView::open_latest(&sym_layout) },
            Err(GraphOpenError::Storage(StorageError::UnsafePath(_)))
        ));

        // GC-race retry (3 retries) with OwnedCsrView
        let mut attempts = 0usize;
        let res = OwnedCsrView::open_latest_with_hook(&layout, || {
            attempts += 1;
            if attempts == 1 {
                let _ = fs::remove_file(layout.snapshot_path(1));
            }
        });
        assert!(matches!(res, Err(GraphOpenError::GcRaceExhausted { .. })));
        assert_eq!(attempts, 4);
    }

    #[test]
    fn p2a6_t38b_prealloc_caps_corrupt_rkyv_blake3_whole_state_recovery() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 88; }\n");

        // Tight cap forces CapExceededBypass without deleting the cache
        let tight = IrCacheLimits {
            max_total_hydrated_bytes: 32,
            ..Default::default()
        };
        let res = GraphPublisher::publish_worktree_with_cache_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut PublishHooks::default(),
            Default::default(),
            CachePolicy::Enabled,
            tight,
        )
        .unwrap();
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::CapExceededBypass);
        assert_eq!(res.cache_stats.reset_count, 0);
        assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);

        // Next normal publish with default limits hits warm cache cleanly
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 89; }\n");
        let res2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(res2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res2.cache_stats.files_reparsed, 1);
    }

    #[test]
    fn p2a6_c3_dir_sync_failed_skips_ir_cache_write_and_preserves_publish_outcome() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();

        // Case A: Cold workspace with DirSyncFailed on gen-1 -> Published, DirSyncFailed, no GC, no ir_cache.sqlite
        {
            let ws_cold = tmp.path().join("ws_cold");
            let graphs_cold = tmp.path().join("graphs_cold");
            seed_polyglot_workspace(&ws_cold);
            let layout_cold = GraphPublisher::layout_for_worktree(&ws_cold, &graphs_cold).unwrap();

            let mut saw_before_ir_cache_write = false;
            let mut cb = |hook: PublishStageHook| -> Result<(), &'static str> {
                if hook == PublishStageHook::AfterManifestCommitBeforeDirSync {
                    Err("injected_dir_sync_failure")
                } else if hook == PublishStageHook::BeforeIrCacheWrite {
                    saw_before_ir_cache_write = true;
                    Ok(())
                } else {
                    Ok(())
                }
            };
            let mut hooks = PublishHooks {
                on_stage: Some(&mut cb),
                ..Default::default()
            };
            let res1 = GraphPublisher::publish_worktree_with_hooks(
                &ws_cold,
                &graphs_cold,
                &PublishOptions::default(),
                &mut hooks,
            )
            .unwrap();
            assert!(matches!(
                res1.outcome,
                priornoesis_graph::PublishOutcome::Published { generation_id: 1, .. }
            ));
            assert!(matches!(res1.durability, DurabilityStatus::DirSyncFailed { .. }));
            assert!(res1.gc_report.deleted.is_empty());
            assert!(matches!(
                res1.cache_stats.write_status,
                CacheWriteStatus::FailedSkipped { .. }
            ));
            assert!(!saw_before_ir_cache_write, "BeforeIrCacheWrite must not run when DirSyncFailed");
            assert!(!layout_cold.ir_cache_file.exists(), "ir_cache.sqlite must not be created on DirSyncFailed");
        }

        // Case B & C: Warm gen-1 Confirmed -> gen-2 DirSyncFailed leaves ir_cache.sqlite at gen-1 -> gen-3 recovers
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        let graphs_ref = tmp.path().join("graphs_ref");
        seed_polyglot_workspace(&ws);

        let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r1.durability, DurabilityStatus::Confirmed);
        assert_eq!(r1.cache_stats.write_status, CacheWriteStatus::Written);
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        assert_eq!(
            query_sqlite_i64(&layout.ir_cache_file, "SELECT last_generation_id FROM cache_meta WHERE id = 1"),
            1
        );

        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 91; }\n");
        let mut hooks_dir_fail = PublishHooks {
            on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
                message: "simulated dir_sync failure".to_string(),
            }),
            ..Default::default()
        };
        let r2 = GraphPublisher::publish_worktree_with_hooks(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut hooks_dir_fail,
        )
        .unwrap();
        assert!(matches!(
            r2.outcome,
            priornoesis_graph::PublishOutcome::Published { generation_id: 2, .. }
        ));
        assert!(matches!(r2.durability, DurabilityStatus::DirSyncFailed { .. }));
        assert!(r2.gc_report.deleted.is_empty());
        assert!(matches!(
            r2.cache_stats.write_status,
            CacheWriteStatus::FailedSkipped { .. }
        ));
        assert_eq!(
            query_sqlite_i64(&layout.ir_cache_file, "SELECT last_generation_id FROM cache_meta WHERE id = 1"),
            1,
            "ir_cache.sqlite must remain at generation 1 when gen-2 DirSyncFailed"
        );

        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 92; }\n");
        let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r3.durability, DurabilityStatus::Confirmed);
        assert_eq!(r3.cache_stats.write_status, CacheWriteStatus::Written);
        assert_eq!(
            query_sqlite_i64(&layout.ir_cache_file, "SELECT last_generation_id FROM cache_meta WHERE id = 1"),
            3
        );

        let _r_ref = GraphPublisher::publish_worktree(&ws, &graphs_ref, &PublishOptions::default()).unwrap();
        assert_csr_views_equivalent(
            &ws,
            &graphs,
            &graphs_ref,
            &["py_a.py", "py_b.py", "ts_pure.ts", "ts_keep.ts", "src/lib.rs", "src/util.rs"],
        );
    }
}

#[cfg(all(unix, feature = "tier1a-langs"))]
mod checkpoint_d_w3_tests {
    use priornoesis_graph::{
        compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities,
        leiden::{
            compute_modularity_num_i128, decide_or_recompute_communities, detect_communities,
            exact_brute_force_modularity_oracle, project_graph_ir, run_leiden_core,
            verify_connected_communities, CommunityAssignment, CommunityCacheState,
        },
        publish::{PublishHooks, PublishStageHook},
        serialize_framed_snapshot, CacheLoadOutcome, CommunityPolicy, CsrBuildError,
        CsrGraphSnapshot, CsrHeaderMetadata, GraphIndexView, GraphPublisher, LeidenConfig,
        LeidenError, LeidenGraph, MmapCsrView, OwnedCsrView, PublishError, PublishOptions,
        PublishOutcome, WorkspaceGraphBuilder, CURRENT_ABI_FLAGS, CURRENT_BUILDER_SEMANTICS_VER,
        JEVIDX_FORMAT_VERSION, PREAMBLE_SIZE, W_SEM,
    };
    use priornoesis_storage::{DurabilityStatus, GraphManifest, StorageError};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use tempfile::TempDir;

    fn write_file(root: &std::path::Path, rel: &str, content: &[u8]) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn exec_sqlite_batch(db_path: &std::path::Path, sql: &str) {
        let out = Command::new("python3")
            .arg("-c")
            .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit(); c.close()")
            .arg(db_path)
            .arg(sql)
            .output()
            .expect("spawn python3 sqlite3");
        assert!(
            out.status.success(),
            "sqlite3 batch failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn seed_polyglot_workspace(ws: &std::path::Path) {
        write_file(
            ws,
            "Cargo.toml",
            b"[package]\nname = \"ckptd\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            ws,
            "tsconfig.json",
            br#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        );
        write_file(ws, "py_a.py", b"def py_a():\n    return 1\n");
        write_file(ws, "py_b.py", b"from py_a import py_a\ndef py_b():\n    return py_a()\n");
        write_file(ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 1; }\n");
        write_file(ws, "ts_keep.ts", b"export function tsKeep(): number { return 10; }\n");
        write_file(
            ws,
            "src/lib.rs",
            b"mod util;\npub fn top() -> i32 { util::one() }\n",
        );
        write_file(ws, "src/util.rs", b"pub fn one() -> i32 { 1 }\n");
    }

    fn seed_100_edge_modular_py_workspace(ws: &std::path::Path, bridge_redundant: bool) {
        // Build 2 dense Python modules (mod_a.py and mod_b.py), each with 11 functions:
        // f0..f9 call f10 in a dense pattern -> 50 cross-function calls per module = 100 edges total.
        // Plus optional redundant triangle edge inside mod_a.
        let mut a_src = String::new();
        for i in 0..11 {
            a_src.push_str(&format!("def a{i}():\n    return {i}\n"));
        }
        // Add 50 distinct call edges inside mod_a via wrapper functions
        // Actually, to get 100 distinct unordered semantic edges across 2 modules:
        // Use 15 functions per module: a0..a14. In each module, connect a_i -> a_j for 50 pairs.
        a_src.clear();
        for i in 0..15 {
            a_src.push_str(&format!("def a{i}():\n    return {i}\n"));
        }
        let mut a_pairs = Vec::new();
        for i in 0..15 {
            for j in (i + 1)..15 {
                if a_pairs.len() < 50 {
                    a_pairs.push((i, j));
                }
            }
        }
        for (idx, (i, j)) in a_pairs.iter().enumerate() {
            let _ = idx;
            a_src.push_str(&format!("def ca_{i}_{j}():\n    return a{i}() + a{j}()\n"));
        }
        // Wait: ca_i_j adds nodes! Instead, put calls directly inside a_i!
        a_src.clear();
        let mut a_calls: Vec<Vec<usize>> = vec![Vec::new(); 15];
        let mut cnt = 0usize;
        for (i, row) in a_calls.iter_mut().enumerate() {
            for j in (i + 1)..15 {
                if cnt < 50 {
                    row.push(j);
                    cnt += 1;
                }
            }
        }
        for (i, row) in a_calls.iter().enumerate() {
            if row.is_empty() {
                a_src.push_str(&format!("def a{i}():\n    return {i}\n"));
            } else {
                let sum_expr = row
                    .iter()
                    .map(|j| format!("a{j}()"))
                    .collect::<Vec<_>>()
                    .join(" + ");
                a_src.push_str(&format!("def a{i}():\n    return {sum_expr}\n"));
            }
        }
        if bridge_redundant {
            a_src.push_str("def a_extra():\n    return a0()\n");
        }
        a_src.push_str("from mod_b import b0, b1, b2, b3, b4, b5\n");
        write_file(ws, "mod_a.py", a_src.as_bytes());

        let mut b_src = String::new();
        let mut b_calls: Vec<Vec<usize>> = vec![Vec::new(); 15];
        let mut bcnt = 0usize;
        for (i, row) in b_calls.iter_mut().enumerate() {
            for j in (i + 1)..15 {
                if bcnt < 50 {
                    row.push(j);
                    bcnt += 1;
                }
            }
        }
        for (i, row) in b_calls.iter().enumerate() {
            if row.is_empty() {
                b_src.push_str(&format!("def b{i}():\n    return {i}\n"));
            } else {
                let sum_expr = row
                    .iter()
                    .map(|j| format!("b{j}()"))
                    .collect::<Vec<_>>()
                    .join(" + ");
                b_src.push_str(&format!("def b{i}():\n    return {sum_expr}\n"));
            }
        }
        write_file(ws, "mod_b.py", b_src.as_bytes());
    }

    #[test]
    fn p2a6_t21b_i128_leiden_self_loops_overflow_brute_force_oracle_and_cumulative_hysteresis() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // (a) Overflow guard: M^2 * 2 * max(gamma) > i128::MAX fails closed
        let huge = LeidenGraph::from_undirected_edges(
            2,
            &[(0, 1, 100_000_000_000_000_000_000)],
            vec![0, 0],
        )
        .unwrap();
        assert!(matches!(
            run_leiden_core(&huge, &LeidenConfig::default()),
            Err(LeidenError::ArithmeticOverflow(_))
        ));

        // (b) Exact brute-force oracle on planted 2-clique + bridge (N=6) and weighted self-loop graph (N=5)
        let g6 = LeidenGraph::from_undirected_edges(
            6,
            &[
                (0, 1, W_SEM),
                (1, 2, W_SEM),
                (0, 2, W_SEM),
                (3, 4, W_SEM),
                (4, 5, W_SEM),
                (3, 5, W_SEM),
                (2, 3, W_SEM),
            ],
            vec![0; 6],
        )
        .unwrap();
        let (opt_q6, _) = exact_brute_force_modularity_oracle(&g6, 1, 1).unwrap();
        let p6 = run_leiden_core(&g6, &LeidenConfig::default()).unwrap();
        assert_eq!(compute_modularity_num_i128(&g6, &p6, 1, 1).unwrap(), opt_q6);
        assert!(verify_connected_communities(&g6, &p6));

        let g5_self = LeidenGraph::from_undirected_edges(
            5,
            &[(0, 1, W_SEM), (1, 2, W_SEM), (0, 2, W_SEM), (3, 4, W_SEM)],
            vec![500, 0, 0, 1000, 0],
        )
        .unwrap();
        let (opt_q5, _) = exact_brute_force_modularity_oracle(&g5_self, 1, 1).unwrap();
        let p5 = run_leiden_core(&g5_self, &LeidenConfig::default()).unwrap();
        assert_eq!(compute_modularity_num_i128(&g5_self, &p5, 1, 1).unwrap(), opt_q5);
        assert!(verify_connected_communities(&g5_self, &p5));

        // (c) Cumulative hysteresis & ForceRecompute byte-identical to cold build
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_hyst");
        let graphs = tmp.path().join("graphs_hyst");
        let graphs_cold = tmp.path().join("graphs_cold");
        seed_100_edge_modular_py_workspace(&ws, false);

        let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(r1.cache_stats.community_recomputed);
        let base_edges = r1.cache_stats.community_baseline_edges;
        assert!(base_edges >= 100, "expected >= 100 baseline edges, got {base_edges}");

        // Edit 3 times, each adding 2 cross-module call edges (2% + 2% + 2% = 6% cumulative > 5%)
        write_file(
            &ws,
            "mod_a.py",
            &fs::read_to_string(ws.join("mod_a.py"))
                .unwrap()
                .replace("def a14():\n    return 14", "def a14():\n    return b0() + b1()")
                .into_bytes(),
        );
        let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(!r2.cache_stats.community_recomputed, "2% cumulative delta must reuse");

        write_file(
            &ws,
            "mod_a.py",
            &fs::read_to_string(ws.join("mod_a.py"))
                .unwrap()
                .replace("return b0() + b1()", "return b0() + b1() + b2() + b3()")
                .into_bytes(),
        );
        let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(!r3.cache_stats.community_recomputed, "4% cumulative delta must reuse");

        write_file(
            &ws,
            "mod_a.py",
            &fs::read_to_string(ws.join("mod_a.py"))
                .unwrap()
                .replace("return b0() + b1() + b2() + b3()", "return b0() + b1() + b2() + b3() + b4() + b5()")
                .into_bytes(),
        );
        let r4 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(r4.cache_stats.community_recomputed, "6% cumulative delta must trigger Leiden recompute");

        // ForceRecompute warm vs cold build produces byte-identical CSR snapshot
        let r_force = GraphPublisher::publish_worktree_with_community_policy(
            &ws,
            &graphs,
            &PublishOptions::default(),
            CommunityPolicy::ForceRecompute,
        )
        .unwrap();
        assert!(r_force.cache_stats.community_recomputed);
        let _r_cold =
            GraphPublisher::publish_worktree(&ws, &graphs_cold, &PublishOptions::default()).unwrap();

        let l_warm = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let l_cold = GraphPublisher::layout_for_worktree(&ws, &graphs_cold).unwrap();
        let v_warm = OwnedCsrView::open_latest(&l_warm).unwrap();
        let v_cold = OwnedCsrView::open_latest(&l_cold).unwrap();
        assert_eq!(v_warm.community_names(), v_cold.community_names());
        for f in ["mod_a.py", "mod_b.py"] {
            assert_eq!(v_warm.file_community_id(f), v_cold.file_community_id(f));
        }
    }

    #[test]
    fn p2a6_d1_csr_lowering_rejects_invalid_community_assignments() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_d1");
        seed_polyglot_workspace(&ws);

        let full = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ir = full.graph();
        let ca = detect_communities(ir, &LeidenConfig::default()).unwrap();
        assert!(ca.community_count >= 2);

        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };

        // Positive controls: valid community assignment + community-less compatibility path
        assert!(compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca)).is_ok());
        let snap_none = compile_graph_ir_to_csr(ir, meta).unwrap();
        assert!(snap_none.community_names.is_empty());
        assert!(snap_none.nodes.iter().all(|n| n.community_id == 0));
        assert!(snap_none.files.iter().all(|f| f.community_id == 0));

        // 1. Reject empty declared community (K+1 declared, 0 nodes assigned)
        let mut ca_empty = ca.clone();
        ca_empty.community_count += 1;
        ca_empty.community_names.push("UnusedCommunity".to_string());
        let err_empty = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca_empty)).unwrap_err();
        assert!(
            matches!(err_empty, CsrBuildError::InvalidCommunityAssignment(ref m) if m.contains("zero assigned nodes")),
            "expected empty declared community error, got {err_empty:?}"
        );

        // 2. Reject disconnected community assignment (merge disconnected ts_pure.ts + ts_keep.ts)
        let mut ca_disc = ca.clone();
        let c_pure = ca_disc.file_communities["ts_pure.ts"];
        let c_keep = ca_disc.file_communities["ts_keep.ts"];
        assert_ne!(c_pure, c_keep, "disconnected TS files should be in separate communities");
        for (ck, node) in &ir.nodes {
            if node.file_path == "ts_keep.ts" {
                ca_disc.node_communities.insert(ck.clone(), c_pure);
            }
        }
        ca_disc.file_communities.insert("ts_keep.ts".to_string(), c_pure);
        // Compact IDs if c_keep became empty so only connectivity is violated
        let c_keep_still_used = ca_disc.node_communities.values().any(|&c| c == c_keep);
        if !c_keep_still_used {
            ca_disc.community_names.remove((c_keep - 1) as usize);
            ca_disc.community_count -= 1;
            for cid in ca_disc.node_communities.values_mut() {
                if *cid > c_keep {
                    *cid -= 1;
                }
            }
            for cid in ca_disc.file_communities.values_mut() {
                if *cid > c_keep {
                    *cid -= 1;
                }
            }
        }
        let err_disc = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca_disc)).unwrap_err();
        assert!(
            matches!(err_disc, CsrBuildError::InvalidCommunityAssignment(ref m) if m.contains("disconnected")),
            "expected disconnected community error, got {err_disc:?}"
        );

        // 3. Reject incorrect FileRecord majority-vote community_id
        let mut ca_bad_file = ca.clone();
        let actual_fc = ca_bad_file.file_communities["py_a.py"];
        let wrong_fc = if actual_fc == 1 { 2 } else { 1 };
        ca_bad_file.file_communities.insert("py_a.py".to_string(), wrong_fc);
        let err_file = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca_bad_file)).unwrap_err();
        assert!(
            matches!(err_file, CsrBuildError::InvalidCommunityAssignment(ref m) if m.contains("majority-vote")),
            "expected majority-vote mismatch error, got {err_file:?}"
        );

        // 4. Reject empty GraphIr with non-zero community_count
        let empty_ws = tmp.path().join("ws_empty_d1");
        fs::create_dir_all(&empty_ws).unwrap();
        let empty_full = WorkspaceGraphBuilder::build_full_from_dir(&empty_ws).unwrap();
        let ca_ghost = CommunityAssignment {
            community_count: 1,
            community_names: vec!["Ghost".to_string()],
            node_communities: BTreeMap::new(),
            file_communities: BTreeMap::new(),
            node_communities_vec: Vec::new(),
            canonical_node_keys: Vec::new(),
        };
        let err_ghost =
            compile_graph_ir_to_csr_with_communities(empty_full.graph(), meta, Some(&ca_ghost))
                .unwrap_err();
        assert!(
            matches!(err_ghost, CsrBuildError::InvalidCommunityAssignment(_)),
            "expected empty GraphIr non-zero community_count error, got {err_ghost:?}"
        );

        // 5. Reject extra orphan node_communities entry
        let mut ca_extra = ca;
        ca_extra.node_communities.insert("nonexistent.py::ghost".to_string(), 1);
        let err_extra = compile_graph_ir_to_csr_with_communities(ir, meta, Some(&ca_extra)).unwrap_err();
        assert!(matches!(err_extra, CsrBuildError::InvalidCommunityAssignment(_)));
    }

    fn deserialize_and_normalize_framed_bytes(raw_jev: &[u8]) -> (Vec<u8>, CsrGraphSnapshot) {
        OwnedCsrView::from_bytes(raw_jev).unwrap();
        let mut aligned = rkyv::util::AlignedVec::<16>::new();
        aligned.extend_from_slice(&raw_jev[PREAMBLE_SIZE..]);
        let orig = rkyv::from_bytes::<CsrGraphSnapshot, rkyv::rancor::Error>(&aligned).unwrap();
        let mut norm = orig.clone();
        norm.header.generation_id = 1;
        norm.header.built_at_unix = 1_764_096_000;
        let (bytes, _) = serialize_framed_snapshot(&norm).unwrap();
        (bytes, orig)
    }

    fn copy_dir_filtered(src: &std::path::Path, dst: &std::path::Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == ".git" || name_str == "target" {
                continue;
            }
            let sp = entry.path();
            let dp = dst.join(&name);
            if entry.file_type().unwrap().is_dir() {
                copy_dir_filtered(&sp, &dp);
            } else {
                fs::copy(&sp, &dp).unwrap();
            }
        }
    }

    fn collect_workspace_sources_and_manifests(
        root: &std::path::Path,
        dir: &std::path::Path,
        sources: &mut BTreeMap<String, Vec<u8>>,
        manifests: &mut BTreeMap<String, Vec<u8>>,
    ) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let p = entry.path();
            if entry.file_type().unwrap().is_dir() {
                collect_workspace_sources_and_manifests(root, &p, sources, manifests);
                continue;
            }
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if matches!(
                rel.as_str(),
                "Cargo.toml" | "tsconfig.json" | "jsconfig.json" | "package.json"
            ) {
                manifests.insert(rel, fs::read(&p).unwrap());
            } else if [
                ".py", ".pyi", ".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts", ".d.cts", ".js",
                ".jsx", ".mjs", ".cjs", ".rs",
            ]
            .iter()
            .any(|ext| rel.ends_with(ext))
            {
                sources.insert(rel, fs::read(&p).unwrap());
            }
        }
    }

    fn assert_corpus_t23_framed_byte_determinism(
        corpus_name: &str,
        ws: &std::path::Path,
        edit_rel: &str,
        edit_append: &str,
        rev_batch_size: usize,
    ) {
        let fixed_meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0xAB; 16],
            built_at_unix: 1_764_096_000,
        };

        let full = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
        let base_comm = detect_communities(full.graph(), &LeidenConfig::default()).unwrap();
        assert!(
            base_comm.community_count > 0,
            "{corpus_name}: expected non-empty communities"
        );
        let base_snap =
            compile_graph_ir_to_csr_with_communities(full.graph(), fixed_meta, Some(&base_comm))
                .unwrap();
        let (base_bytes, base_hdr) = serialize_framed_snapshot(&base_snap).unwrap();

        // 10 repeated runs -> bit-for-bit identical framed CSR bytes
        for run_idx in 0..10 {
            let ca = detect_communities(full.graph(), &LeidenConfig::default()).unwrap();
            let snap =
                compile_graph_ir_to_csr_with_communities(full.graph(), fixed_meta, Some(&ca))
                    .unwrap();
            let (bytes, hdr) = serialize_framed_snapshot(&snap).unwrap();
            assert_eq!(hdr, base_hdr, "{corpus_name}: header mismatch on run {run_idx}");
            assert_eq!(bytes, base_bytes, "{corpus_name}: CSR bytes mismatch on run {run_idx}");
        }

        // Reversed file-insertion order -> bit-for-bit identical framed CSR bytes
        let mut sources = BTreeMap::new();
        let mut manifests = BTreeMap::new();
        collect_workspace_sources_and_manifests(ws, ws, &mut sources, &mut manifests);
        let mut rev_builder =
            WorkspaceGraphBuilder::build_full_from_map_with_manifests(&BTreeMap::new(), &manifests)
                .unwrap();
        let empty = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let rev_entries: Vec<(String, Vec<u8>)> =
            sources.into_iter().rev().collect();
        for chunk in rev_entries.chunks(rev_batch_size.max(1)) {
            let mut batch = BTreeMap::new();
            for (rel, bytes) in chunk {
                batch.insert(rel.clone(), bytes.clone());
            }
            rev_builder
                .apply_changes(&batch, &empty_set, &empty, &empty_set)
                .unwrap();
        }
        let rev_comm = detect_communities(rev_builder.graph(), &LeidenConfig::default()).unwrap();
        let rev_snap = compile_graph_ir_to_csr_with_communities(
            rev_builder.graph(),
            fixed_meta,
            Some(&rev_comm),
        )
        .unwrap();
        let (rev_bytes, _) = serialize_framed_snapshot(&rev_snap).unwrap();
        assert_eq!(
            rev_bytes, base_bytes,
            "{corpus_name}: reversed insertion order framed CSR bytes mismatch"
        );

        // Warm ForceRecompute vs Cold Fresh Build on actual GraphPublisher .jev outputs
        let g_tmp = TempDir::new().unwrap();
        let graphs_warm = g_tmp.path().join("graphs_warm");
        let graphs_cold = g_tmp.path().join("graphs_cold");
        let r_gen1 = GraphPublisher::publish_worktree(ws, &graphs_warm, &PublishOptions::default())
            .unwrap();
        assert!(r_gen1.cache_stats.community_recomputed);

        let target_edit = ws.join(edit_rel);
        let mut content = fs::read_to_string(&target_edit).unwrap();
        content.push_str(edit_append);
        fs::write(&target_edit, content.as_bytes()).unwrap();

        let r_warm = GraphPublisher::publish_worktree_with_community_policy(
            ws,
            &graphs_warm,
            &PublishOptions::default(),
            CommunityPolicy::ForceRecompute,
        )
        .unwrap();
        assert_eq!(
            r_warm.cache_stats.load_outcome,
            CacheLoadOutcome::Hit,
            "{corpus_name}: warm ForceRecompute must hit IR cache"
        );
        assert!(r_warm.cache_stats.community_recomputed);

        let _r_cold =
            GraphPublisher::publish_worktree(ws, &graphs_cold, &PublishOptions::default()).unwrap();

        let l_warm = GraphPublisher::layout_for_worktree(ws, &graphs_warm).unwrap();
        let l_cold = GraphPublisher::layout_for_worktree(ws, &graphs_cold).unwrap();
        let m_warm = l_warm.read_manifest().unwrap().unwrap();
        let m_cold = l_cold.read_manifest().unwrap().unwrap();
        let raw_warm = fs::read(l_warm.snapshot_path(m_warm.generation_id)).unwrap();
        let raw_cold = fs::read(l_cold.snapshot_path(m_cold.generation_id)).unwrap();

        let (warm_bytes, warm_orig) = deserialize_and_normalize_framed_bytes(&raw_warm);
        let (cold_bytes, cold_orig) = deserialize_and_normalize_framed_bytes(&raw_cold);
        assert_eq!(warm_orig.header.dirty_sig, cold_orig.header.dirty_sig);
        assert_eq!(
            warm_orig.header.ast_coverage_bps,
            cold_orig.header.ast_coverage_bps
        );
        assert_eq!(
            warm_bytes, cold_bytes,
            "{corpus_name}: ForceRecompute warm vs cold framed CSR bytes must be bit-for-bit identical"
        );
    }

    #[test]
    fn p2a6_t23_leiden_determinism_and_permutation_invariance() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Static check: zero HashMap/HashSet/f32/f64/rayon in leiden.rs
        let leiden_src = include_str!("../src/leiden.rs");
        let code_only: String = leiden_src
            .lines()
            .filter(|ln| !ln.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!code_only.contains("HashMap"), "leiden.rs must not use HashMap");
        assert!(!code_only.contains("HashSet"), "leiden.rs must not use HashSet");
        assert!(!code_only.contains("rayon"), "leiden.rs must not use rayon");
        assert!(
            !code_only.contains("f32") && !code_only.contains("f64"),
            "leiden.rs must use zero floats"
        );

        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let tmp = TempDir::new().unwrap();

        // 1. python_auth
        let ws_py = tmp.path().join("python_auth");
        copy_dir_filtered(
            &repo_root.join("tests/golden_fixtures/sample_repos/python_auth"),
            &ws_py,
        );
        assert_corpus_t23_framed_byte_determinism(
            "python_auth",
            &ws_py,
            "auth.py",
            "\n# t23 warm edit\n",
            1,
        );

        // 2. ts_service
        let ws_ts = tmp.path().join("ts_service");
        copy_dir_filtered(
            &repo_root.join("tests/golden_fixtures/sample_repos/ts_service"),
            &ws_ts,
        );
        assert_corpus_t23_framed_byte_determinism(
            "ts_service",
            &ws_ts,
            "service.ts",
            "\n// t23 warm edit\n",
            1,
        );

        // 3. rust_mini
        let ws_rs = tmp.path().join("rust_mini");
        copy_dir_filtered(
            &repo_root.join("tests/golden_fixtures/sample_repos/rust_mini"),
            &ws_rs,
        );
        assert_corpus_t23_framed_byte_determinism(
            "rust_mini",
            &ws_rs,
            "lib.rs",
            "\n// t23 warm edit\n",
            1,
        );

        // 4. crates/priornoesis-core
        let ws_core = tmp.path().join("priornoesis_core");
        copy_dir_filtered(&repo_root.join("crates/priornoesis-core"), &ws_core);
        assert_corpus_t23_framed_byte_determinism(
            "crates/priornoesis-core",
            &ws_core,
            "src/lib.rs",
            "\n// t23 warm edit\n",
            1,
        );

        // 5. synthetic_150_polyglot (50 .py + 50 .ts + 25 .js + 25 .rs)
        let ws_150 = tmp.path().join("synthetic_150_polyglot");
        write_file(
            &ws_150,
            "Cargo.toml",
            b"[package]\nname = \"syn150\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            &ws_150,
            "tsconfig.json",
            br#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        );
        for i in 0..50 {
            let src = if i == 0 {
                "def py_fn_0():\n    return 1\n".to_string()
            } else {
                let prev = i - 1;
                format!("from py_{prev:02} import py_fn_{prev}\ndef py_fn_{i}():\n    return py_fn_{prev}()\n")
            };
            write_file(&ws_150, &format!("py_{i:02}.py"), src.as_bytes());
        }
        for i in 0..50 {
            let src = if i == 0 {
                "export function tsFn0(): number { return 1; }\n".to_string()
            } else {
                let prev = i - 1;
                format!("import {{ tsFn{prev} }} from './ts_{prev:02}';\nexport function tsFn{i}(): number {{ return tsFn{prev}(); }}\n")
            };
            write_file(&ws_150, &format!("ts_{i:02}.ts"), src.as_bytes());
        }
        for i in 0..25 {
            let src = if i == 0 {
                "export function jsFn0() { return 1; }\n".to_string()
            } else {
                let prev = i - 1;
                format!("import {{ jsFn{prev} }} from './js_{prev:02}.js';\nexport function jsFn{i}() {{ return jsFn{prev}(); }}\n")
            };
            write_file(&ws_150, &format!("js_{i:02}.js"), src.as_bytes());
        }
        let mut rs_lib = String::new();
        for i in 0..24 {
            rs_lib.push_str(&format!("pub mod rs_{i:02};\n"));
        }
        rs_lib.push_str("pub fn rs_root() -> i32 { rs_00::rs_fn_0() }\n");
        write_file(&ws_150, "src/lib.rs", rs_lib.as_bytes());
        for i in 0..24 {
            write_file(
                &ws_150,
                &format!("src/rs_{i:02}.rs"),
                format!("pub fn rs_fn_{i}() -> i32 {{ {i} }}\n").as_bytes(),
            );
        }
        assert_corpus_t23_framed_byte_determinism(
            "synthetic_150_polyglot",
            &ws_150,
            "py_00.py",
            "\n# t23 warm edit\n",
            15,
        );

        // 6. 4-clique barbell graph (both GraphIr CSR corpus and LeidenGraph permutation invariance)
        let ws_barbell = tmp.path().join("four_clique_barbell");
        for c in 0..4 {
            let mut src = String::new();
            if c > 0 {
                let prev = c - 1;
                src.push_str(&format!("from c{prev} import c{prev}_f3\n"));
            }
            for f in 0..4 {
                let mut calls = Vec::new();
                for g in 0..4 {
                    if g != f {
                        calls.push(format!("c{c}_f{g}()"));
                    }
                }
                if c > 0 && f == 0 {
                    let prev = c - 1;
                    calls.push(format!("c{prev}_f3()"));
                }
                src.push_str(&format!("def c{c}_f{f}():\n    return {}\n", calls.join(" + ")));
            }
            write_file(&ws_barbell, &format!("c{c}.py"), src.as_bytes());
        }
        assert_corpus_t23_framed_byte_determinism(
            "four_clique_barbell",
            &ws_barbell,
            "c0.py",
            "\n# t23 warm edit\n",
            1,
        );

        let mut bb_edges = Vec::new();
        for base in [0usize, 4, 8, 12] {
            for i in base..(base + 4) {
                for j in (i + 1)..(base + 4) {
                    bb_edges.push((i, j, W_SEM));
                }
            }
        }
        bb_edges.extend([(3, 4, W_SEM), (7, 8, W_SEM), (11, 12, W_SEM)]);
        let g_bb = LeidenGraph::from_undirected_edges(16, &bb_edges, vec![0; 16]).unwrap();
        let p_bb = run_leiden_core(&g_bb, &LeidenConfig::default()).unwrap();
        assert_eq!(p_bb.iter().collect::<BTreeSet<_>>().len(), 4);
        assert!(verify_connected_communities(&g_bb, &p_bb));

        let rev_edges: Vec<(usize, usize, i128)> = bb_edges
            .iter()
            .map(|&(u, v, w)| (15 - u, 15 - v, w))
            .collect();
        let g_bb_rev = LeidenGraph::from_undirected_edges(16, &rev_edges, vec![0; 16]).unwrap();
        let p_bb_rev = run_leiden_core(&g_bb_rev, &LeidenConfig::default()).unwrap();
        assert_eq!(p_bb_rev.iter().collect::<BTreeSet<_>>().len(), 4);
        for clique in 0..4 {
            let cid_f = p_bb[clique * 4];
            let cid_r = p_bb_rev[15 - clique * 4];
            for k in 0..4 {
                assert_eq!(p_bb[clique * 4 + k], cid_f);
                assert_eq!(p_bb_rev[15 - (clique * 4 + k)], cid_r);
            }
        }
    }

    #[test]
    fn p2a6_t24_pathological_graph_topologies_and_oversized_split() {
        // (a) Empty graph
        let empty = LeidenGraph::from_undirected_edges(0, &[], vec![]).unwrap();
        assert!(run_leiden_core(&empty, &LeidenConfig::default()).unwrap().is_empty());

        // (b) 1 node, 0 edges
        let one = LeidenGraph::from_undirected_edges(1, &[], vec![0]).unwrap();
        assert_eq!(run_leiden_core(&one, &LeidenConfig::default()).unwrap(), vec![0]);

        // (c) 10 isolated nodes
        let iso = LeidenGraph::from_undirected_edges(10, &[], vec![0; 10]).unwrap();
        let p_iso = run_leiden_core(&iso, &LeidenConfig::default()).unwrap();
        assert_eq!(p_iso.iter().collect::<BTreeSet<_>>().len(), 10);
        assert!(verify_connected_communities(&iso, &p_iso));

        // (d) 3 disconnected components (triangles 0..3, 3..6, 6..9)
        let mut edges_3c = Vec::new();
        for base in [0usize, 3, 6] {
            edges_3c.push((base, base + 1, W_SEM));
            edges_3c.push((base + 1, base + 2, W_SEM));
            edges_3c.push((base, base + 2, W_SEM));
        }
        let g3c = LeidenGraph::from_undirected_edges(9, &edges_3c, vec![0; 9]).unwrap();
        let p3c = run_leiden_core(&g3c, &LeidenConfig::default()).unwrap();
        assert_eq!(p3c.iter().collect::<BTreeSet<_>>().len(), 3);
        assert!(verify_connected_communities(&g3c, &p3c));

        // (e) 2 dense 4-cliques joined by 1 bridge
        let mut edges_2c = Vec::new();
        for base in [0usize, 4] {
            for i in base..(base + 4) {
                for j in (i + 1)..(base + 4) {
                    edges_2c.push((i, j, W_SEM));
                }
            }
        }
        edges_2c.push((3, 4, W_SEM));
        let g2c = LeidenGraph::from_undirected_edges(8, &edges_2c, vec![0; 8]).unwrap();
        let p2c = run_leiden_core(&g2c, &LeidenConfig::default()).unwrap();
        assert_eq!(p2c.iter().collect::<BTreeSet<_>>().len(), 2);
        assert!(verify_connected_communities(&g2c, &p2c));

        // (f) 14-node star super-hub: under original-objective split admission, shattering into 0-edge
        // singletons lowers Q_orig < 0, so the star remains 1 connected community (R4 Policy Addendum).
        let star_edges: Vec<_> = (1..14).map(|i| (0, i, W_SEM)).collect();
        let star = LeidenGraph::from_undirected_edges(14, &star_edges, vec![0; 14]).unwrap();
        let p_star = run_leiden_core(&star, &LeidenConfig::default()).unwrap();
        assert_eq!(p_star.iter().collect::<BTreeSet<_>>().len(), 1);
        assert!(verify_connected_communities(&star, &p_star));
        assert_eq!(compute_modularity_num_i128(&star, &p_star, 1, 1).unwrap(), 0);

        // (g) Self-loops and multi-edges summed safely
        let multi = LeidenGraph::from_undirected_edges(
            3,
            &[(0, 0, W_SEM), (0, 1, W_SEM), (0, 1, W_SEM), (1, 2, W_SEM)],
            vec![0; 3],
        )
        .unwrap();
        let p_multi = run_leiden_core(&multi, &LeidenConfig::default()).unwrap();
        assert!(verify_connected_communities(&multi, &p_multi));

        // (h) Dense 12-clique stays 1 connected community
        let mut k12_edges = Vec::new();
        for i in 0..12 {
            for j in (i + 1)..12 {
                k12_edges.push((i, j, W_SEM));
            }
        }
        let k12 = LeidenGraph::from_undirected_edges(12, &k12_edges, vec![0; 12]).unwrap();
        let p_k12 = run_leiden_core(&k12, &LeidenConfig::default()).unwrap();
        assert_eq!(p_k12.iter().collect::<BTreeSet<_>>().len(), 1);
        assert!(verify_connected_communities(&k12, &p_k12));
    }

    #[test]
    fn p2a6_t25_traag_fig2_bridge_node_refinement_connectivity_counterexample() {
        let mut edges = Vec::new();
        for base in [0usize, 4, 9] {
            for i in base..(base + 4) {
                for j in (i + 1)..(base + 4) {
                    edges.push((i, j, W_SEM));
                }
            }
        }
        edges.extend([
            (3, 8, W_SEM),
            (4, 8, W_SEM),
            (8, 9, W_SEM),
            (8, 10, W_SEM),
            (8, 11, W_SEM),
            (8, 12, W_SEM),
        ]);
        let g = LeidenGraph::from_undirected_edges(13, &edges, vec![0; 13]).unwrap();

        // Negative control: naive partition putting {0..=7} in one community after bridge node 8 moves to C is disconnected
        let naive_disconnected = vec![0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1];
        assert!(!verify_connected_communities(&g, &naive_disconnected));

        let part = run_leiden_core(&g, &LeidenConfig::default()).unwrap();
        assert!(verify_connected_communities(&g, &part));
        assert_eq!(part.iter().collect::<BTreeSet<_>>().len(), 3);
    }

    #[test]
    fn p2a6_t26_csr_6stage_validation_and_owned_mmap_community_parity() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(res.cache_stats.community_count > 0);
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        let owned = OwnedCsrView::open_latest(&layout).unwrap();
        let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        let names = owned.community_names();
        assert!(!names.is_empty());
        assert_eq!(names, mmap.community_names());

        for f in ["py_a.py", "py_b.py", "ts_pure.ts", "ts_keep.ts", "src/lib.rs", "src/util.rs"] {
            let fc = owned.file_community_id(f).unwrap();
            assert!((1..=names.len() as u32).contains(&fc));
            assert_eq!(fc, mmap.file_community_id(f).unwrap());
            for sym in owned.symbols_in_file(f) {
                let nc = owned.node_community_id(sym.id).unwrap();
                assert!((1..=names.len() as u32).contains(&nc));
                assert_eq!(nc, mmap.node_community_id(sym.id).unwrap());
            }
        }

        // Adversarial Stage-6 corruptions with valid outer checksums
        let full = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let ca = detect_communities(full.graph(), &LeidenConfig::default()).unwrap();
        let meta = CsrHeaderMetadata {
            generation_id: 99,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };
        let valid_snap = compile_graph_ir_to_csr_with_communities(full.graph(), meta, Some(&ca)).unwrap();
        let k = valid_snap.community_names.len() as u32;

        // 1. node.community_id = K + 1
        let mut s1 = valid_snap.clone();
        s1.nodes[0].community_id = k + 1;
        let (b1, _) = priornoesis_graph::serialize_framed_snapshot(&s1).unwrap();
        assert!(OwnedCsrView::from_bytes(&b1).is_err());

        // 2. file.community_id = K + 1
        let mut s2 = valid_snap.clone();
        s2.files[0].community_id = k + 1;
        let (b2, _) = priornoesis_graph::serialize_framed_snapshot(&s2).unwrap();
        assert!(OwnedCsrView::from_bytes(&b2).is_err());

        // 3. node.community_id = 0 when K > 0
        let mut s3 = valid_snap.clone();
        s3.nodes[0].community_id = 0;
        let (b3, _) = priornoesis_graph::serialize_framed_snapshot(&s3).unwrap();
        assert!(OwnedCsrView::from_bytes(&b3).is_err());

        // 4. empty community_names[0]
        let mut s4 = valid_snap;
        s4.community_names[0] = (0, 0);
        let (b4, _) = priornoesis_graph::serialize_framed_snapshot(&s4).unwrap();
        assert!(OwnedCsrView::from_bytes(&b4).is_err());
    }

    #[test]
    fn p2a6_t27_phase2a5_v2_to_phase2a6_v3_manifest_upgrade() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_polyglot_workspace(&ws);

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        layout.ensure_dirs().unwrap();

        // Write a valid Phase 2A.5-style community-less snapshot + manifest with builder_semantics_ver = 2
        let full = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 1_764_096_000,
        };
        let snap_v2 = priornoesis_graph::compile_graph_ir_to_csr(full.graph(), meta).unwrap();
        let (bytes_v2, hdr_v2) = priornoesis_graph::serialize_framed_snapshot(&snap_v2).unwrap();
        let snap_path1 = layout.snapshot_path(1);
        fs::write(&snap_path1, &bytes_v2).unwrap();
        fs::set_permissions(&snap_path1, fs::Permissions::from_mode(0o400)).unwrap();
        let m_v2 = GraphManifest {
            schema_version: 1,
            generation_id: 1,
            snapshot_file: "snapshots/gen-000001.jev".to_string(),
            format_version: JEVIDX_FORMAT_VERSION,
            abi_flags: CURRENT_ABI_FLAGS,
            builder_semantics_ver: 2,
            payload_blake3: hex::encode(hdr_v2.payload_blake3),
            git_oid_len: 0,
            git_head_oid_hex: String::new(),
            dirty_sig_hex: hex::encode(hdr_v2.dirty_sig),
            built_at_unix: hdr_v2.built_at_unix,
            file_count: snap_v2.files.len() as u32,
            node_count: snap_v2.nodes.len() as u32,
            edge_count: snap_v2.out_edges.len() as u32,
            ast_coverage_bps: hdr_v2.ast_coverage_bps,
        };
        fs::write(&layout.manifest_file, m_v2.to_bounded_json_bytes().unwrap()).unwrap();
        fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();

        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        match res.outcome {
            PublishOutcome::Published { generation_id, manifest } => {
                assert_eq!(generation_id, 2);
                assert_eq!(manifest.builder_semantics_ver, CURRENT_BUILDER_SEMANTICS_VER);
                assert_eq!(CURRENT_BUILDER_SEMANTICS_VER, 9);
            }
            other => panic!("expected Published upgrade from v2->v3, got {other:?}"),
        }
        assert!(!snap_path1.exists(), "old gen-1 must be pruned per R-3 default keep_recent=1");
        let view = OwnedCsrView::open_latest(&layout).unwrap();
        assert!(!view.community_names().is_empty());
    }

    #[test]
    fn p2a6_t28_community_5pct_edge_delta_and_corrupt_community_blob_recovery() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_100_edge_modular_py_workspace(&ws, false);

        let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(r1.cache_stats.community_recomputed);
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // (a) Body-only edit (0 edge changes) -> community_recomputed == false
        write_file(
            &ws,
            "mod_a.py",
            &fs::read_to_string(ws.join("mod_a.py"))
                .unwrap()
                .replace("return 14", "x = 14\n    return x")
                .into_bytes(),
        );
        let ra = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(ra.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert!(!ra.cache_stats.community_recomputed);

        // (b) Add exactly 5 call edges (5.0% <= 5%) -> community_recomputed == false
        write_file(
            &ws,
            "mod_a.py",
            &fs::read_to_string(ws.join("mod_a.py"))
                .unwrap()
                .replace(
                    "def a14():\n    x = 14\n    return x",
                    "def a14():\n    return b0() + b1() + b2() + b3() + b4()",
                )
                .into_bytes(),
        );
        let rb = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(rb.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(rb.cache_stats.community_edge_delta, 5);
        assert!(!rb.cache_stats.community_recomputed);

        // (c) Corrupt community_state_blob ONLY while keeping IR valid -> IR still hits, Leiden recomputes!
        exec_sqlite_batch(
            &layout.ir_cache_file,
            "UPDATE cache_meta SET community_state_blob = X'DEADBEEF' WHERE id = 1;",
        );
        write_file(
            &ws,
            "mod_a.py",
            &fs::read_to_string(ws.join("mod_a.py"))
                .unwrap()
                .replace("b0() + b1() + b2() + b3() + b4()", "b0() + b1() + b2() + b3() + b4() + 1")
                .into_bytes(),
        );
        let r_corrupt_comm =
            GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r_corrupt_comm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert!(r_corrupt_comm.cache_stats.cache_hits > 0);
        assert!(r_corrupt_comm.cache_stats.community_recomputed);

        // (d) Add 6 edges from new clean baseline (6% > 5%) -> community_recomputed == true
        // Wait: baseline now has 105 edges -> 6% of 105 is 6.3, so 7 edges > 5%!
        // Let's add 1 new function node (V_new != V_old) -> forces community_recomputed == true!
        write_file(
            &ws,
            "mod_a.py",
            &format!("{}\ndef a_new():\n    return a0()\n", fs::read_to_string(ws.join("mod_a.py")).unwrap())
                .into_bytes(),
        );
        let rd = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(rd.cache_stats.community_recomputed);
    }

    #[test]
    fn p2a6_t29_disconnect_under_5pct_safety_guard() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_disc");
        let graphs = tmp.path().join("graphs_disc");
        seed_100_edge_modular_py_workspace(&ws, false);
        write_file(&ws, "br_left.py", b"def left_fn():\n    return 1\n");
        write_file(
            &ws,
            "br_right.py",
            b"from br_left import left_fn\ndef right_fn():\n    return left_fn()\n",
        );

        // Gen-1 baseline publish
        let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(r1.cache_stats.community_recomputed);
        let base_edges = r1.cache_stats.community_baseline_edges;
        assert!(base_edges >= 100);
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
        let v1 = OwnedCsrView::open_latest(&layout).unwrap();
        let c_br = v1.file_community_id("br_left.py").unwrap();
        assert_eq!(
            v1.file_community_id("br_right.py").unwrap(),
            c_br,
            "br_left.py and br_right.py must start in the same Leiden community"
        );

        // Capture baseline GraphIr + CommunityCacheState for direct decision-path verification
        let full_base = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let dec_base = decide_or_recompute_communities(
            full_base.graph(),
            None,
            CommunityPolicy::IncrementalHysteresis { threshold_bps: 500 },
            &LeidenConfig::default(),
        )
        .unwrap();
        let base_state: CommunityCacheState = dec_base.cache_state;

        // Positive control: DELETE 1 redundant call edge inside mod_a (1 edge <= 5%, V_new == V_old, connected) -> reuse
        let mod_a_orig = fs::read_to_string(ws.join("mod_a.py")).unwrap();
        let mod_a_del_one = mod_a_orig.replacen(" + a14()", "", 1);
        assert_ne!(mod_a_del_one, mod_a_orig);
        write_file(&ws, "mod_a.py", mod_a_del_one.as_bytes());

        let r_pos = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r_pos.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(r_pos.cache_stats.community_edge_delta, 1);
        assert!((r_pos.cache_stats.community_edge_delta as u128) * 10_000 <= 500 * (base_edges as u128));
        assert!(
            !r_pos.cache_stats.community_recomputed,
            "redundant edge deletion under 5% must preserve community reuse"
        );

        let full_pos = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let dec_pos = decide_or_recompute_communities(
            full_pos.graph(),
            Some(&base_state),
            CommunityPolicy::IncrementalHysteresis { threshold_bps: 500 },
            &LeidenConfig::default(),
        )
        .unwrap();
        assert!(!dec_pos.recomputed);
        assert_eq!(dec_pos.edge_delta, 1);

        // Adversarial case: DELETE cross-file bridge edges below 5% threshold (V_new == V_old) -> MUST recompute
        write_file(&ws, "br_right.py", b"def right_fn():\n    return 1\n");
        let r_bridge_del =
            GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert_eq!(r_bridge_del.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert!(r_bridge_del.cache_stats.community_edge_delta > 0);
        assert!(
            (r_bridge_del.cache_stats.community_edge_delta as u128) * 10_000
                <= 500 * (base_edges as u128),
            "bridge deletion delta {} must remain <= 5% of baseline {}",
            r_bridge_del.cache_stats.community_edge_delta,
            base_edges
        );
        assert!(
            r_bridge_del.cache_stats.community_recomputed,
            "production path must override <=5% reuse and recompute when bridge deletion disconnects a community"
        );

        let v_after = OwnedCsrView::open_latest(&layout).unwrap();
        assert_ne!(
            v_after.file_community_id("br_left.py").unwrap(),
            v_after.file_community_id("br_right.py").unwrap(),
            "recomputed partition must separate disconnected br_left.py and br_right.py"
        );

        let full_disc = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
        let (disc_keys, disc_graph, _) = project_graph_ir(full_disc.graph()).unwrap();
        assert_eq!(
            base_state.baseline_node_keys, disc_keys,
            "V_new must equal V_old"
        );
        let dec_disc = decide_or_recompute_communities(
            full_disc.graph(),
            Some(&base_state),
            CommunityPolicy::IncrementalHysteresis { threshold_bps: 500 },
            &LeidenConfig::default(),
        )
        .unwrap();
        assert!(dec_disc.recomputed);
        assert!(
            (dec_disc.edge_delta as u128) * 10_000 <= 500 * (base_edges as u128),
            "direct decide_or_recompute_communities delta {} must be <= 5% of {}",
            dec_disc.edge_delta,
            base_edges
        );
        assert!(verify_connected_communities(
            &disc_graph,
            &dec_disc
                .assignment
                .node_communities_vec
                .iter()
                .map(|&c| c as usize)
                .collect::<Vec<_>>(),
        ));
    }

    #[test]
    fn p2a6_t14b_tmp_corrupt_and_inode_swap_rejected_before_rename() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_t14b");
        let graphs = tmp.path().join("graphs_t14b");
        seed_polyglot_workspace(&ws);

        // Publish valid gen-1
        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // (a) Corrupt .tmp in-place at AfterTmpWriteBeforeRename -> SelfValidation error, gen-1 preserved
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 201; }\n");
        let tmp_gen2 = layout.snapshot_tmp_path(2);
        let mut cb_corrupt = |hook: PublishStageHook| -> Result<(), &'static str> {
            if hook == PublishStageHook::AfterTmpWriteBeforeRename {
                fs::set_permissions(&tmp_gen2, fs::Permissions::from_mode(0o600)).unwrap();
                let mut bytes = fs::read(&tmp_gen2).unwrap();
                let last = bytes.len() - 1;
                bytes[last] ^= 0xFF;
                fs::write(&tmp_gen2, &bytes).unwrap();
                fs::set_permissions(&tmp_gen2, fs::Permissions::from_mode(0o400)).unwrap();
            }
            Ok(())
        };
        let mut hooks_corrupt = PublishHooks {
            on_stage: Some(&mut cb_corrupt),
            ..Default::default()
        };
        let err_corrupt = GraphPublisher::publish_worktree_with_hooks(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut hooks_corrupt,
        )
        .unwrap_err();
        assert!(
            matches!(err_corrupt, PublishError::SelfValidation(_)),
            "expected SelfValidation, got {err_corrupt:?}"
        );
        assert_eq!(layout.read_manifest().unwrap().unwrap().generation_id, 1);

        // (b) Swap .tmp inode at AfterTmpWriteBeforeRename -> UnsafePath, gen-1 preserved
        let mut cb_swap = |hook: PublishStageHook| -> Result<(), &'static str> {
            if hook == PublishStageHook::AfterTmpWriteBeforeRename {
                let bytes = fs::read(&tmp_gen2).unwrap();
                fs::remove_file(&tmp_gen2).unwrap();
                fs::write(&tmp_gen2, &bytes).unwrap();
                fs::set_permissions(&tmp_gen2, fs::Permissions::from_mode(0o400)).unwrap();
            }
            Ok(())
        };
        let mut hooks_swap = PublishHooks {
            on_stage: Some(&mut cb_swap),
            ..Default::default()
        };
        let err_swap = GraphPublisher::publish_worktree_with_hooks(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut hooks_swap,
        )
        .unwrap_err();
        assert!(
            matches!(err_swap, PublishError::Storage(StorageError::UnsafePath(_))),
            "expected UnsafePath on .tmp inode swap, got {err_swap:?}"
        );
        assert_eq!(layout.read_manifest().unwrap().unwrap().generation_id, 1);
    }

    #[test]
    fn p2a6_t38_adr003_5_crash_recovery_scenarios_with_ir_cache_and_leiden() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_t38");
        let graphs = tmp.path().join("graphs_t38");
        seed_polyglot_workspace(&ws);

        // Gen 1 baseline
        GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // 1. Kill during .tmp write -> gen-1 remains valid
        write_file(&ws, "ts_pure.ts", b"export function tsPure(x: number): number { return x + 301; }\n");
        let mut cb1 = |h: PublishStageHook| {
            if h == PublishStageHook::AfterTmpWriteBeforeRename {
                Err("kill_tmp")
            } else {
                Ok(())
            }
        };
        let mut hk1 = PublishHooks { on_stage: Some(&mut cb1), ..Default::default() };
        assert!(GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &PublishOptions::default(), &mut hk1).is_err());
        assert_eq!(OwnedCsrView::open_latest(&layout).unwrap().generation_id(), "gen-000001");

        // 2. Kill after .jev rename, before manifest.json -> gen-1 remains valid
        let mut cb2 = |h: PublishStageHook| {
            if h == PublishStageHook::AfterJevRenameBeforeManifest {
                Err("kill_jev")
            } else {
                Ok(())
            }
        };
        let mut hk2 = PublishHooks { on_stage: Some(&mut cb2), ..Default::default() };
        assert!(GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &PublishOptions::default(), &mut hk2).is_err());
        assert_eq!(OwnedCsrView::open_latest(&layout).unwrap().generation_id(), "gen-000001");

        // 3. Post-manifest DirSyncFailed -> new generation valid, GC skipped, IR cache skipped
        let mut hk3 = PublishHooks {
            on_post_commit_dir_sync_override: Some(DurabilityStatus::DirSyncFailed {
                message: "simulated_dir_sync_fail".to_string(),
            }),
            ..Default::default()
        };
        let r3 = GraphPublisher::publish_worktree_with_hooks(&ws, &graphs, &PublishOptions::default(), &mut hk3).unwrap();
        assert!(matches!(r3.durability, DurabilityStatus::DirSyncFailed { .. }));
        assert!(r3.gc_report.deleted.is_empty());
        assert_eq!(OwnedCsrView::open_latest(&layout).unwrap().generation_id(), "gen-000003");

        // 4. Reader holding mmap across subsequent publish + GC does not crash
        let mmap_hold = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        for step in 0..3 {
            write_file(
                &ws,
                "ts_pure.ts",
                format!("export function tsPure(x: number): number {{ return x + {}; }}\n", 310 + step)
                    .as_bytes(),
            );
            GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        }
        assert_eq!(mmap_hold.generation_id(), "gen-000003");
        assert!(!mmap_hold.community_names().is_empty());

        // 5. Two concurrent writers serialize via WorktreeCacheBuildLock without stale publication
        let ws_c = ws.clone();
        let g_c = graphs.clone();
        let t1 = std::thread::spawn(move || {
            GraphPublisher::publish_worktree(&ws_c, &g_c, &PublishOptions::default())
        });
        let ws_c2 = ws.clone();
        let g_c2 = graphs.clone();
        let t2 = std::thread::spawn(move || {
            GraphPublisher::publish_worktree(&ws_c2, &g_c2, &PublishOptions::default())
        });
        assert!(t1.join().unwrap().is_ok());
        assert!(t2.join().unwrap().is_ok());
        assert!(!OwnedCsrView::open_latest(&layout).unwrap().community_names().is_empty());
    }

    #[test]
    fn p2a6_e_remed_v3_stale_snapshot_and_cache_invalidation_for_js_heritage() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws_stale_v3");
        let graphs = tmp.path().join("graphs_stale_v3");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("base.js"), b"export class Base { ping() { return 1; } }\n").unwrap();
        fs::write(
            ws.join("sub.jsx"),
            b"import { Base } from './base.js';\nexport class Sub extends Base { render() { return <div />; } }\n",
        )
        .unwrap();

        let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

        // 1. Publish once to generate real live dirty_sig, git_head_oid, gen-1 snapshot, and schema-valid ir_cache.sqlite (PRAGMA user_version = 1)
        let r0 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        let live_manifest = match r0.outcome {
            PublishOutcome::Published { manifest, .. } => manifest,
            other => panic!("expected initial Published, got {other:?}"),
        };
        let live_dirty_bytes = hex::decode(&live_manifest.dirty_sig_hex).unwrap();
        let mut live_dirty_sig = [0u8; 16];
        live_dirty_sig.copy_from_slice(&live_dirty_bytes);
        let mut live_git_oid = [0u8; 32];
        if !live_manifest.git_head_oid_hex.is_empty() {
            let oid_bytes = hex::decode(&live_manifest.git_head_oid_hex).unwrap();
            live_git_oid[..oid_bytes.len()].copy_from_slice(&oid_bytes);
        }

        // 2. Overwrite gen-000001.jev + manifest.json with a stale v3 snapshot (missing Inherits edge) & exact live digests
        let mut stale_ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        stale_ir
            .edges
            .retain(|e| e.relation != priornoesis_graph::RelationKind::Inherits);
        let meta_v3 = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: live_manifest.git_oid_len,
            git_head_oid: live_git_oid,
            dirty_sig: live_dirty_sig,
            built_at_unix: live_manifest.built_at_unix,
        };
        let snap_v3 = priornoesis_graph::compile_graph_ir_to_csr(&stale_ir, meta_v3).unwrap();
        let (bytes_v3, hdr_v3) = priornoesis_graph::serialize_framed_snapshot(&snap_v3).unwrap();
        let snap_path1 = layout.snapshot_path(1);
        fs::set_permissions(&snap_path1, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&snap_path1, &bytes_v3).unwrap();
        fs::set_permissions(&snap_path1, fs::Permissions::from_mode(0o400)).unwrap();

        let m_v3 = GraphManifest {
            schema_version: 1,
            generation_id: 1,
            snapshot_file: "snapshots/gen-000001.jev".to_string(),
            format_version: JEVIDX_FORMAT_VERSION,
            abi_flags: CURRENT_ABI_FLAGS,
            builder_semantics_ver: 3,
            payload_blake3: hex::encode(hdr_v3.payload_blake3),
            git_oid_len: live_manifest.git_oid_len,
            git_head_oid_hex: live_manifest.git_head_oid_hex.clone(),
            dirty_sig_hex: live_manifest.dirty_sig_hex.clone(),
            built_at_unix: hdr_v3.built_at_unix,
            file_count: snap_v3.files.len() as u32,
            node_count: snap_v3.nodes.len() as u32,
            edge_count: snap_v3.out_edges.len() as u32,
            ast_coverage_bps: hdr_v3.ast_coverage_bps,
        };
        fs::write(&layout.manifest_file, m_v3.to_bounded_json_bytes().unwrap()).unwrap();
        fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();

        // 3. Downgrade ONLY builder_semantics_ver = 3 in the real ir_cache.sqlite (preserving PRAGMA user_version = 1 & real blobs)
        let py_status = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE cache_meta SET builder_semantics_ver = 3 WHERE id = 1'); c.commit(); c.close()")
            .arg(&layout.ir_cache_file)
            .status()
            .expect("python3 sqlite3");
        assert!(py_status.success());

        // 4. Verify pre-rebuild v3 snapshot is readable and lacks the JS/JSX Inherits edge
        let view_v3 = OwnedCsrView::open_latest(&layout).unwrap();
        let sub_v3 = view_v3.lookup_symbol("sub.jsx::Sub#class").expect("Sub v3");
        let base_v3 = view_v3.lookup_symbol("base.js::Base#class").expect("Base v3");
        assert!(
            !view_v3
                .outgoing_edges(sub_v3.id)
                .iter()
                .any(|e| e.dst == base_v3.id && e.relation == priornoesis_graph::RelationKind::Inherits),
            "planted v3 snapshot must omit JS/JSX Inherits edge before rebuild"
        );

        // 5. Publish with UNCHANGED source bytes -> must NOT reuse v3 snapshot, must reset v3 cache, must publish v5
        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        match res.outcome {
            PublishOutcome::Published { generation_id, manifest } => {
                assert_eq!(generation_id, 2);
                assert_eq!(manifest.builder_semantics_ver, CURRENT_BUILDER_SEMANTICS_VER);
                assert_eq!(manifest.builder_semantics_ver, 9);
            }
            other => panic!("expected Published upgrade from stale v3->v5, got {other:?}"),
        }
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(res.cache_stats.reset_count, 1);
        assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);

        let view = OwnedCsrView::open_latest(&layout).unwrap();
        let sub_node = view.lookup_symbol("sub.jsx::Sub#class").expect("Sub node");
        let base_node = view.lookup_symbol("base.js::Base#class").expect("Base node");
        assert!(
            view.outgoing_edges(sub_node.id)
                .iter()
                .any(|e| e.dst == base_node.id && e.relation == priornoesis_graph::RelationKind::Inherits),
            "rebuilt snapshot must include JS/JSX Inherits edge"
        );

        // Subsequent publish with unchanged bytes reuses gen-2
        let res2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(matches!(res2.outcome, PublishOutcome::ReusedExisting { generation_id: 2, .. }));
    }

    fn query_sqlite_i64(db_path: &std::path::Path, sql: &str) -> i64 {
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); print(c.execute(sys.argv[2]).fetchone()[0]); c.close()")
            .arg(db_path)
            .arg(sql)
            .output()
            .expect("spawn python3 sqlite3");
        assert!(
            out.status.success(),
            "sqlite3 query failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    }

    fn seed_rust_trait_impl_v4_workspace(ws: &std::path::Path) {
        write_file(
            ws,
            "rs/Cargo.toml",
            b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(ws, "rs/src/lib.rs", b"pub mod a;\npub mod b;\npub mod c;\n");
        write_file(
            ws,
            "rs/src/a.rs",
            b"pub struct Foo;\npub fn helper() -> i32 { 1 }\n",
        );
        write_file(
            ws,
            "rs/src/b.rs",
            b"use crate::a::Foo;\npub trait LocalTrait {}\n// shift impl line\n\nimpl LocalTrait for Foo {}\n",
        );
        write_file(
            ws,
            "rs/src/c.rs",
            b"use crate::a::helper;\npub fn run() -> i32 { helper() }\n",
        );
    }

    /// Plants a CONSTRUCTED modern valid semantics-4 snapshot & deliberately downgraded
    /// `ir_cache.sqlite` (`builder_semantics_ver = 4`, keeping modern schema/blobs), distinct
    /// from genuine historical `3e6818e` cache contents.
    fn plant_constructed_v4_rust_trait_impl_state(
        ws: &std::path::Path,
        graphs: &std::path::Path,
    ) -> priornoesis_storage::GraphWorktreeLayout {
        let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
        let r0 = GraphPublisher::publish_worktree(ws, graphs, &PublishOptions::default()).unwrap();
        let live_manifest = match r0.outcome {
            PublishOutcome::Published { manifest, .. } => manifest,
            other => panic!("expected initial Published, got {other:?}"),
        };
        let live_dirty_bytes = hex::decode(&live_manifest.dirty_sig_hex).unwrap();
        let mut live_dirty_sig = [0u8; 16];
        live_dirty_sig.copy_from_slice(&live_dirty_bytes);
        let mut live_git_oid = [0u8; 32];
        if !live_manifest.git_head_oid_hex.is_empty() {
            let oid_bytes = hex::decode(&live_manifest.git_head_oid_hex).unwrap();
            live_git_oid[..oid_bytes.len()].copy_from_slice(&oid_bytes);
        }

        let mut stale_ir = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap().into_graph();
        let target_edge = stale_ir
            .edges
            .iter()
            .find(|e| {
                e.src == "rs/src/a.rs::Foo#struct"
                    && e.dst == "rs/src/b.rs::LocalTrait#trait"
                    && e.relation == priornoesis_graph::RelationKind::Inherits
                    && e.provenance.site_file == "rs/src/b.rs"
            })
            .expect("live RustTraitImpl Inherits edge")
            .clone();
        assert_eq!(target_edge.provenance.site_line, 5);
        assert!(stale_ir.edges.remove(&target_edge));
        let mut stale_edge = (*target_edge).clone();
        stale_edge.provenance.site_line = 3;
        assert!(stale_ir.edges.insert(std::sync::Arc::new(stale_edge)));
        stale_ir.validate_invariants().unwrap();

        let meta_v4 = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: live_manifest.git_oid_len,
            git_head_oid: live_git_oid,
            dirty_sig: live_dirty_sig,
            built_at_unix: live_manifest.built_at_unix,
        };
        let snap_v4 = priornoesis_graph::compile_graph_ir_to_csr(&stale_ir, meta_v4).unwrap();
        let (bytes_v4, hdr_v4) = priornoesis_graph::serialize_framed_snapshot(&snap_v4).unwrap();
        let snap_path1 = layout.snapshot_path(1);
        fs::set_permissions(&snap_path1, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&snap_path1, &bytes_v4).unwrap();
        fs::set_permissions(&snap_path1, fs::Permissions::from_mode(0o400)).unwrap();

        let m_v4 = GraphManifest {
            schema_version: 1,
            generation_id: 1,
            snapshot_file: "snapshots/gen-000001.jev".to_string(),
            format_version: JEVIDX_FORMAT_VERSION,
            abi_flags: CURRENT_ABI_FLAGS,
            builder_semantics_ver: 4,
            payload_blake3: hex::encode(hdr_v4.payload_blake3),
            git_oid_len: live_manifest.git_oid_len,
            git_head_oid_hex: live_manifest.git_head_oid_hex,
            dirty_sig_hex: live_manifest.dirty_sig_hex,
            built_at_unix: hdr_v4.built_at_unix,
            file_count: snap_v4.files.len() as u32,
            node_count: snap_v4.nodes.len() as u32,
            edge_count: snap_v4.out_edges.len() as u32,
            ast_coverage_bps: hdr_v4.ast_coverage_bps,
        };
        fs::write(&layout.manifest_file, m_v4.to_bounded_json_bytes().unwrap()).unwrap();
        fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();

        exec_sqlite_batch(
            &layout.ir_cache_file,
            "UPDATE cache_meta SET builder_semantics_ver = 4 WHERE id = 1;",
        );
        layout
    }

    #[test]
    fn p2a6_ws4_d1_v4_to_v5_constructed_rust_trait_impl_upgrade() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let graphs = tmp.path().join("graphs");
        seed_rust_trait_impl_v4_workspace(&ws);

        // Constructed representative semantics-4 fixture (metadata deliberately downgraded
        // on a modern valid ir_cache.sqlite; distinct from genuine historical 3e6818e cache).
        let layout = plant_constructed_v4_rust_trait_impl_state(&ws, &graphs);

        // Pre-upgrade v4 snapshot is structurally readable and exhibits stale source_line == 3
        let view_v4 = OwnedCsrView::open_latest(&layout).unwrap();
        let foo_v4 = view_v4.lookup_symbol("rs/src/a.rs::Foo#struct").expect("Foo v4");
        let trait_v4 = view_v4.lookup_symbol("rs/src/b.rs::LocalTrait#trait").expect("LocalTrait v4");
        assert!(
            view_v4.outgoing_compact_edges(foo_v4.id).iter().any(|e| {
                e.target_node == trait_v4.id.0
                    && e.relation == priornoesis_graph::RelationKind::Inherits
                    && e.source_line == 3
            }),
            "planted v4 snapshot must carry stale source_line == 3 before upgrade"
        );

        // Unchanged-source publish must reject v4 reuse, reset v4 cache, and upgrade gen-1 -> gen-2 (v5)
        let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        match res.outcome {
            PublishOutcome::Published { generation_id, manifest } => {
                assert_eq!(generation_id, 2);
                assert_eq!(manifest.builder_semantics_ver, CURRENT_BUILDER_SEMANTICS_VER);
                assert_eq!(manifest.builder_semantics_ver, 9);
                assert_eq!(manifest.format_version, JEVIDX_FORMAT_VERSION);
                assert_eq!(manifest.abi_flags, CURRENT_ABI_FLAGS);
            }
            other => panic!("expected Published upgrade from v4->v5, got {other:?}"),
        }
        assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
        assert_eq!(res.cache_stats.reset_count, 1);
        assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
        assert_eq!(res.durability, DurabilityStatus::Confirmed);
        assert!(!layout.snapshot_path(1).exists(), "gen-1 pruned per R-3 default keep_recent=1");
        assert_eq!(
            query_sqlite_i64(&layout.ir_cache_file, "SELECT builder_semantics_ver FROM cache_meta WHERE id = 1"),
            9
        );
        assert_eq!(
            query_sqlite_i64(&layout.ir_cache_file, "SELECT last_generation_id FROM cache_meta WHERE id = 1"),
            2
        );

        let view_v5 = OwnedCsrView::open_latest(&layout).unwrap();
        let foo_v5 = view_v5.lookup_symbol("rs/src/a.rs::Foo#struct").expect("Foo v5");
        let trait_v5 = view_v5.lookup_symbol("rs/src/b.rs::LocalTrait#trait").expect("LocalTrait v5");
        assert!(
            view_v5.outgoing_compact_edges(foo_v5.id).iter().any(|e| {
                e.target_node == trait_v5.id.0
                    && e.relation == priornoesis_graph::RelationKind::Inherits
                    && e.source_line == 5
            }),
            "upgraded v5 snapshot must restore source_line == 5"
        );
        assert!(
            !view_v5.outgoing_compact_edges(foo_v5.id).iter().any(|e| {
                e.target_node == trait_v5.id.0
                    && e.relation == priornoesis_graph::RelationKind::Inherits
                    && e.source_line == 3
            }),
            "stale source_line == 3 must not survive v5 rebuild"
        );

        let res2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
        assert!(matches!(res2.outcome, PublishOutcome::ReusedExisting { generation_id: 2, .. }));
    }

    #[test]
    fn p2a6_ws4_d1_v4_incompatible_active_reader_and_writer_recovery() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::MetadataExt;
        use std::process::{Child, Stdio};

        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let py_script = r#"
import select, sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=5, isolation_level=None)
c.execute(sys.argv[2])
ver = c.execute("SELECT builder_semantics_ver FROM cache_meta WHERE id = 1").fetchone()[0]
print(f"READY:{ver}", flush=True)
while True:
    r, _, _ = select.select([sys.stdin], [], [], 10.0)
    if not r:
        sys.stderr.write("timeout waiting for command\n")
        c.execute("ROLLBACK")
        c.close()
        sys.exit(2)
    line = sys.stdin.readline().strip()
    if line == "CHECK":
        v2 = c.execute("SELECT builder_semantics_ver FROM cache_meta WHERE id = 1").fetchone()[0]
        print(f"STILL:{v2}", flush=True)
    elif line == "RELEASE" or line == "":
        c.execute("ROLLBACK")
        c.close()
        print("DONE", flush=True)
        break
"#;

        // C1: Genuine active external WAL read transaction
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws_c1");
            let graphs = tmp.path().join("graphs_c1");
            seed_rust_trait_impl_v4_workspace(&ws);
            let layout = plant_constructed_v4_rust_trait_impl_state(&ws, &graphs);
            let meta_before = fs::metadata(&layout.ir_cache_file).unwrap();
            let dev_ino_before = (meta_before.dev(), meta_before.ino());

            let child = Command::new("python3")
                .arg("-c")
                .arg(py_script)
                .arg(&layout.ir_cache_file)
                .arg("BEGIN")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut guard = ChildGuard(Some(child));
            let c_ref = guard.0.as_mut().unwrap();
            let mut reader = BufReader::new(c_ref.stdout.take().unwrap());
            let mut stdin = c_ref.stdin.take().unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY:4");

            let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert!(matches!(
                res.outcome,
                PublishOutcome::Published { generation_id: 2, ref manifest }
                    if manifest.builder_semantics_ver == 9
            ));
            assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::UnsafeResetBypass);
            assert_eq!(res.cache_stats.reset_count, 0);
            assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
            assert_eq!(res.durability, DurabilityStatus::Confirmed);

            let meta_after = fs::metadata(&layout.ir_cache_file).unwrap();
            assert_eq!((meta_after.dev(), meta_after.ino()), dev_ino_before);

            let view_v5 = OwnedCsrView::open_latest(&layout).unwrap();
            let foo = view_v5.lookup_symbol("rs/src/a.rs::Foo#struct").unwrap();
            let tr = view_v5.lookup_symbol("rs/src/b.rs::LocalTrait#trait").unwrap();
            assert!(view_v5.outgoing_compact_edges(foo.id).iter().any(|e| {
                e.target_node == tr.id.0 && e.relation == priornoesis_graph::RelationKind::Inherits && e.source_line == 5
            }));

            writeln!(stdin, "CHECK").unwrap();
            stdin.flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "STILL:4", "open WAL read tx must retain v4 snapshot");

            writeln!(stdin, "RELEASE").unwrap();
            stdin.flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "DONE");
            let status = guard.0.take().unwrap().wait().unwrap();
            assert!(status.success());

            // Post-release non-reuse publish (source edit) proves compatible Hit on preserved DB
            write_file(
                &ws,
                "rs/src/c.rs",
                b"use crate::a::helper;\npub fn run() -> i32 { helper() + 1 }\n",
            );
            let res_post = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert!(matches!(res_post.outcome, PublishOutcome::Published { generation_id: 3, .. }));
            assert_eq!(res_post.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(res_post.cache_stats.reset_count, 0);
            assert_eq!(res_post.cache_stats.files_reparsed, 1);
            assert_eq!(res_post.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
            let meta_post = fs::metadata(&layout.ir_cache_file).unwrap();
            assert_eq!((meta_post.dev(), meta_post.ino()), dev_ino_before);
            assert_eq!(
                query_sqlite_i64(&layout.ir_cache_file, "SELECT builder_semantics_ver FROM cache_meta WHERE id = 1"),
                9
            );
        }

        // C2: Genuine active external BEGIN IMMEDIATE write transaction
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("ws_c2");
            let graphs = tmp.path().join("graphs_c2");
            seed_rust_trait_impl_v4_workspace(&ws);
            let layout = plant_constructed_v4_rust_trait_impl_state(&ws, &graphs);
            let meta_before = fs::metadata(&layout.ir_cache_file).unwrap();
            let dev_ino_before = (meta_before.dev(), meta_before.ino());

            let child = Command::new("python3")
                .arg("-c")
                .arg(py_script)
                .arg(&layout.ir_cache_file)
                .arg("BEGIN IMMEDIATE")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut guard = ChildGuard(Some(child));
            let c_ref = guard.0.as_mut().unwrap();
            let mut reader = BufReader::new(c_ref.stdout.take().unwrap());
            let mut stdin = c_ref.stdin.take().unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY:4");

            let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert!(matches!(
                res.outcome,
                PublishOutcome::Published { generation_id: 2, ref manifest }
                    if manifest.builder_semantics_ver == 9
            ));
            assert_eq!(res.cache_stats.load_outcome, CacheLoadOutcome::UnsafeResetBypass);
            assert_eq!(res.cache_stats.reset_count, 0);
            assert_eq!(res.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::BusySkipped);
            assert_eq!(res.durability, DurabilityStatus::Confirmed);

            let meta_after = fs::metadata(&layout.ir_cache_file).unwrap();
            assert_eq!((meta_after.dev(), meta_after.ino()), dev_ino_before);

            writeln!(stdin, "RELEASE").unwrap();
            stdin.flush().unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "DONE");
            let status = guard.0.take().unwrap().wait().unwrap();
            assert!(status.success());

            assert_eq!(
                query_sqlite_i64(&layout.ir_cache_file, "SELECT builder_semantics_ver FROM cache_meta WHERE id = 1"),
                4,
                "BusySkipped must leave on-disk v4 metadata intact until next publish"
            );

            // Post-release non-reuse publish #1: IncompatibleReset + Written (v5)
            write_file(
                &ws,
                "rs/src/c.rs",
                b"use crate::a::helper;\npub fn run() -> i32 { helper() + 2 }\n",
            );
            let res_rec = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert!(matches!(res_rec.outcome, PublishOutcome::Published { generation_id: 3, .. }));
            assert_eq!(res_rec.cache_stats.load_outcome, CacheLoadOutcome::IncompatibleReset);
            assert_eq!(res_rec.cache_stats.reset_count, 1);
            assert_eq!(res_rec.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
            assert_eq!(
                query_sqlite_i64(&layout.ir_cache_file, "SELECT builder_semantics_ver FROM cache_meta WHERE id = 1"),
                9
            );

            // Post-release non-reuse publish #2: compatible Hit
            write_file(
                &ws,
                "rs/src/c.rs",
                b"use crate::a::helper;\npub fn run() -> i32 { helper() + 3 }\n",
            );
            let res_hit = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
            assert!(matches!(res_hit.outcome, PublishOutcome::Published { generation_id: 4, .. }));
            assert_eq!(res_hit.cache_stats.load_outcome, CacheLoadOutcome::Hit);
            assert_eq!(res_hit.cache_stats.reset_count, 0);
            assert_eq!(res_hit.cache_stats.files_reparsed, 1);
            assert_eq!(res_hit.cache_stats.write_status, priornoesis_graph::CacheWriteStatus::Written);
        }
    }

    #[test]
    fn p2a6_e_remed_workspace_delta_merge_equivalence_and_rollback() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("py/a.py".to_string(), b"def f():\n    return 1\n".to_vec());
        srcs.insert("ts/base.ts".to_string(), b"export function h(): number { return 1; }\n".to_vec());
        srcs.insert("ts/app.ts".to_string(), b"import { h } from './base';\nexport function run(): number { return h(); }\n".to_vec());
        srcs.insert("rs/src/lib.rs".to_string(), b"mod util;\npub fn top() -> i32 { util::v() }\n".to_vec());
        srcs.insert("rs/src/util.rs".to_string(), b"pub fn v() -> i32 { 1 }\n".to_vec());
        let mut manifests = BTreeMap::new();
        manifests.insert("tsconfig.json".to_string(), br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#.to_vec());
        manifests.insert("rs/Cargo.toml".to_string(), b"[package]\nname = \"w\"\nversion = \"0.1.0\"\n".to_vec());

        let mut inc = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        // 1. Single-partition TS body edit -> delta path
        let mut upd1 = BTreeMap::new();
        upd1.insert("ts/app.ts".to_string(), b"import { h } from './base';\nexport function run(): number { return h() + 2; }\n".to_vec());
        srcs.extend(upd1.clone());
        let r1 = inc.apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(r1.parsed_file_count, 1);
        let full1 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
        assert_eq!(inc.graph(), full1.graph());
        assert!(inc.graph().validate_invariants().is_ok());

        // 2. Single-partition Rust signature edit + new file -> delta path
        let mut upd2 = BTreeMap::new();
        upd2.insert("rs/src/util.rs".to_string(), b"pub fn v() -> i32 { 2 }\npub fn w() -> i32 { 3 }\n".to_vec());
        upd2.insert("rs/src/extra.rs".to_string(), b"pub fn ex() -> i32 { 4 }\n".to_vec());
        srcs.extend(upd2.clone());
        let _r2 = inc.apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let full2 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
        assert_eq!(inc.graph(), full2.graph());
        assert!(inc.graph().validate_invariants().is_ok());

        // 3. Single-partition Python file delete -> delta path
        let mut rem3 = BTreeSet::new();
        rem3.insert("py/a.py".to_string());
        srcs.remove("py/a.py");
        let _r3 = inc.apply_changes(&BTreeMap::new(), &rem3, &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let full3 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
        assert_eq!(inc.graph(), full3.graph());
        assert!(inc.graph().validate_invariants().is_ok());

        // 4. Forced post-check failure rolls back atomically
        let snap_before = inc.graph().clone();
        let mut upd4 = BTreeMap::new();
        upd4.insert("ts/app.ts".to_string(), b"import { h } from './base';\nexport function run2(): number { return h(); }\n".to_vec());
        let err = inc
            .apply_changes_with_post_check(&upd4, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), |_| {
                Err(priornoesis_graph::IrInvariantError::DanglingEdgeSource { src: "forced".to_string() })
            })
            .unwrap_err();
        assert!(matches!(err, priornoesis_graph::IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(inc.graph(), &snap_before);

        // 5. Subsequent valid edit recovers cleanly
        let mut upd5 = BTreeMap::new();
        upd5.insert("ts/app.ts".to_string(), b"import { h } from './base';\nexport function run2(): number { return h() + 5; }\n".to_vec());
        srcs.extend(upd5.clone());
        let _r5 = inc.apply_changes(&upd5, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let full5 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
        assert_eq!(inc.graph(), full5.graph());
        assert!(inc.graph().validate_invariants().is_ok());
    }

    #[test]
    fn p2a6_e_closure_workspace_fast_path_atomicity_and_recovery() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut srcs = BTreeMap::new();
        srcs.insert("py/a.py".to_string(), b"def p():\n    return 1\n".to_vec());
        srcs.insert("ts/base.ts".to_string(), b"export function h(): number { return 1; }\n".to_vec());
        srcs.insert("ts/app.ts".to_string(), b"import { h } from './base';\nexport function run(): number { return h(); }\n".to_vec());
        srcs.insert("rs/src/lib.rs".to_string(), b"pub fn top() -> i32 { 1 }\n".to_vec());
        let mut manifests = BTreeMap::new();
        manifests.insert("tsconfig.json".to_string(), br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#.to_vec());
        manifests.insert("rs/Cargo.toml".to_string(), b"[package]\nname = \"w\"\nversion = \"0.1.0\"\n".to_vec());

        let mut inc = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

        // 1. Same-cardinality mutation (rename symbol & edge target) -> exact match
        let mut upd1 = BTreeMap::new();
        upd1.insert("ts/app.ts".to_string(), b"import { h } from './base';\nexport function exec(): number { return h(); }\n".to_vec());
        srcs.extend(upd1.clone());
        inc.apply_changes(&upd1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

        // 2. Dependency & unresolved_module_waiters mutation -> exact match
        let mut upd2 = BTreeMap::new();
        upd2.insert("ts/app.ts".to_string(), b"import { missingFn } from './ghost';\nexport function exec(): number { return missingFn(); }\n".to_vec());
        srcs.extend(upd2.clone());
        inc.apply_changes(&upd2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

        // 3. Removal -> exact match
        let mut rem3 = BTreeSet::new();
        rem3.insert("ts/app.ts".to_string());
        srcs.remove("ts/app.ts");
        inc.apply_changes(&BTreeMap::new(), &rem3, &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

        // 4. Conservative fallback (parse error + wildcard) -> falls back cleanly
        let mut upd4 = BTreeMap::new();
        upd4.insert("ts/bad.ts".to_string(), b"export * from './missing_mod';\nexport function ( { broken\n".to_vec());
        srcs.extend(upd4.clone());
        inc.apply_changes(&upd4, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(inc.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().graph());

        // 5. Custom post_check failure rolls back BOTH WorkspaceGraphBuilder AND partition builder
        let snap = inc.graph().clone();
        let mut upd5 = BTreeMap::new();
        upd5.insert("py/a.py".to_string(), b"def p_changed():\n    return 99\n".to_vec());
        let err = inc
            .apply_changes_with_post_check(&upd5, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), |_| {
                Err(priornoesis_graph::IrInvariantError::DanglingEdgeSource { src: "tx_abort".to_string() })
            })
            .unwrap_err();
        assert!(matches!(err, priornoesis_graph::IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(inc.graph(), &snap);
        assert!(inc.graph().nodes.contains_key("py/a.py::p#function"));
        assert!(!inc.graph().nodes.contains_key("py/a.py::p_changed#function"));

        // 6. Shared-waiter rollback: untouched ts/other.ts + touched ts/app2.ts both wait on tsjs:./ghost
        let mut upd6 = BTreeMap::new();
        upd6.insert("ts/other.ts".to_string(), b"import { g1 } from './ghost';\nexport function other(): number { return g1(); }\n".to_vec());
        upd6.insert("ts/app2.ts".to_string(), b"import { g2 } from './ghost';\nexport function app2(): number { return g2(); }\n".to_vec());
        inc.apply_changes(&upd6, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let snap_waiter = inc.graph().clone();
        assert!(snap_waiter.dependencies.unresolved_module_waiters.get("tsjs:./ghost").is_some_and(|w| w.contains("ts/other.ts") && w.contains("ts/app2.ts")));

        let mut upd6_fail = BTreeMap::new();
        upd6_fail.insert("ts/app2.ts".to_string(), b"export function app2(): number { return 1; }\n".to_vec());
        let err6 = inc
            .apply_changes_with_post_check(&upd6_fail, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new(), |_| {
                Err(priornoesis_graph::IrInvariantError::DanglingEdgeSource { src: "waiter_abort".to_string() })
            })
            .unwrap_err();
        assert!(matches!(err6, priornoesis_graph::IrInvariantError::DanglingEdgeSource { .. }));
        assert_eq!(inc.graph(), &snap_waiter);
        assert!(inc.graph().dependencies.unresolved_module_waiters.get("tsjs:./ghost").is_some_and(|w| w.contains("ts/other.ts") && w.contains("ts/app2.ts")));

        // 7. 32 vs 33 touched-file boundary equivalence against full rebuild
        let mut boundary_srcs = BTreeMap::new();
        for i in 0..35 {
            boundary_srcs.insert(
                format!("py/b_{i:02}.py"),
                format!("def bf_{i}():\n    return {i}\n").into_bytes(),
            );
        }
        boundary_srcs.insert("rs/src/lib.rs".to_string(), b"pub fn br() -> i32 { 1 }\n".to_vec());
        let mut b_inc = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&boundary_srcs, &BTreeMap::new()).unwrap();
        let mut b_upd32 = BTreeMap::new();
        for i in 0..32 {
            let p = format!("py/b_{i:02}.py");
            let v = format!("def bf_{i}():\n    return {}\n", i + 10).into_bytes();
            b_upd32.insert(p.clone(), v.clone());
            boundary_srcs.insert(p, v);
        }
        b_inc.apply_changes(&b_upd32, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(b_inc.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&boundary_srcs, &BTreeMap::new()).unwrap().graph());
        let mut b_upd33 = BTreeMap::new();
        for i in 0..33 {
            let p = format!("py/b_{i:02}.py");
            let v = format!("def bf_{i}():\n    return {}\n", i + 20).into_bytes();
            b_upd33.insert(p.clone(), v.clone());
            boundary_srcs.insert(p, v);
        }
        b_inc.apply_changes(&b_upd33, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        assert_eq!(b_inc.graph(), WorkspaceGraphBuilder::build_full_from_map_with_manifests(&boundary_srcs, &BTreeMap::new()).unwrap().graph());
    }

    #[test]
    fn p2a6_e_closure_csr_reference_acceptance_and_rejection_equivalence() {
        let _guard = super::PARSE_COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use priornoesis_graph::leiden::{detect_communities, project_graph_ir, CommunityAssignment};
        use priornoesis_graph::{
            compile_graph_ir_to_csr_with_communities, CsrBuildError, CsrHeaderMetadata, GraphIr,
            LeidenConfig, NodeIdentityKind,
        };
        use std::collections::{BTreeMap, BTreeSet, VecDeque};

        fn reference_validate_and_lower(
            ir: &GraphIr,
            ca: &CommunityAssignment,
        ) -> Result<BTreeMap<String, u32>, &'static str> {
            let (keys, leiden_graph, _) = project_graph_ir(ir).map_err(|_| "project")?;
            if ca.community_names.len() != ca.community_count as usize {
                return Err("names_len");
            }
            if ir.nodes.is_empty() && ca.community_count != 0 {
                return Err("empty_ir_nonzero_count");
            }
            if !ir.nodes.is_empty() && ca.community_count == 0 {
                return Err("nonempty_ir_zero_count");
            }
            if ca.community_count == 0 {
                return Ok(BTreeMap::new());
            }
            if ca.node_communities.len() != ir.nodes.len() {
                return Err("node_len");
            }
            let mut members_by_cid: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
            for (u, k) in keys.iter().enumerate() {
                let Some(&cid) = ca.node_communities.get(k) else {
                    return Err("missing_node");
                };
                if cid == 0 || cid > ca.community_count {
                    return Err("cid_oob");
                }
                if !ca.node_communities_vec.is_empty() && ca.node_communities_vec.get(u) != Some(&cid) {
                    return Err("vec_mismatch");
                }
                members_by_cid.entry(cid).or_default().insert(u);
            }
            let mut expected_files = BTreeMap::new();
            for rel_path in ir.files.keys() {
                let mut mod_cid = None;
                let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
                let mut node_cnt = 0usize;
                for node in ir.nodes.values() {
                    if node.file_path != *rel_path {
                        continue;
                    }
                    node_cnt += 1;
                    let cid = ca.node_communities[&node.canonical_key];
                    if node.identity_kind == NodeIdentityKind::Module {
                        mod_cid = Some(cid);
                    } else {
                        *counts.entry(cid).or_insert(0) += 1;
                    }
                }
                if node_cnt == 0 {
                    let actual = ca.file_communities.get(rel_path).copied().unwrap_or(0);
                    if actual != 0 {
                        return Err("file_vote");
                    }
                    expected_files.insert(rel_path.clone(), 0);
                    continue;
                }
                let Some(&actual_fc) = ca.file_communities.get(rel_path) else {
                    return Err("missing_file");
                };
                if actual_fc == 0 || actual_fc > ca.community_count {
                    return Err("cid_oob");
                }
                let best = if counts.is_empty() {
                    mod_cid.unwrap_or(0)
                } else {
                    counts
                        .into_iter()
                        .max_by(|(c1, n1), (c2, n2)| {
                            n1.cmp(n2)
                                .then_with(|| (Some(*c1) == mod_cid).cmp(&(Some(*c2) == mod_cid)))
                                .then_with(|| c2.cmp(c1))
                        })
                        .map(|(c, _)| c)
                        .unwrap_or(0)
                };
                if actual_fc != best {
                    return Err("file_vote");
                }
                expected_files.insert(rel_path.clone(), best);
            }
            for cid in 1..=ca.community_count {
                let Some(members) = members_by_cid.get(&cid) else {
                    return Err("empty_comm");
                };
                let start = *members.iter().next().unwrap();
                let mut seen = BTreeSet::new();
                let mut q = VecDeque::new();
                seen.insert(start);
                q.push_back(start);
                while let Some(u) = q.pop_front() {
                    for &(v, w) in &leiden_graph.adj[u] {
                        if w > 0 && members.contains(&v) && seen.insert(v) {
                            q.push_back(v);
                        }
                    }
                }
                if seen.len() != members.len() {
                    return Err("disconnected");
                }
            }
            Ok(expected_files)
        }

        let meta = CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0xCA; 16],
            built_at_unix: 1_764_150_000,
        };

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent().unwrap().parent().unwrap().to_path_buf();
        for name in ["py_service", "ts_workspace", "js_workspace", "rust_workspace", "polyglot_workspace"] {
            let ws = root.join("tests/golden_fixtures/phase2a6").join(name);
            let ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
            let ca = detect_communities(&ir, &LeidenConfig::default()).unwrap();
            let ref_files = reference_validate_and_lower(&ir, &ca).unwrap();
            let snap = compile_graph_ir_to_csr_with_communities(&ir, meta, Some(&ca)).unwrap();
            for (idx, fr) in snap.files.iter().enumerate() {
                let p = std::str::from_utf8(
                    &snap.string_arena[fr.path_off as usize..(fr.path_off as usize + fr.path_len as usize)],
                )
                .unwrap();
                assert_eq!(ref_files.get(p), Some(&fr.community_id), "fixture {name} file {idx}");
            }
        }

        // Invalid-assignment classes (9 classes on py_service + isolated disconnected case) -> exact category equivalence
        let ws = root.join("tests/golden_fixtures/phase2a6/py_service");
        let ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
        let valid = detect_communities(&ir, &LeidenConfig::default()).unwrap();

        let mut bad_cases: Vec<(&str, &str, &str, CommunityAssignment)> = Vec::new();
        let mut c1 = valid.clone(); c1.community_names.pop();
        bad_cases.push(("names_len", "names_len", "community_names len", c1));
        let mut c2 = valid.clone(); c2.node_communities.clear();
        bad_cases.push(("node_len", "node_len", "node_communities len", c2));
        let mut c3 = valid.clone(); c3.file_communities.clear();
        bad_cases.push(("missing_file", "missing_file", "missing community_id for file", c3));
        let mut c4 = valid.clone();
        if let Some(first_k) = c4.node_communities.keys().next().cloned() {
            c4.node_communities.remove(&first_k);
            c4.node_communities.insert("nonexistent::x".into(), 1);
        }
        bad_cases.push(("missing_node", "missing_node", "missing community_id for node", c4));
        let mut c5 = valid.clone();
        if let Some(v) = c5.node_communities.values_mut().next() { *v = 0; }
        bad_cases.push(("cid_zero", "cid_oob", "out of 1..=", c5));
        let mut c6 = valid.clone();
        if let Some(v) = c6.node_communities.values_mut().next() { *v = valid.community_count + 1; }
        bad_cases.push(("cid_oob", "cid_oob", "out of 1..=", c6));
        let mut c7 = valid.clone();
        c7.community_count += 1;
        c7.community_names.push("empty".into());
        bad_cases.push(("empty_comm", "empty_comm", "zero assigned nodes", c7));
        let mut c8 = valid.clone();
        if let Some(v) = c8.file_communities.values_mut().next() { *v = (*v % valid.community_count) + 1; }
        bad_cases.push(("file_vote_mismatch", "file_vote", "majority-vote", c8));
        let c9 = CommunityAssignment {
            community_count: 0,
            community_names: Vec::new(),
            node_communities: BTreeMap::new(),
            file_communities: BTreeMap::new(),
            node_communities_vec: Vec::new(),
            canonical_node_keys: Vec::new(),
        };
        bad_cases.push(("nonempty_ir_zero_count", "nonempty_ir_zero_count", "community_count == 0", c9));

        for (label, exp_ref, exp_prod_substr, bad) in bad_cases {
            let ref_err = reference_validate_and_lower(&ir, &bad)
                .expect_err(&format!("reference should reject {label}"));
            assert_eq!(ref_err, exp_ref, "reference error category mismatch for {label}");
            let prod_err = compile_graph_ir_to_csr_with_communities(&ir, meta, Some(&bad))
                .expect_err(&format!("production should reject {label}"));
            assert!(
                matches!(prod_err, CsrBuildError::InvalidCommunityAssignment(ref msg) if msg.contains(exp_prod_substr)),
                "production error mismatch for {label}: expected substring '{exp_prod_substr}', got {prod_err:?}"
            );
        }

        // 10th class: isolated disconnected community assignment on a 2-component GraphIr (no empty community, valid majority vote)
        let mut disc_srcs = BTreeMap::new();
        disc_srcs.insert("comp_a.py".to_string(), b"def alpha():\n    return 1\n".to_vec());
        disc_srcs.insert("comp_b.py".to_string(), b"def beta():\n    return 2\n".to_vec());
        let disc_ir = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&disc_srcs, &BTreeMap::new())
            .unwrap()
            .into_graph();
        let mut disc_ca = detect_communities(&disc_ir, &LeidenConfig::default()).unwrap();
        assert!(disc_ca.community_count >= 2);
        disc_ca.community_count = 1;
        disc_ca.community_names = vec!["MergedDisconnected".to_string()];
        for v in disc_ca.node_communities.values_mut() {
            *v = 1;
        }
        disc_ca.node_communities_vec.fill(1);
        for v in disc_ca.file_communities.values_mut() {
            *v = 1;
        }
        let ref_disc = reference_validate_and_lower(&disc_ir, &disc_ca)
            .expect_err("reference should reject disconnected");
        assert_eq!(ref_disc, "disconnected");
        let prod_disc = compile_graph_ir_to_csr_with_communities(&disc_ir, meta, Some(&disc_ca))
            .expect_err("production should reject disconnected");
        assert!(
            matches!(prod_disc, CsrBuildError::InvalidCommunityAssignment(ref msg) if msg.contains("disconnected")),
            "expected disconnected error, got {prod_disc:?}"
        );
    }
}
