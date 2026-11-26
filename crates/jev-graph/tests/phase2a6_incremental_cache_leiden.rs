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
    use jev_graph::python::{
        extract_python_file, extract_python_file_from_tree, extract_python_file_with_tree,
        python_parse_stats, reset_python_parse_stats,
    };
    use jev_graph::python_ir::PythonGraphBuilder;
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
    assert_eq!(jev_graph::ast_v2::AST_V2_NORMALIZER_VER, 1);
    assert_eq!(jev_graph::ast_v2::PYTHON_GRAMMAR_EPOCH, 1);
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
    use jev_graph::ts_js::{
        extract_ts_js_file, extract_ts_js_file_from_tree, extract_ts_js_file_with_tree,
        reset_ts_js_parse_stats, ts_js_parse_stats, TsJsDialect,
    };
    use jev_graph::workspace_ir::WorkspaceGraphBuilder;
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
    use jev_graph::ts_js::{
        extract_ts_js_file, extract_ts_js_file_from_tree, extract_ts_js_file_with_tree,
        reset_ts_js_parse_stats, ts_js_parse_stats, TsJsDialect,
    };
    use jev_graph::workspace_ir::WorkspaceGraphBuilder;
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

#[cfg(feature = "lang-rust")]
#[test]
fn p2a6_t36_rust_single_parse_and_macro_reuse() {
    use jev_graph::rust_lang::{
        extract_rust_file, extract_rust_file_from_tree, extract_rust_file_with_tree,
        reset_rust_parse_stats, rust_parse_stats,
    };
    use jev_graph::workspace_ir::WorkspaceGraphBuilder;
    use jev_graph::{compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, OwnedCsrView};
    use std::collections::BTreeMap;

    let _guard = PARSE_COUNTER_LOCK.lock().expect("lock");
    let root = repo_root();
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    collect_dir_files(&root.join("crates/jev-core/src"), "src", &[".rs"], &mut srcs);
    manifests.insert(
        "Cargo.toml".to_string(),
        std::fs::read(root.join("crates/jev-core/Cargo.toml")).expect("read jev-core Cargo.toml"),
    );
    assert_eq!(srcs.len(), 6, "expected 6 .rs files in crates/jev-core/src");

    for (rel, bytes) in &srcs {
        let expected = extract_rust_file(rel, bytes);
        let (with_tree, tree) = extract_rust_file_with_tree(rel, bytes);
        let from_tree = extract_rust_file_from_tree(rel, bytes, tree.as_ref());
        assert_eq!(with_tree, expected, "with_tree mismatch on {rel}");
        assert_eq!(from_tree, expected, "from_tree mismatch on {rel}");
    }

    reset_rust_parse_stats();
    let ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
        .expect("build jev-core rust workspace");
    let stats = rust_parse_stats();
    println!(
        "RUST_T36_STATS parser_inits={} file_parse_calls={} macro_parser_inits={} macro_parse_calls={}",
        stats.parser_inits, stats.file_parse_calls, stats.macro_parser_inits, stats.macro_parse_calls
    );
    assert_eq!(stats.parser_inits, 1, "expected 1 Rust parser init");
    assert_eq!(stats.file_parse_calls, 6, "expected 1 parse call per .rs file");
    assert_eq!(
        stats.macro_parser_inits, 0,
        "expected 0 per-macro parser re-initializations"
    );
    assert!(
        stats.macro_parse_calls >= 90,
        "expected >=90 macro body parses on crates/jev-core, got {}",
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
}

#[cfg(feature = "tier1a-langs")]
#[test]
fn p2a6_t36_polyglot_equivalence_and_counts() {
    use jev_graph::python::{python_parse_stats, reset_python_parse_stats};
    use jev_graph::rust_lang::{reset_rust_parse_stats, rust_parse_stats};
    use jev_graph::ts_js::{reset_ts_js_parse_stats, ts_js_parse_stats};
    use jev_graph::workspace_ir::WorkspaceGraphBuilder;
    use jev_graph::{compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, OwnedCsrView};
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
    collect_dir_files(&root.join("crates/jev-core/src"), "rs/src", &[".rs"], &mut srcs);
    manifests.insert(
        "rs/Cargo.toml".to_string(),
        std::fs::read(root.join("crates/jev-core/Cargo.toml")).expect("read jev-core Cargo.toml"),
    );

    let py_cnt = srcs.keys().filter(|k| k.ends_with(".py")).count() as u64;
    let ts_cnt = srcs.keys().filter(|k| k.ends_with(".ts") || k.ends_with(".tsx")).count() as u64;
    let rs_cnt = srcs.keys().filter(|k| k.ends_with(".rs")).count() as u64;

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
    assert_eq!(rs_s.parser_inits, 1);
    assert_eq!(rs_s.file_parse_calls, rs_cnt);
    assert_eq!(rs_s.macro_parser_inits, 0);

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
}
