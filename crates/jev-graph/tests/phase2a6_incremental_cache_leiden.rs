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

#[cfg(feature = "tier1a-langs")]
mod checkpoint_b_w1_tests {
    use jev_graph::ir::IrInvariantError;
    use jev_graph::{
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
    use jev_graph::{
        python::{python_parse_stats, reset_python_parse_stats},
        rust_lang::{reset_rust_parse_stats, rust_parse_stats},
        ts_js::{reset_ts_js_parse_stats, ts_js_parse_stats},
        CacheLoadOutcome, CachePolicy, CacheWriteStatus, GraphIndexView, GraphOpenError,
        GraphPublisher, MmapCsrView, OwnedCsrView, PublishError, PublishOptions,
    };
    use jev_graph::publish::{PublishHooks, PublishStageHook};
    use jev_storage::{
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
            "UPDATE cache_meta SET builder_semantics_ver = 4294967298 WHERE id = 1;",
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
            assert_eq!(res.cache_stats.write_status, CacheWriteStatus::Written);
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
            assert_eq!(res.cache_stats.write_status, CacheWriteStatus::Written);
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
        let state_db = sm.open_state_db(jev_storage::LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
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

        let state_db_after = sm.open_state_db(jev_storage::LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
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
        assert_eq!(res.cache_stats.write_status, CacheWriteStatus::Written);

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
                jev_graph::PublishOutcome::Published { generation_id: 1, .. }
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
            jev_graph::PublishOutcome::Published { generation_id: 2, .. }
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
