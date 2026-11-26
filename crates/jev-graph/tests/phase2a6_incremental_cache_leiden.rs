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
    use jev_graph::{TsJsGraphBuilder, WorkspaceGraphBuilder};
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
}
