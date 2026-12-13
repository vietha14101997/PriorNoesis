#![cfg(feature = "lang-python")]

use priornoesis_graph::csr::{
    compile_graph_ir_to_csr, compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot,
    validate_framed_snapshot, ArchivedCsrGraphSnapshot, CsrBuildError, CsrGraphSnapshot,
    CsrHeaderMetadata, OwnedCsrView, SnapshotValidationError, MAX_POSTING_SCORE_Q16,
    MAX_SNAPSHOT_BYTES, MAX_TERM_IDF_Q16,
};
use priornoesis_graph::ir::{
    FileIrSummary, GraphIr, IrIdentityStability, IrNode, IrResolutionCompleteness,
    NodeIdentityKind,
};
use priornoesis_graph::leiden::{decide_or_recompute_communities, CommunityPolicy};
use priornoesis_graph::scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions, LANG_MASK_PYTHON};
use priornoesis_graph::{
    CacheLoadOutcome, FileCapability, GraphIndexView, GraphPublisher, LeidenConfig, MmapCsrView,
    PublishError, PublishOptions, PublishOutcome, WorkspaceGraphBuilder, CURRENT_ABI_FLAGS,
    CURRENT_BUILDER_SEMANTICS_VER, JEVIDX_FORMAT_VERSION,
};
use priornoesis_storage::{GraphManifest, GraphWorktreeLayout};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const FX_A_FILES: &[(&str, &str)] = &[
    (
        "auth/login.py",
        "class LoginManager:\n    def check_token(self):\n        return True\n\n\ndef parse_url():\n    return 1\n",
    ),
    ("auth/token.py", "def check_token():\n    return False\n"),
    ("util.py", "def parse_url():\n    return 2\n"),
];

const FX_B_FILES: &[(&str, &str)] = &[
    ("a.py", "def x():\n    return 0\n"),
    (
        "caf\u{00e9}/HTTPServer.py",
        "class HTTPServer:\n    pass\n\n\ndef caf\u{00e9}():\n    return 1\n\n\ndef v2_parser():\n    return 2\n",
    ),
    ("x.py", ""),
];

fn write_fixture_files(root: &Path, files: &[(&str, &str)]) {
    for &(rel, contents) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, contents.as_bytes()).unwrap();
    }
}

fn sample_meta(generation_id: u64) -> CsrHeaderMetadata {
    CsrHeaderMetadata {
        generation_id,
        git_oid_len: 0,
        git_head_oid: [0u8; 32],
        dirty_sig: [0x22; 16],
        built_at_unix: 1_764_096_000,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtractedIndex {
    terms: Vec<String>,
    term_idf_q16: Vec<u32>,
    posting_offsets: Vec<u32>,
    posting_file_ids: Vec<u32>,
    posting_scores_q16: Vec<u16>,
}

fn extract_index(archived: &ArchivedCsrGraphSnapshot) -> ExtractedIndex {
    let arena = archived.string_arena.as_slice();
    let terms = archived
        .terms
        .iter()
        .map(|p| {
            let off = p.0.to_native() as usize;
            let len = p.1.to_native() as usize;
            std::str::from_utf8(&arena[off..off + len])
                .unwrap()
                .to_string()
        })
        .collect();
    ExtractedIndex {
        terms,
        term_idf_q16: archived
            .term_idf_q16
            .iter()
            .map(|x| x.to_native())
            .collect(),
        posting_offsets: archived
            .posting_offsets
            .iter()
            .map(|x| x.to_native())
            .collect(),
        posting_file_ids: archived
            .posting_file_ids
            .iter()
            .map(|x| x.to_native())
            .collect(),
        posting_scores_q16: archived
            .posting_scores_q16
            .iter()
            .map(|x| x.to_native())
            .collect(),
    }
}

fn fx_a_expected_index() -> ExtractedIndex {
    ExtractedIndex {
        terms: vec![
            "auth",
            "check",
            "login",
            "loginmanager",
            "manager",
            "parse",
            "py",
            "token",
            "url",
            "util",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        term_idf_q16: vec![
            30802, 30802, 64280, 64280, 64280, 30802, 8751, 30802, 30802, 64280,
        ],
        posting_offsets: vec![0, 2, 4, 5, 6, 7, 9, 12, 14, 16, 17],
        posting_file_ids: vec![0, 1, 0, 1, 0, 0, 0, 0, 2, 0, 1, 2, 0, 1, 0, 2, 2],
        posting_scores_q16: vec![
            3111, 4708, 3111, 4708, 5521, 4625, 4625, 3111, 5030, 3111, 4708, 5030, 3111, 6184,
            3111, 5030, 5030,
        ],
    }
}

fn fx_b_expected_index() -> ExtractedIndex {
    ExtractedIndex {
        terms: vec![
            "caf\u{00e9}",
            "http",
            "httpserver",
            "parser",
            "py",
            "server",
            "v2",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        term_idf_q16: vec![64280, 64280, 64280, 64280, 8751, 64280, 64280],
        posting_offsets: vec![0, 1, 2, 3, 4, 7, 8, 9],
        posting_file_ids: vec![1, 1, 1, 1, 0, 1, 2, 1, 1],
        posting_scores_q16: vec![3930, 3930, 3930, 2513, 5975, 2513, 5975, 3930, 2513],
    }
}

type PreconditionDoc<'a> = (&'a str, &'a [(&'a str, Option<&'a str>)]);

fn assert_ir_precondition(ir: &GraphIr, expected: &[PreconditionDoc<'_>]) {
    let actual_files: Vec<&str> = ir.files.keys().map(String::as_str).collect();
    let expected_files: Vec<&str> = expected.iter().map(|(f, _)| *f).collect();
    assert_eq!(actual_files, expected_files, "IR file list precondition mismatch");

    for &(rel_path, expected_syms) in expected {
        let mut module_count = 0usize;
        let mut non_module_syms: BTreeSet<(String, Option<String>)> = BTreeSet::new();
        for node in ir.nodes_in_file(rel_path) {
            if node.identity_kind == NodeIdentityKind::Module {
                assert_eq!(node.name, "<module>");
                assert_eq!(node.canonical_key, format!("{rel_path}::<module>#module"));
                module_count += 1;
            } else {
                non_module_syms.insert((node.name.clone(), node.container.clone()));
            }
        }
        assert_eq!(
            module_count, 1,
            "file '{rel_path}' must have exactly 1 module node"
        );
        let expected_set: BTreeSet<(String, Option<String>)> = expected_syms
            .iter()
            .map(|(n, c)| ((*n).to_string(), c.map(str::to_string)))
            .collect();
        assert_eq!(
            non_module_syms, expected_set,
            "IR non-module node precondition mismatch for '{rel_path}'"
        );
    }
}

fn read_validated_index(snap_path: &Path) -> ExtractedIndex {
    let bytes = fs::read(snap_path).unwrap();
    let (_, archived) = validate_framed_snapshot(&bytes, None).unwrap();
    extract_index(archived)
}

fn reframe(mut snap: CsrGraphSnapshot) -> Vec<u8> {
    snap.header.header_checksum = [0u8; 8];
    snap.header.payload_blake3 = [0u8; 32];
    serialize_framed_snapshot(&snap).unwrap().0
}

fn installer_scripts_dir() -> Option<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cand = manifest
        .parent()?
        .parent()?
        .parent()?
        .join("jev-suite-installer")
        .join("scripts");
    if cand.is_dir() {
        Some(cand)
    } else {
        None
    }
}

fn require_external_fixtures() -> bool {
    std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").is_ok_and(|v| v == "1")
}

fn query_sqlite_row(db_path: &Path, sql: &str) -> (i64, i64) {
    let out = Command::new("python3")
        .arg("-c")
        .arg("import sqlite3, sys; db=sqlite3.connect(sys.argv[1]); r=db.execute(sys.argv[2]).fetchone(); print(f'{r[0]}:{r[1]}')")
        .arg(db_path)
        .arg(sql)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sqlite query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);
    let (a, b) = txt.trim().split_once(':').unwrap();
    (a.parse().unwrap(), b.parse().unwrap())
}

fn run_sqlite(db_path: &Path, sql: &str, args: &[String]) {
    let out = Command::new("python3")
        .arg("-c")
        .arg("import sqlite3, sys; db=sqlite3.connect(sys.argv[1]); db.execute(sys.argv[2], sys.argv[3:]); db.commit(); db.close()")
        .arg(db_path)
        .arg(sql)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sqlite update failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn c01_exact_index_fx_a() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    write_fixture_files(&ws, FX_A_FILES);

    let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_ir_precondition(
        cold.graph(),
        &[
            (
                "auth/login.py",
                &[
                    ("LoginManager", None),
                    ("check_token", Some("LoginManager")),
                    ("parse_url", None),
                ],
            ),
            ("auth/token.py", &[("check_token", None)]),
            ("util.py", &[("parse_url", None)]),
        ],
    );

    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        res.outcome,
        PublishOutcome::Published {
            generation_id: 1,
            ..
        }
    ));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let actual = read_validated_index(&layout.snapshot_path(1));
    assert_eq!(actual, fx_a_expected_index());
}

#[test]
fn c01_exact_index_fx_b() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    write_fixture_files(&ws, FX_B_FILES);

    let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_ir_precondition(
        cold.graph(),
        &[
            ("a.py", &[("x", None)]),
            (
                "caf\u{00e9}/HTTPServer.py",
                &[
                    ("HTTPServer", None),
                    ("caf\u{00e9}", None),
                    ("v2_parser", None),
                ],
            ),
            ("x.py", &[]),
        ],
    );

    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        res.outcome,
        PublishOutcome::Published {
            generation_id: 1,
            ..
        }
    ));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let actual = read_validated_index(&layout.snapshot_path(1));
    assert_eq!(actual, fx_b_expected_index());
}

#[test]
fn c02_query_exact_hit() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    write_fixture_files(&ws, FX_A_FILES);

    GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let owned = OwnedCsrView::open_latest(&layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();

    let expected_mod = owned.lookup_symbol("auth/login.py::<module>#module").unwrap().id;
    let expected_score = ((64_280.0_f64 / 65_536.0_f64) * (5_521.0_f64 / 4_095.0_f64)) as f32;

    for view in [&owned as &dyn GraphIndexView, &mmap as &dyn GraphIndexView] {
        let hits = view.search_terms(&["login".to_string()], 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].node_id, expected_mod);
        assert_eq!(hits[0].score.to_bits(), expected_score.to_bits());
    }

    // Ties ordered by ascending NodeId.
    let tmp_tie = TempDir::new().unwrap();
    let ws_tie = tmp_tie.path().join("ws_tie");
    let graphs_tie = tmp_tie.path().join("graphs_tie");
    write_fixture_files(
        &ws_tie,
        &[
            ("a.py", "def shared_name():\n    return 1\n"),
            ("b.py", "def shared_name():\n    return 2\n"),
        ],
    );
    GraphPublisher::publish_worktree(&ws_tie, &graphs_tie, &PublishOptions::default()).unwrap();
    let layout_tie = GraphPublisher::layout_for_worktree(&ws_tie, &graphs_tie).unwrap();
    let tie_view = OwnedCsrView::open_latest(&layout_tie).unwrap();
    let tie_hits = tie_view.search_terms(&["shared".to_string()], 5);
    assert_eq!(tie_hits.len(), 2);
    let mod_a = tie_view.lookup_symbol("a.py::<module>#module").unwrap().id;
    let mod_b = tie_view.lookup_symbol("b.py::<module>#module").unwrap().id;
    assert!(mod_a.0 < mod_b.0);
    assert_eq!(tie_hits[0].score.to_bits(), tie_hits[1].score.to_bits());
    assert_eq!(tie_hits[0].node_id, mod_a);
    assert_eq!(tie_hits[1].node_id, mod_b);
}

#[test]
fn c03_determinism_cold_live_hydrated_owned_mmap() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    write_fixture_files(&ws, FX_A_FILES);

    // 3x rebuild byte-equal + Owned vs Mmap byte-equal.
    let ir0 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let meta = sample_meta(1);
    let (b1, _) = serialize_framed_snapshot(&compile_graph_ir_to_csr(ir0.graph(), meta).unwrap()).unwrap();
    let (b2, _) = serialize_framed_snapshot(&compile_graph_ir_to_csr(ir0.graph(), meta).unwrap()).unwrap();
    let (b3, _) = serialize_framed_snapshot(&compile_graph_ir_to_csr(ir0.graph(), meta).unwrap()).unwrap();
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);

    // Step 1: initial FX-A (cold vs live vs hydrated).
    let mut live = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let r1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();

    let assert_step_equal = |step: &str, live_ir: &GraphIr, ws_dir: &Path, gen_id: u64| {
        let cold = WorkspaceGraphBuilder::build_full_from_dir(ws_dir).unwrap();
        let (cold_bytes, _) =
            serialize_framed_snapshot(&compile_graph_ir_to_csr(cold.graph(), sample_meta(gen_id)).unwrap())
                .unwrap();
        let (live_bytes, _) =
            serialize_framed_snapshot(&compile_graph_ir_to_csr(live_ir, sample_meta(gen_id)).unwrap())
                .unwrap();
        assert_eq!(cold_bytes, live_bytes, "{step}: cold vs live bytes differ");

        let cold_idx = extract_index(validate_framed_snapshot(&cold_bytes, None).unwrap().1);
        let live_idx = extract_index(validate_framed_snapshot(&live_bytes, None).unwrap().1);
        let pub_idx = read_validated_index(&layout.snapshot_path(gen_id));
        assert_eq!(cold_idx, live_idx, "{step}: cold vs live index");
        assert_eq!(cold_idx, pub_idx, "{step}: cold vs hydrated published index");

        let owned = OwnedCsrView::open_latest(&layout).unwrap();
        let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
        for term in &cold_idx.terms {
            assert_eq!(
                owned.search_terms(std::slice::from_ref(term), 10),
                mmap.search_terms(std::slice::from_ref(term), 10),
                "{step}: Owned vs Mmap search_terms mismatch for '{term}'"
            );
        }
    };
    assert_step_equal("initial", live.graph(), &ws, 1);

    // Step 2: add file.
    let invoice_src = b"class Invoice:\n    def total_due(self):\n        return 10\n".to_vec();
    fs::create_dir_all(ws.join("billing")).unwrap();
    fs::write(ws.join("billing/invoice.py"), &invoice_src).unwrap();
    live.apply_changes(
        &BTreeMap::from([("billing/invoice.py".to_string(), invoice_src)]),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
    .unwrap();
    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r2.outcome, PublishOutcome::Published { generation_id: 2, .. }));
    assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_step_equal("add_file", live.graph(), &ws, 2);

    // Step 3: rename symbol in auth/token.py.
    let renamed_src = b"def verify_jwt():\n    return False\n".to_vec();
    fs::write(ws.join("auth/token.py"), &renamed_src).unwrap();
    live.apply_changes(
        &BTreeMap::from([("auth/token.py".to_string(), renamed_src)]),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
    .unwrap();
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r3.outcome, PublishOutcome::Published { generation_id: 3, .. }));
    assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_step_equal("rename_symbol", live.graph(), &ws, 3);

    // Step 4: remove util.py.
    fs::remove_file(ws.join("util.py")).unwrap();
    live.apply_changes(
        &BTreeMap::new(),
        &BTreeSet::from(["util.py".to_string()]),
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
    .unwrap();
    let r4 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(r4.outcome, PublishOutcome::Published { generation_id: 4, .. }));
    assert_eq!(r4.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_step_equal("remove_file", live.graph(), &ws, 4);
}

#[test]
fn c04_empty_and_degenerate() {
    // 1. Empty IR -> empty index.
    let empty_ir = GraphIr::default();
    let empty_snap = compile_graph_ir_to_csr(&empty_ir, sample_meta(1)).unwrap();
    let empty_bytes = reframe(empty_snap);
    let (_, empty_arch) = validate_framed_snapshot(&empty_bytes, None).unwrap();
    assert!(empty_arch.terms.is_empty());
    assert!(empty_arch.term_idf_q16.is_empty());
    assert_eq!(
        empty_arch.posting_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        vec![0]
    );
    assert!(empty_arch.posting_file_ids.is_empty());
    assert!(empty_arch.posting_scores_q16.is_empty());

    // 2. All-short-token corpus (T = 0) -> empty index.
    let mut short_ir = GraphIr::default();
    for (rel, sym) in [("a.z", "x"), ("b.q", "y")] {
        let unk_cap = FileCapability {
            language: "unknown".to_string(),
            analysis_tier: 3,
            parse_status: "ok".to_string(),
            symbol_resolution: "unavailable".to_string(),
            call_graph: "unavailable".to_string(),
            unresolved_references: 0,
        };
        short_ir.files.insert(
            rel.to_string(),
            FileIrSummary {
                rel_path: rel.to_string(),
                module_name: rel.to_string(),
                content_blake3: "0".repeat(64),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: unk_cap,
            },
        );
        let mod_ck = format!("{rel}::<module>#module");
        short_ir.nodes.insert(
            mod_ck.clone(),
            IrNode {
                canonical_key: mod_ck,
                file_path: rel.to_string(),
                module_name: rel.to_string(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: rel.to_string(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            }.into(),
        );
        let sym_ck = format!("{rel}::{sym}#function");
        short_ir.nodes.insert(
            sym_ck.clone(),
            IrNode {
                canonical_key: sym_ck,
                file_path: rel.to_string(),
                module_name: rel.to_string(),
                container: None,
                name: sym.to_string(),
                qualified_name: sym.to_string(),
                kind: "function".to_string(),
                start_line: 2,
                end_line: 2,
                identity_kind: NodeIdentityKind::Symbol,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            }.into(),
        );
    }
    let short_snap = compile_graph_ir_to_csr(&short_ir, sample_meta(2)).unwrap();
    let short_bytes = reframe(short_snap);
    let (_, short_arch) = validate_framed_snapshot(&short_bytes, None).unwrap();
    assert!(short_arch.terms.is_empty());
    assert_eq!(
        short_arch.posting_offsets.iter().map(|x| x.to_native()).collect::<Vec<_>>(),
        vec![0]
    );

    // 3. Files without module node excluded from N (and emit no postings).
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    write_fixture_files(&ws, FX_A_FILES);
    let mut mixed_ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
    let unk_cap = FileCapability {
        language: "unknown".to_string(),
        analysis_tier: 3,
        parse_status: "ok".to_string(),
        symbol_resolution: "unavailable".to_string(),
        call_graph: "unavailable".to_string(),
        unresolved_references: 0,
    };
    for non_doc in ["00_header_note.txt", "notes_only.md"] {
        mixed_ir.files.insert(
            non_doc.to_string(),
            FileIrSummary {
                rel_path: non_doc.to_string(),
                module_name: non_doc.to_string(),
                content_blake3: "0".repeat(64),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: unk_cap.clone(),
            },
        );
        let sym_ck = format!("{non_doc}::ignored_non_doc_symbol#variable");
        mixed_ir.nodes.insert(
            sym_ck.clone(),
            IrNode {
                canonical_key: sym_ck,
                file_path: non_doc.to_string(),
                module_name: non_doc.to_string(),
                container: None,
                name: "ignored_non_doc_symbol".to_string(),
                qualified_name: "ignored_non_doc_symbol".to_string(),
                kind: "variable".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Symbol,
                identity_stability: IrIdentityStability::DurableCanonical,
                has_parse_error: false,
                ast_v2_fp: None,
                resolution_fp: "r".to_string(),
                docstring: None,
            }.into(),
        );
    }
    let mixed_snap = compile_graph_ir_to_csr(&mixed_ir, sample_meta(3)).unwrap();
    let mixed_bytes = reframe(mixed_snap);
    let (_, mixed_arch) = validate_framed_snapshot(&mixed_bytes, None).unwrap();
    let mixed_idx = extract_index(mixed_arch);
    let fxa_exp = fx_a_expected_index();
    assert_eq!(mixed_idx.terms, fxa_exp.terms);
    assert_eq!(mixed_idx.term_idf_q16, fxa_exp.term_idf_q16);
    assert_eq!(mixed_idx.posting_offsets, fxa_exp.posting_offsets);
    assert_eq!(mixed_idx.posting_scores_q16, fxa_exp.posting_scores_q16);
    // File order is: 0=00_header_note.txt, 1=auth/login.py, 2=auth/token.py, 3=notes_only.md, 4=util.py
    let mapped_fids: Vec<u32> = fxa_exp
        .posting_file_ids
        .iter()
        .map(|&old| match old {
            0 => 1,
            1 => 2,
            2 => 4,
            other => panic!("unexpected fid {other}"),
        })
        .collect();
    assert_eq!(mixed_idx.posting_file_ids, mapped_fids);
}

#[test]
fn c05_validator_negatives() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    write_fixture_files(&ws, FX_A_FILES);
    let ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
    let base = compile_graph_ir_to_csr(&ir, sample_meta(1)).unwrap();

    let push_term = |snap: &mut CsrGraphSnapshot, t: &str| -> (u32, u16) {
        let off = snap.string_arena.len() as u32;
        snap.string_arena.extend_from_slice(t.as_bytes());
        (off, t.len() as u16)
    };

    // 1. Unsorted term
    let mut s = base.clone();
    let t_b = push_term(&mut s, "zzz_b");
    let t_a = push_term(&mut s, "aaa_a");
    s.terms = vec![t_b, t_a];
    s.term_idf_q16 = vec![100, 100];
    s.posting_offsets = vec![0, 1, 2];
    s.posting_file_ids = vec![0, 1];
    s.posting_scores_q16 = vec![100, 100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 2. Duplicate term
    let mut s = base.clone();
    let t1 = push_term(&mut s, "dup_term");
    let t2 = push_term(&mut s, "dup_term");
    s.terms = vec![t1, t2];
    s.term_idf_q16 = vec![100, 100];
    s.posting_offsets = vec![0, 1, 2];
    s.posting_file_ids = vec![0, 1];
    s.posting_scores_q16 = vec![100, 100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 3. Empty term
    let mut s = base.clone();
    let t = push_term(&mut s, "");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 4. Term < 2 B
    let mut s = base.clone();
    let t = push_term(&mut s, "x");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 5. Term > 64 B
    let mut s = base.clone();
    let long_term = "a".repeat(65);
    let t = push_term(&mut s, &long_term);
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 6. Term without postings (V2)
    let mut s = base.clone();
    let t = push_term(&mut s, "orphan");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 0];
    s.posting_file_ids.clear();
    s.posting_scores_q16.clear();
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 7. idf_q16 > 1_427_062 (V3')
    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![MAX_TERM_IDF_Q16 + 1];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 8. Unsorted fid
    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 2];
    s.posting_file_ids = vec![1, 0];
    s.posting_scores_q16 = vec![100, 100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::DuplicatePostingFileId { .. })
    ));

    // 9. Duplicate fid
    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 2];
    s.posting_file_ids = vec![0, 0];
    s.posting_scores_q16 = vec![100, 100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::DuplicatePostingFileId { .. })
    ));

    // 10. fid >= file_count
    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![s.files.len() as u32];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 11. fid without module node
    let mut no_mod_ir = GraphIr::default();
    no_mod_ir.files.insert(
        "readme.txt".to_string(),
        FileIrSummary {
            rel_path: "readme.txt".to_string(),
            module_name: "readme".to_string(),
            content_blake3: "0".repeat(64),
            body_fp: "b".to_string(),
            resolution_fp: "r".to_string(),
            resolution_completeness: IrResolutionCompleteness::Complete,
            has_wildcard_import: false,
            parse_error_count: 0,
            capability: FileCapability {
                language: "unknown".to_string(),
                analysis_tier: 3,
                parse_status: "ok".to_string(),
                symbol_resolution: "unavailable".to_string(),
                call_graph: "unavailable".to_string(),
                unresolved_references: 0,
            },
        },
    );
    let mut s = compile_graph_ir_to_csr(&no_mod_ir, sample_meta(1)).unwrap();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidPostings(_))
    ));

    // 12. score > 65520
    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 1];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![MAX_POSTING_SCORE_Q16 + 1];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::PostingScoreOutOfRange { .. })
    ));

    // 13. offsets length mismatch + final offset mismatch
    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidOffsets {
            array: "posting_offsets",
            ..
        })
    ));

    let mut s = base.clone();
    let t = push_term(&mut s, "valid_term");
    s.terms = vec![t];
    s.term_idf_q16 = vec![100];
    s.posting_offsets = vec![0, 2];
    s.posting_file_ids = vec![0];
    s.posting_scores_q16 = vec![100];
    assert!(matches!(
        validate_framed_snapshot(&reframe(s), None),
        Err(SnapshotValidationError::InvalidOffsets {
            array: "posting_offsets",
            ..
        })
    ));

    // POSITIVE ACCEPTANCE: idf_q16 == 0, idf_q16 == 1_427_062, 2B & 64B terms, score == 0 & 65520.
    let mut s = base;
    let t_min = push_term(&mut s, "ab");
    let max_term = "z".repeat(64);
    let t_max = push_term(&mut s, &max_term);
    s.terms = vec![t_min, t_max];
    s.term_idf_q16 = vec![0, MAX_TERM_IDF_Q16];
    s.posting_offsets = vec![0, 1, 2];
    s.posting_file_ids = vec![0, 1];
    s.posting_scores_q16 = vec![0, MAX_POSTING_SCORE_Q16];
    assert!(validate_framed_snapshot(&reframe(s), None).is_ok());
}

#[test]
fn c07_w1_stale_v7_rejected() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    write_fixture_files(&ws, FX_A_FILES);

    // Build genuine v8 IR cache + layout, then plant an authentic pre-L0 empty-index v7 state.
    let r_seed = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        r_seed.outcome,
        PublishOutcome::Published {
            generation_id: 1,
            ..
        }
    ));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let scan =
        scan_workspace_worktree_with_options(&ws, &ScanHooks::default(), ScanOptions::default())
            .unwrap();
    let cold = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let comm = decide_or_recompute_communities(
        cold.graph(),
        None,
        CommunityPolicy::default(),
        &LeidenConfig::default(),
    )
    .unwrap();
    let meta = CsrHeaderMetadata {
        generation_id: 1,
        git_oid_len: scan.digest.git_oid_len,
        git_head_oid: scan.digest.git_head_oid,
        dirty_sig: scan.digest.dirty_sig,
        built_at_unix: 1_764_096_000,
    };
    let mut snap_v7 =
        compile_graph_ir_to_csr_with_communities(cold.graph(), meta, Some(&comm.assignment))
            .unwrap();
    snap_v7.terms.clear();
    snap_v7.term_idf_q16.clear();
    snap_v7.posting_offsets = vec![0];
    snap_v7.posting_file_ids.clear();
    snap_v7.posting_scores_q16.clear();
    let (bytes_v7, hdr_v7) = serialize_framed_snapshot(&snap_v7).unwrap();
    let snap1 = layout.snapshot_path(1);
    #[cfg(unix)]
    fs::set_permissions(&snap1, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&snap1, &bytes_v7).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&snap1, fs::Permissions::from_mode(0o400)).unwrap();

    let manifest_v7 = GraphManifest {
        schema_version: 1,
        generation_id: 1,
        snapshot_file: "snapshots/gen-000001.jev".to_string(),
        format_version: JEVIDX_FORMAT_VERSION,
        abi_flags: CURRENT_ABI_FLAGS,
        builder_semantics_ver: 7,
        payload_blake3: hex::encode(hdr_v7.payload_blake3),
        git_oid_len: scan.digest.git_oid_len,
        git_head_oid_hex: hex::encode(
            &scan.digest.git_head_oid[..usize::from(scan.digest.git_oid_len)],
        ),
        dirty_sig_hex: hex::encode(scan.digest.dirty_sig),
        built_at_unix: hdr_v7.built_at_unix,
        file_count: cold.graph().files.len() as u32,
        node_count: cold.graph().nodes.len() as u32,
        edge_count: snap_v7.out_edges.len() as u32,
        ast_coverage_bps: hdr_v7.ast_coverage_bps,
    };
    #[cfg(unix)]
    fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        &layout.manifest_file,
        manifest_v7.to_bounded_json_bytes().unwrap(),
    )
    .unwrap();
    run_sqlite(
        &layout.ir_cache_file,
        "UPDATE cache_meta SET builder_semantics_ver = ? WHERE id = 1",
        &["7".to_string()],
    );
    assert!(OwnedCsrView::open_latest(&layout)
        .unwrap()
        .search_terms(&["login".to_string()], 5)
        .is_empty());

    // Unchanged-source publish under v8 must reject v7, reset cache, and rebuild gen-2.
    let res = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    match &res.outcome {
        PublishOutcome::Published {
            generation_id,
            manifest,
        } => {
            assert_eq!(*generation_id, 2);
            assert_eq!(manifest.builder_semantics_ver, CURRENT_BUILDER_SEMANTICS_VER);
            assert_eq!(manifest.builder_semantics_ver, 9);
        }
        other => panic!("expected Published upgrade from v7->v8, got {other:?}"),
    }
    assert_eq!(
        res.cache_stats.load_outcome,
        CacheLoadOutcome::IncompatibleReset
    );
    assert_eq!(res.cache_stats.reset_count, 1);
    assert_eq!(
        query_sqlite_row(
            &layout.ir_cache_file,
            "SELECT last_generation_id, builder_semantics_ver FROM cache_meta WHERE id = 1"
        ),
        (2, 9)
    );
    assert!(!layout.snapshot_path(1).exists());
    assert_eq!(
        read_validated_index(&layout.snapshot_path(2)),
        fx_a_expected_index()
    );
}

fn setup_w2_fx_a(ws: &Path, graphs: &Path) -> GraphWorktreeLayout {
    write_fixture_files(ws, FX_A_FILES);
    let r1 = GraphPublisher::publish_worktree(ws, graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        r1.outcome,
        PublishOutcome::Published {
            generation_id: 1,
            ..
        }
    ));
    GraphPublisher::layout_for_worktree(ws, graphs).unwrap()
}

#[test]
fn c07_w2_genuine_v8_reuse_no_rebuild() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    let layout = setup_w2_fx_a(&ws, &graphs);

    let snap1_path = layout.snapshot_path(1);
    let record_a = read_validated_index(&snap1_path);
    assert_eq!(record_a, fx_a_expected_index());

    let manifest_bytes_before = fs::read(&layout.manifest_file).unwrap();
    let manifest_before: GraphManifest =
        serde_json::from_slice(&manifest_bytes_before).unwrap();
    let snap_meta_before = fs::metadata(&snap1_path).unwrap();
    let snap_size_before = snap_meta_before.len();
    let snap_mtime_before = snap_meta_before.modified().unwrap();
    #[cfg(unix)]
    let snap_id_before = (snap_meta_before.dev(), snap_meta_before.ino());
    let cache_row_before = query_sqlite_row(
        &layout.ir_cache_file,
        "SELECT last_generation_id, builder_semantics_ver FROM cache_meta WHERE id = 1",
    );
    assert_eq!(cache_row_before, (1, 9));

    let r2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    match &r2.outcome {
        PublishOutcome::ReusedExisting {
            generation_id,
            manifest,
        } => {
            assert_eq!(*generation_id, 1);
            assert_eq!(manifest.builder_semantics_ver, 9);
            assert_eq!(manifest.payload_blake3, manifest_before.payload_blake3);
        }
        other => panic!("expected ReusedExisting gen 1, got {other:?}"),
    }
    assert_eq!(r2.cache_stats.load_outcome, CacheLoadOutcome::Bypassed);
    assert_eq!(r2.cache_stats.files_reparsed, 0);
    assert_eq!(r2.cache_stats.files_reresolved, 0);

    assert_eq!(fs::read(&layout.manifest_file).unwrap(), manifest_bytes_before);
    assert!(!layout.snapshot_path(2).exists());
    let snap_meta_after = fs::metadata(&snap1_path).unwrap();
    assert_eq!(snap_meta_after.len(), snap_size_before);
    assert_eq!(snap_meta_after.modified().unwrap(), snap_mtime_before);
    #[cfg(unix)]
    assert_eq!(
        (snap_meta_after.dev(), snap_meta_after.ino()),
        snap_id_before
    );
    assert_eq!(
        query_sqlite_row(
            &layout.ir_cache_file,
            "SELECT last_generation_id, builder_semantics_ver FROM cache_meta WHERE id = 1"
        ),
        cache_row_before
    );

    let record_b = read_validated_index(&snap1_path);
    assert_eq!(record_b, record_a);
    assert_eq!(record_b, fx_a_expected_index());
}

#[test]
fn c07_w3_ir_cache_v8_hit() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    let layout = setup_w2_fx_a(&ws, &graphs);

    let r_reuse = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        r_reuse.outcome,
        PublishOutcome::ReusedExisting {
            generation_id: 1,
            ..
        }
    ));

    // Body-only edit to util.py -> Hit, reset_count == 0, files_reparsed == 1, generation 2.
    fs::write(ws.join("util.py"), "def parse_url():\n    return 3\n").unwrap();
    let r3 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(
        r3.outcome,
        PublishOutcome::Published {
            generation_id: 2,
            ..
        }
    ));
    assert_eq!(r3.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert_eq!(r3.cache_stats.reset_count, 0);
    assert_eq!(r3.cache_stats.files_reparsed, 1);
    assert_eq!(
        read_validated_index(&layout.snapshot_path(2)),
        fx_a_expected_index()
    );
}

#[test]
fn c08_resource_counts() {
    // 1. FX-A exact counts: T = 22, V = 10, P = 17.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    write_fixture_files(&ws, FX_A_FILES);
    let ir = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
    let snap = compile_graph_ir_to_csr(&ir, sample_meta(1)).unwrap();
    let bytes = reframe(snap);
    let (_, archived) = validate_framed_snapshot(&bytes, None).unwrap();

    let v = archived.terms.len();
    let p = archived.posting_file_ids.len();
    let t_fx_a = 22usize;
    assert_eq!(v, 10);
    assert_eq!(p, 17);
    assert_eq!(archived.posting_offsets.last().unwrap().to_native(), p as u32);
    assert!(p <= t_fx_a);
    assert!(v <= p);

    // 2. External corpus (jev-suite-installer/scripts) size delta and invariant check.
    if let Some(scripts) = installer_scripts_dir() {
        let g2 = tmp.path().join("graphs_installer");
        let r2 = GraphPublisher::publish_worktree_with_scan_options(
            &scripts,
            &g2,
            &PublishOptions::default(),
            &mut priornoesis_graph::publish::PublishHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_PYTHON,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(matches!(
            r2.outcome,
            PublishOutcome::Published {
                generation_id: 1,
                ..
            }
        ));
        let l2 = GraphPublisher::layout_for_worktree(&scripts, &g2).unwrap();
        let snap_path = l2.snapshot_path(1);
        let pop_bytes = fs::read(&snap_path).unwrap();
        let (_, pop_arch) = validate_framed_snapshot(&pop_bytes, None).unwrap();
        let ext_v = pop_arch.terms.len();
        let ext_p = pop_arch.posting_file_ids.len();
        assert!(ext_v > 0);
        assert!(ext_p > 0);
        assert!(ext_v <= ext_p);
        assert_eq!(
            pop_arch.posting_offsets.last().unwrap().to_native() as usize,
            ext_p
        );
        assert!((pop_bytes.len() as u64) <= MAX_SNAPSHOT_BYTES);

        // Compute exact T and an empty-index baseline with identical communities for snapshot byte delta.
        let ir2 = priornoesis_graph::PythonGraphBuilder::try_build_full_from_dir(&scripts)
            .unwrap()
            .into_graph();
        let comm2 = decide_or_recompute_communities(
            &ir2,
            None,
            CommunityPolicy::default(),
            &LeidenConfig::default(),
        )
        .unwrap();
        let mut empty_snap = compile_graph_ir_to_csr_with_communities(
            &ir2,
            sample_meta(1),
            Some(&comm2.assignment),
        )
        .unwrap();
        let arena_keep = pop_arch.string_arena.len().saturating_sub(
            pop_arch
                .terms
                .iter()
                .map(|pair| pair.1.to_native() as usize)
                .sum::<usize>(),
        );
        empty_snap.string_arena.truncate(arena_keep);
        empty_snap.terms.clear();
        empty_snap.term_idf_q16.clear();
        empty_snap.posting_offsets = vec![0];
        empty_snap.posting_file_ids.clear();
        empty_snap.posting_scores_q16.clear();
        let empty_bytes = reframe(empty_snap);
        let delta_bytes = pop_bytes.len().saturating_sub(empty_bytes.len());
        let term_arena_bytes: usize = pop_arch
            .terms
            .iter()
            .map(|pair| pair.1.to_native() as usize)
            .sum();
        assert!(pop_bytes.len() > empty_bytes.len());

        // Count T directly on IR fields F1-F3 via the contract rule (verified against P <= T).
        let mut ext_t = 0usize;
        for rel_path in ir2.files.keys() {
            let mut count_str = |s: &str| {
                let mut cur_start: Option<usize> = None;
                let mut chars: Vec<(usize, char)> = Vec::new();
                let mut count_run = |run: &str, chs: &[(usize, char)]| {
                    let mut parts = 1usize;
                    let mut p_start = 0usize;
                    let base = chs[0].0;
                    for i in 1..chs.len() {
                        let c = chs[i].1;
                        let prev = chs[i - 1].1;
                        let next_l = chs.get(i + 1).is_some_and(|(_, nc)| nc.is_ascii_lowercase());
                        if c.is_ascii_uppercase()
                            && (prev.is_ascii_lowercase()
                                || (prev.is_ascii_uppercase() && next_l))
                        {
                            let brk = chs[i].0 - base;
                            if (2..=64).contains(&(brk - p_start)) {
                                ext_t += 1;
                            }
                            p_start = brk;
                            parts += 1;
                        }
                    }
                    if (2..=64).contains(&(run.len() - p_start)) {
                        ext_t += 1;
                    }
                    if parts > 1 && (2..=64).contains(&run.len()) {
                        ext_t += 1;
                    }
                };
                for (i, ch) in s.char_indices() {
                    if ch.is_alphanumeric() {
                        if cur_start.is_none() {
                            cur_start = Some(i);
                        }
                        chars.push((i, ch));
                    } else if let Some(st) = cur_start.take() {
                        count_run(&s[st..i], &chars);
                        chars.clear();
                    }
                }
                if let Some(st) = cur_start {
                    count_run(&s[st..], &chars);
                }
            };
            count_str(rel_path);
            for node in ir2.nodes_in_file(rel_path) {
                if node.identity_kind != NodeIdentityKind::Module {
                    count_str(&node.name);
                    if let Some(ref c) = node.container {
                        count_str(c);
                    }
                }
            }
        }
        assert!(ext_p <= ext_t);
        println!(
            "C08_EXTERNAL_CORPUS: V={ext_v} P={ext_p} T={ext_t} populated_bytes={} empty_index_bytes={} delta_bytes={delta_bytes} term_arena_bytes={term_arena_bytes}",
            pop_bytes.len(),
            empty_bytes.len()
        );
    } else if require_external_fixtures() {
        panic!("JEV_REQUIRE_EXTERNAL_FIXTURES=1 but jev-suite-installer/scripts missing");
    }

    // 3. RC5 publication fail-closed preservation via IndexLimitExceeded.
    let ws_rc5 = tmp.path().join("ws_rc5");
    let graphs_rc5 = tmp.path().join("graphs_rc5");
    write_fixture_files(&ws_rc5, FX_A_FILES);
    GraphPublisher::publish_worktree(&ws_rc5, &graphs_rc5, &PublishOptions::default()).unwrap();
    let l_rc5 = GraphPublisher::layout_for_worktree(&ws_rc5, &graphs_rc5).unwrap();
    let manifest_before = fs::read(&l_rc5.manifest_file).unwrap();
    let snap1_before = fs::read(l_rc5.snapshot_path(1)).unwrap();

    let too_long_sym = "x".repeat(70_000);
    fs::write(
        ws_rc5.join("util.py"),
        format!("def {too_long_sym}():\n    return 2\n"),
    )
    .unwrap();
    let err = GraphPublisher::publish_worktree(&ws_rc5, &graphs_rc5, &PublishOptions::default())
        .unwrap_err();
    assert!(matches!(
        err,
        PublishError::CsrBuild(CsrBuildError::IndexLimitExceeded { .. })
    ));
    assert_eq!(fs::read(&l_rc5.manifest_file).unwrap(), manifest_before);
    assert_eq!(fs::read(l_rc5.snapshot_path(1)).unwrap(), snap1_before);
    assert!(!l_rc5.snapshot_path(2).exists());
}
