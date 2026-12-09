//! GRAPH-RC-01: incremental Rust resolution must not depend on insertion/update history when a
//! crate-name-rooted path (integration test `use my_crate::..` or a local workspace dependency) is
//! resolved while the target package's library root is absent.
#![cfg(feature = "lang-rust")]

use priornoesis_graph::csr::{compile_graph_ir_to_csr_with_communities, serialize_framed_snapshot, CsrHeaderMetadata};
use priornoesis_graph::ir::{GraphIr, UnresolvedRefReason};
use priornoesis_graph::ir_cache::CacheLoadOutcome;
use priornoesis_graph::leiden::{detect_communities, LeidenConfig};
use priornoesis_graph::publish::{GraphPublisher, PublishOptions};
use priornoesis_graph::workspace_ir::WorkspaceGraphBuilder;
use priornoesis_graph::{GraphIndexView, MmapCsrView, RelationKind};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

type Files = BTreeMap<String, Vec<u8>>;
type Order = Vec<(String, Vec<u8>)>;

const MANIFEST: &str = "[package]\nname = \"demo-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const LIB: &str = "pub mod helpers;\npub fn existing() -> u32 { 1 }\n";
const HELPERS: &str = "pub fn later_fn() -> u32 { 2 }\n";
const TEST_IT: &str = "use demo_crate::helpers::later_fn;\n#[test]\nfn t() { assert_eq!(later_fn(), 2); }\n";
const LATER: &str = "src/helpers.rs::later_fn#function";

fn files(entries: &[(&str, &str)]) -> Files {
    entries.iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect()
}

fn manifests(m: &str) -> Files {
    files(&[("Cargo.toml", m)])
}

fn full(srcs: &Files, mans: &Files) -> GraphIr {
    WorkspaceGraphBuilder::build_full_from_map_with_manifests(srcs, mans).unwrap().graph().clone()
}

fn incremental(order: &[(String, Vec<u8>)], mans: &Files) -> GraphIr {
    let mut b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&BTreeMap::new(), mans).unwrap();
    for (k, v) in order {
        let mut batch = BTreeMap::new();
        batch.insert(k.clone(), v.clone());
        b.apply_changes(&batch, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    }
    b.graph().clone()
}

fn orders(srcs: &Files) -> Vec<(&'static str, Order)> {
    let fwd: Vec<_> = srcs.clone().into_iter().collect();
    let rev: Vec<_> = srcs.clone().into_iter().rev().collect();
    let mut tests_first: Vec<_> = fwd.iter().filter(|(k, _)| k.contains("tests/")).cloned().collect();
    tests_first.extend(fwd.iter().filter(|(k, _)| !k.contains("tests/")).cloned());
    vec![("forward", fwd), ("reverse", rev), ("tests_first", tests_first)]
}

fn csr(g: &GraphIr) -> Vec<u8> {
    let meta = CsrHeaderMetadata { generation_id: 1, git_oid_len: 0, git_head_oid: [0; 32], dirty_sig: [0xAB; 16], built_at_unix: 1_764_096_000 };
    let c = detect_communities(g, &LeidenConfig::default()).unwrap();
    serialize_framed_snapshot(&compile_graph_ir_to_csr_with_communities(g, meta, Some(&c)).unwrap()).unwrap().0
}

fn has_edge(g: &GraphIr, src_file: &str, dst: &str, rel: RelationKind) -> bool {
    g.edges.iter().any(|e| e.relation == rel && e.dst == dst && e.src.starts_with(&format!("{src_file}::")))
}

fn missing_import(g: &GraphIr, file: &str, needle: &str) -> bool {
    g.unresolved_references.iter().any(|u| {
        u.file == file && u.raw_target.contains(needle) && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    })
}

/// G10: dependency/capability consistency of a graph against its own content.
fn assert_consistent(g: &GraphIr, ctx: &str) {
    g.validate_invariants().unwrap_or_else(|e| panic!("{ctx}: invariants {e:?}"));
    for (f, deps) in &g.dependencies.forward_deps {
        for d in deps {
            assert!(g.dependencies.reverse_deps.get(d).is_some_and(|r| r.contains(f)), "{ctx}: reverse dep {d} <- {f} missing");
        }
    }
    for (f, s) in &g.files {
        let n = g.unresolved_references.iter().filter(|u| &u.file == f).count();
        assert_eq!(s.capability.unresolved_references as usize, n, "{ctx}: capability.unresolved_references mismatch for {f}");
    }
}

fn final_state() -> Files {
    files(&[("src/lib.rs", LIB), ("src/helpers.rs", HELPERS), ("tests/it.rs", TEST_IT)])
}

#[test]
fn g1_dir_and_map_same_file_set_agree_and_g3_csr() {
    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path();
    fs::write(ws.join("Cargo.toml"), MANIFEST).unwrap();
    for (k, v) in final_state() {
        fs::create_dir_all(ws.join(&k).parent().unwrap()).unwrap();
        fs::write(ws.join(&k), v).unwrap();
    }
    let dir = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap().graph().clone();
    let map = full(&final_state(), &manifests(MANIFEST));
    assert_eq!(dir, map, "G1");
    assert_eq!(csr(&dir), csr(&map), "G3");
}

#[test]
fn g2_g3_g10_all_orders_converge_with_crate_root_later() {
    let srcs = final_state();
    let mans = manifests(MANIFEST);
    let base = full(&srcs, &mans);
    assert!(has_edge(&base, "tests/it.rs", LATER, RelationKind::ImportsFrom), "full build must import later_fn");
    assert!(has_edge(&base, "tests/it.rs", LATER, RelationKind::Calls), "full build must call later_fn");
    assert!(!missing_import(&base, "tests/it.rs", "demo_crate::helpers"), "full build must resolve the import");
    assert_consistent(&base, "full");
    for (name, ord) in orders(&srcs) {
        let g = incremental(&ord, &mans);
        assert_eq!(g, base, "G2 {name}: incremental GraphIr must equal full build");
        assert_eq!(csr(&g), csr(&base), "G3 {name}: framed CSR must equal full build");
        assert_consistent(&g, name);
    }
}

#[test]
fn g4_g5_unresolved_until_root_added_then_resolves_without_touch() {
    let mans = manifests(MANIFEST);
    // G4: target genuinely absent -> stays unresolved, no edge.
    let only_test = files(&[("tests/it.rs", TEST_IT)]);
    let mut b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&only_test, &mans).unwrap();
    assert!(missing_import(b.graph(), "tests/it.rs", "demo_crate::helpers::later_fn"), "G4 unresolved while absent");
    assert!(!b.graph().edges.iter().any(|e| e.dst.starts_with("src/")), "G4 no edge into absent library");
    // G5a: add root + module in one batch; dependent bytes unchanged and not in the batch.
    let rep = b
        .apply_changes(&files(&[("src/lib.rs", LIB), ("src/helpers.rs", HELPERS)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(!rep.reparsed_files.contains("tests/it.rs"), "dependent must not be re-parsed (bytes unchanged)");
    let g = b.graph().clone();
    assert!(has_edge(&g, "tests/it.rs", LATER, RelationKind::ImportsFrom), "G5 ImportsFrom after root added");
    assert!(has_edge(&g, "tests/it.rs", LATER, RelationKind::Calls), "G5 Calls after root added");
    assert!(g.dependencies.forward_deps.get("tests/it.rs").is_some_and(|d| d.contains("src/helpers.rs")), "G5 forward dep");
    assert!(g.dependencies.reverse_deps.get("src/helpers.rs").is_some_and(|d| d.contains("tests/it.rs")), "G5 reverse dep");
    assert_eq!(g, full(&final_state(), &mans), "G5 equals full build of final state");
    assert_consistent(&g, "G5a");
    // G5b: root first, module in a later batch.
    let mut b2 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&only_test, &mans).unwrap();
    b2.apply_changes(&files(&[("src/lib.rs", LIB)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    b2.apply_changes(&files(&[("src/helpers.rs", HELPERS)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert_eq!(b2.graph(), &full(&final_state(), &mans), "G5b two-step equals full build");
}

#[test]
fn g6_existing_root_module_addition_still_correct() {
    let mans = manifests(MANIFEST);
    let start = files(&[("src/lib.rs", "pub fn existing() -> u32 { 1 }\n"), ("tests/it.rs", TEST_IT)]);
    let mut b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&start, &mans).unwrap();
    assert!(missing_import(b.graph(), "tests/it.rs", "demo_crate::helpers::later_fn"));
    b.apply_changes(&files(&[("src/lib.rs", LIB), ("src/helpers.rs", HELPERS)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert_eq!(b.graph(), &full(&final_state(), &mans), "G6");
    assert!(has_edge(b.graph(), "tests/it.rs", LATER, RelationKind::Calls));
}

#[test]
fn g7_root_removal_and_readdition_never_keep_stale_resolution() {
    let mans = manifests(MANIFEST);
    let mut b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&final_state(), &mans).unwrap();
    let removed: BTreeSet<String> = ["src/lib.rs".to_string(), "src/helpers.rs".to_string()].into();
    b.apply_changes(&BTreeMap::new(), &removed, &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let only_test = files(&[("tests/it.rs", TEST_IT)]);
    assert_eq!(b.graph(), &full(&only_test, &mans), "G7 after removal equals full build of reduced state");
    assert!(!b.graph().edges.iter().any(|e| e.dst.starts_with("src/")), "G7 no stale edge into removed root");
    b.apply_changes(&files(&[("src/lib.rs", LIB), ("src/helpers.rs", HELPERS)]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert_eq!(b.graph(), &full(&final_state(), &mans), "G7 re-addition equals full build");
    // Remove only the module (root stays): dependent must lose the edge.
    let only_helpers: BTreeSet<String> = ["src/helpers.rs".to_string()].into();
    b.apply_changes(&files(&[("src/lib.rs", "pub fn existing() -> u32 { 1 }\n")]), &only_helpers, &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let reduced = files(&[("src/lib.rs", "pub fn existing() -> u32 { 1 }\n"), ("tests/it.rs", TEST_IT)]);
    assert_eq!(b.graph(), &full(&reduced, &mans), "G7 module removal equals full build");
}

const WS_ROOT: &str = "[workspace]\nmembers = [\"app\", \"lib_b\", \"lib_c\"]\n";
const APP_MANIFEST: &str = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_b = { path = \"../lib_b\" }\n";
const B_MANIFEST: &str = "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const C_MANIFEST: &str = "[package]\nname = \"lib_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const APP_LIB: &str = "use lib_b::thing;\nuse serde::Serialize;\npub fn run() -> u32 { thing() }\n";

fn ws_manifests() -> Files {
    files(&[("Cargo.toml", WS_ROOT), ("app/Cargo.toml", APP_MANIFEST), ("lib_b/Cargo.toml", B_MANIFEST), ("lib_c/Cargo.toml", C_MANIFEST)])
}

#[test]
fn g8_multi_package_local_dep_later_and_external_stays_unresolved() {
    let mans = ws_manifests();
    let fin = files(&[("app/src/lib.rs", APP_LIB), ("lib_b/src/lib.rs", "pub fn thing() -> u32 { 7 }\n"),
                      ("lib_c/src/lib.rs", "pub fn thing() -> u32 { 9 }\n")]);
    let base = full(&fin, &mans);
    assert!(has_edge(&base, "app/src/lib.rs", "lib_b/src/lib.rs::thing#function", RelationKind::Calls), "resolves to lib_b");
    assert!(!base.edges.iter().any(|e| e.src.starts_with("app/") && e.dst.starts_with("lib_c/")), "no cross-package false resolution to lib_c");
    assert!(missing_import(&base, "app/src/lib.rs", "serde::Serialize"), "external import stays unresolved");
    for (name, ord) in orders(&fin) {
        assert_eq!(incremental(&ord, &mans), base, "G8 {name}");
    }
    // dependency root added after the dependent (lib_c present throughout)
    let mut b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &files(&[("app/src/lib.rs", APP_LIB), ("lib_c/src/lib.rs", "pub fn thing() -> u32 { 9 }\n")]), &mans).unwrap();
    assert!(missing_import(b.graph(), "app/src/lib.rs", "lib_b::thing"));
    b.apply_changes(&files(&[("lib_b/src/lib.rs", "pub fn thing() -> u32 { 7 }\n")]), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert_eq!(b.graph(), &base, "G8 local dependency root later equals full build");
    assert_consistent(b.graph(), "G8");
}

#[test]
fn g9_hyphenated_package_and_explicit_lib_path_identity_preserved() {
    // Root-level item in an explicit [lib] path root (child-module resolution under a non-lib.rs root
    // is a separate pre-existing semantic, intentionally not exercised here).
    let man = "[package]\nname = \"demo-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"src/core.rs\"\n";
    let mans = manifests(man);
    let core = "pub fn later_fn() -> u32 { 2 }\n";
    let test_it = "use demo_crate::later_fn;\n#[test]\nfn t() { assert_eq!(later_fn(), 2); }\n";
    let key = "src/core.rs::later_fn#function";
    let fin = files(&[("src/core.rs", core), ("tests/it.rs", test_it)]);
    let base = full(&fin, &mans);
    assert!(has_edge(&base, "tests/it.rs", key, RelationKind::Calls), "explicit [lib] path + hyphen->underscore crate name resolves");
    // src/lib.rs must NOT act as the library root when [lib] path points elsewhere (both files present).
    let decoy = "pub fn later_fn() -> u32 { 3 }\n";
    let both = files(&[("src/core.rs", core), ("src/lib.rs", decoy), ("tests/it.rs", test_it)]);
    let g_both = full(&both, &mans);
    assert!(has_edge(&g_both, "tests/it.rs", key, RelationKind::Calls), "explicit root wins");
    assert!(!g_both.edges.iter().any(|e| e.src.starts_with("tests/") && e.dst.starts_with("src/lib.rs")), "decoy src/lib.rs not used");
    // Only orders where the explicit root exists before its dependent are valid states: an explicit
    // [lib] path naming an absent file is rejected by full builds too (pre-existing DependencyFileMissing).
    let fwd: Vec<_> = both.clone().into_iter().collect();
    assert_eq!(incremental(&fwd, &mans), g_both, "G9 decoy forward");
    // The un-normalized package name is not a valid crate path.
    let g_hy = full(&files(&[("src/core.rs", core), ("tests/it.rs", "use demo-crate;\n")]), &mans);
    assert!(!g_hy.edges.iter().any(|e| e.src.starts_with("tests/") && e.dst.starts_with("src/")));
    let fwd: Vec<_> = fin.clone().into_iter().collect();
    assert_eq!(incremental(&fwd, &mans), base, "G9 forward");
}

#[test]
fn g2_live_jev_core_corpus_same_input_order_equivalence() {
    // Same-input equivalence on the evolving production corpus (no corpus-dependent counts asserted).
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("priornoesis-core");
    let mut srcs = Files::new();
    let mut mans = Files::new();
    fn walk(root: &Path, dir: &Path, s: &mut Files, m: &mut Files) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                if rel != "target" {
                    walk(root, &p, s, m);
                }
            } else if rel == "Cargo.toml" {
                m.insert(rel, fs::read(&p).unwrap());
            } else if rel.ends_with(".rs") {
                s.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    assert!(core.join("Cargo.toml").is_file() && core.join("src/lib.rs").is_file(), "fixture root must exist: {}", core.display());
    walk(&core, &core, &mut srcs, &mut mans);
    let base = full(&srcs, &mans);
    for (name, ord) in orders(&srcs) {
        let g = incremental(&ord, &mans);
        assert_eq!(g, base, "live corpus {name}");
        assert_eq!(csr(&g), csr(&base), "live corpus CSR {name}");
    }
}

fn write_ws(ws: &Path, entries: &[(&str, &str)]) {
    for (k, v) in entries {
        fs::create_dir_all(ws.join(k).parent().unwrap()).unwrap();
        fs::write(ws.join(k), v).unwrap();
    }
}

fn later_fn_callers(ws: &Path, graphs: &Path) -> BTreeSet<String> {
    let layout = GraphPublisher::layout_for_worktree(ws, graphs).unwrap();
    // SAFETY: snapshot files are owned by this test's private temp dir and not mutated while mapped.
    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let node = view.lookup_symbol(LATER).expect("later_fn node published");
    view.incoming_edges(node.id)
        .into_iter()
        .filter(|e| e.relation == RelationKind::Calls)
        .filter_map(|e| view.node_by_id(e.src).map(|n| n.canonical_key))
        .collect()
}

#[test]
fn g11_warm_publisher_converges_with_cold_after_root_later() {
    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    write_ws(&ws, &[("Cargo.toml", MANIFEST), ("src/main.rs", "fn main() {}\n"), ("tests/it.rs", TEST_IT)]);
    let gw = tmp.path().join("graphs_warm");
    GraphPublisher::publish_worktree(&ws, &gw, &PublishOptions::default()).unwrap();
    let test_bytes = fs::read(ws.join("tests/it.rs")).unwrap();
    write_ws(&ws, &[("src/lib.rs", LIB), ("src/helpers.rs", HELPERS)]);
    let warm = GraphPublisher::publish_worktree(&ws, &gw, &PublishOptions::default()).unwrap();
    assert_eq!(warm.cache_stats.load_outcome, CacheLoadOutcome::Hit, "real warm IR-cache Hit");
    assert_eq!(fs::read(ws.join("tests/it.rs")).unwrap(), test_bytes, "dependent bytes unchanged");
    let gc = tmp.path().join("graphs_cold");
    GraphPublisher::publish_worktree(&ws, &gc, &PublishOptions::default()).unwrap();
    let warm_callers = later_fn_callers(&ws, &gw);
    let cold_callers = later_fn_callers(&ws, &gc);
    assert!(warm_callers.contains("tests/it.rs::t#function"), "warm published graph has typed Calls edge: {warm_callers:?}");
    assert_eq!(warm_callers, cold_callers, "warm vs cold typed callers");
}
