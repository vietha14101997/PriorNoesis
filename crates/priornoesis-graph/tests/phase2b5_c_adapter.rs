#![cfg(feature = "lang-c")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use priornoesis_graph::c_lang::{c_thread_parse_stats, reset_c_thread_parse_stats};
use priornoesis_graph::csr::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, FileKind, OwnedCsrView,
    SnapshotValidationError,
};
use priornoesis_graph::ir::{IrIdentityStability, IrResolutionCompleteness, UnresolvedRefKind, UnresolvedRefReason};
use priornoesis_graph::ir_cache::CacheLoadOutcome;
use priornoesis_graph::publish::{GraphPublisher, PublishOptions, PublishOutcome};
use priornoesis_graph::scanner::{
    enabled_implemented_langs_mask, is_c_source_admitted, scan_workspace_worktree_with_options,
    ScanHooks, ScanOptions, LANG_MASK_C, LANG_MASK_CPP,
};
use priornoesis_graph::{
    descriptor_for, CGraphBuilder, Confidence, GraphIndexView, LanguageId,
    LanguageSupportStatus, MmapCsrView, RelationKind, UnifiedSymbolResolver, WorkspaceGraphBuilder,
};
use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, SymbolKey};
use tempfile::TempDir;

fn has_call_edge(g: &priornoesis_graph::GraphIr, src: &str, dst: &str) -> bool {
    g.edges
        .iter()
        .any(|e| e.src == src && e.dst == dst && e.relation == RelationKind::Calls)
}

fn has_import_edge(g: &priornoesis_graph::GraphIr, src_file: &str, dst_file: &str) -> bool {
    let src = format!("{src_file}::<module>#module");
    let dst = format!("{dst_file}::<module>#module");
    g.edges
        .iter()
        .any(|e| e.src == src && e.dst == dst && e.relation == RelationKind::ImportsFrom)
}

fn assert_five_way_lifecycle_equality(
    ws: &Path,
    mut inc: CGraphBuilder,
    upd: &BTreeMap<String, Vec<u8>>,
    rem: &BTreeSet<String>,
) {
    let cold_before = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
    let graphs_dir = ws.parent().unwrap().join(format!(
        "graphs_{}",
        ws.file_name().unwrap().to_string_lossy()
    ));
    let _ = fs::remove_dir_all(&graphs_dir);
    let pub1 = GraphPublisher::publish_worktree_with_scan_options(
        ws,
        &graphs_dir,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_C,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(pub1.outcome, PublishOutcome::Published { .. }));
    assert_eq!(pub1.cache_stats.load_outcome, CacheLoadOutcome::ColdMiss);

    // Apply disk + incremental mutations
    for r in rem {
        let _ = fs::remove_file(ws.join(r));
    }
    for (k, v) in upd {
        let p = ws.join(k);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, v).unwrap();
    }

    inc.apply_changes(upd, rem).unwrap();

    // Hydrated publish (CacheLoadOutcome::Hit + incremental mutation) must equal fresh cold!
    reset_c_thread_parse_stats();
    let pub2 = GraphPublisher::publish_worktree_with_scan_options(
        ws,
        &graphs_dir,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_C,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(pub2.cache_stats.load_outcome, CacheLoadOutcome::Hit);
    assert!(matches!(pub2.outcome, PublishOutcome::Published { .. }));
    assert_ne!(cold_before.graph(), &priornoesis_graph::GraphIr::default());

    let fresh_cold = WorkspaceGraphBuilder::build_full_from_dir(ws).unwrap();
    let mut disk_map = BTreeMap::new();
    for ent in fs::read_dir(ws).unwrap() {
        let ent = ent.unwrap();
        let p = ent.path();
        if p.is_file() {
            let rel = p.file_name().unwrap().to_string_lossy().to_string();
            disk_map.insert(rel, fs::read(&p).unwrap());
        }
    }
    let fresh_c_cold = CGraphBuilder::build_from_sources(&disk_map);
    assert_eq!(inc.graph(), fresh_c_cold.graph());

    let layout = GraphPublisher::layout_for_worktree(ws, &graphs_dir).unwrap();
    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(view.node_count() as usize, fresh_cold.graph().nodes.len());
}

#[test]
fn c_c01_source_admission_h1_strict_exclusions_and_cmake_build() {
    assert!(is_c_source_admitted("a.c", b"int main(void) { return 0; }\n"));
    assert!(is_c_source_admitted("a.h", b"int foo(int x);\n"));
    // Uppercase and C++ extensions rejected
    assert!(!is_c_source_admitted("A.C", b"int main(void) { return 0; }\n"));
    assert!(!is_c_source_admitted("A.H", b"int foo(int x);\n"));
    assert!(!is_c_source_admitted("a.cpp", b"int foo() { return 0; }\n"));
    assert!(!is_c_source_admitted("a.hpp", b"int foo();\n"));
    // H1-strict rejects C++ / polyglot markers outside comments & strings, including line-spliced
    assert!(!is_c_source_admitted("poly.h", b"#ifdef __cplusplus\nextern \"C\" {\n#endif\nint f(void);\n"));
    assert!(!is_c_source_admitted("cls.h", b"class Foo { int x; };\n"));
    assert!(!is_c_source_admitted("ns.h", b"namespace a { int f(); }\n"));
    assert!(!is_c_source_admitted("tpl.h", b"template <typename T> struct S {};\n"));
    assert!(!is_c_source_admitted("scope.h", b"int x = a::b;\n"));
    assert!(!is_c_source_admitted("spliced.h", b"cl\\\nass Foo {};\n"));
    assert!(!is_c_source_admitted("trigraph.h", b"??=include <stdio.h>\n"));
    assert!(!is_c_source_admitted("digraph.h", b"int a<::> = <%1%>;\n"));
    assert!(!is_c_source_admitted("unterm.h", b"/* unterminated\nint f(void);\n"));
    assert!(!is_c_source_admitted("bom.c", b"\xEF\xBB\xBFint f(void) { return 0; }\n"));
    // Comments and string literals with C++ words are fine
    assert!(is_c_source_admitted(
        "clean.h",
        b"/* class namespace __cplusplus */\nconst char *msg(void); // extern \"C\"\n"
    ));

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    fs::create_dir_all(ws.join("cmake-build-debug")).unwrap();
    fs::create_dir_all(ws.join("build")).unwrap();
    fs::create_dir_all(ws.join("out")).unwrap();
    fs::write(ws.join("main.c"), "int ok(void) { return 1; }\n").unwrap();
    fs::write(ws.join("cmake-build-debug/gen.c"), "int gen(void) { return 2; }\n").unwrap();
    fs::write(ws.join("cmake-build-debug/keep.py"), "def py_ok():\n    return 1\n").unwrap();
    fs::write(ws.join("build/b.c"), "int b_fn(void) { return 3; }\n").unwrap();
    fs::write(ws.join("out/o.c"), "int o_fn(void) { return 4; }\n").unwrap();
    fs::write(ws.join("cpp.h"), "class CppOnly {};\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(ws.join("main.c"), ws.join("sym.c")).unwrap();

    let snap = scan_workspace_worktree_with_options(
        ws,
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_C | priornoesis_graph::scanner::LANG_MASK_PYTHON,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(snap.sources.contains_key("main.c"));
    assert!(snap.sources.contains_key("build/b.c"));
    assert!(snap.sources.contains_key("out/o.c"));
    assert!(!snap.sources.contains_key("cmake-build-debug/gen.c"));
    assert!(!snap.sources.contains_key("cpp.h"));
    assert!(!snap.sources.contains_key("sym.c"));
    #[cfg(feature = "lang-python")]
    assert!(snap.sources.contains_key("cmake-build-debug/keep.py"));
}

#[test]
fn c_c02_physical_identity_anchors_namespaces_and_malformed_isolation() {
    let src = br#"
struct Point { int x; int y; };
typedef int my_int;

int intact(int x) {
    int point = x;
    done:
    return point;
}

int broken(int a {
    return a;
}

int sibling_ok(void) {
    struct LocalOnly { int z; };
    typedef int local_t;
    return intact(1);
}
"#;
    let resolver = UnifiedSymbolResolver::new();
    let spec = resolver
        .build_anchor_from_bytes("mod.c", src, Some("intact"))
        .expect("durable anchor for intact");
    assert!(spec.fp_v2_ast.as_deref().unwrap().starts_with("ast-v2:c:1:1:"));

    // Comment + line shift keeps anchor unchanged
    let shifted = [b"// header comment\n\n".as_slice(), src.as_slice()].concat();
    let ver = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "mod.c",
            symbol_name: Some("intact"),
            canonical_key: spec.canonical_key.as_deref(),
            signature_hash: spec.signature_hash.as_deref(),
            fp_v1_legacy: spec.fp_v1_legacy.as_deref(),
            fp_v2_ast: spec.fp_v2_ast.as_deref(),
        },
        &shifted,
    );
    assert_eq!(ver.state, AnchorState::AnchorUnchanged);

    // Local struct/typedef not emitted file-globally; broken func isolated from intact siblings
    let b = CGraphBuilder::build_from_sources(&BTreeMap::from([("mod.c".to_string(), src.to_vec())]));
    let g = b.graph();
    assert!(g.nodes.contains_key("mod.c::Point#struct"));
    assert!(g.nodes.contains_key("mod.c::my_int#typedef"));
    assert!(g.nodes.contains_key("mod.c::intact#function"));
    assert!(g.nodes.contains_key("mod.c::sibling_ok#function"));
    assert!(!g.nodes.contains_key("mod.c::LocalOnly#struct"));
    assert!(!g.nodes.contains_key("mod.c::local_t#typedef"));
    assert!(has_call_edge(g, "mod.c::sibling_ok#function", "mod.c::intact#function"));

    // Duplicate & conditional definitions must be SnapshotOrdinalOnly (not DurableCanonical)
    let dup_src = b"int dup(void) { return 1; }\nint dup(void) { return 2; }\n#ifdef FLAG\nint cond_fn(void) { return 3; }\n#endif\n";
    let b_dup = CGraphBuilder::build_from_sources(&BTreeMap::from([("d.c".to_string(), dup_src.to_vec())]));
    for n in b_dup.graph().nodes.values() {
        if n.name == "dup" || n.name == "cond_fn" {
            assert_eq!(n.identity_stability, IrIdentityStability::SnapshotOrdinalOnly);
            let sk = SymbolKey::from_canonical_string(&n.canonical_key).unwrap();
            assert!(sk.has_ordinal_discriminator());
        }
    }
    let ver_dup = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "d.c",
            symbol_name: Some("cond_fn"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: Some("ast-v2:c:1:1:00000000000000000000000000000000"),
        },
        dup_src,
    );
    assert_eq!(ver_dup.state, AnchorState::AmbiguousTarget);
}

#[test]
fn c_c03_and_c_c15_function_type_compatibility_and_frozen_negative_controls() {
    // Frozen C-C15 negative control: int transform(int) vs double transform(double)
    let mut srcs = BTreeMap::new();
    srcs.insert("api.h".to_string(), b"int transform(int x);\n".to_vec());
    srcs.insert(
        "provider.c".to_string(),
        b"#include \"api.h\"\ndouble transform(double x) {\n    return x;\n}\n".to_vec(),
    );
    srcs.insert(
        "main.c".to_string(),
        b"#include \"api.h\"\nint run(void) {\n    return transform(1);\n}\n".to_vec(),
    );
    let b_neg = CGraphBuilder::build_from_sources(&srcs);
    assert!(!has_call_edge(
        b_neg.graph(),
        "main.c::run#function",
        "provider.c::transform#function"
    ));

    // Positive compatible prototype + definition (different param names, equivalent `const char *`)
    srcs.insert(
        "api.h".to_string(),
        b"int add(int a, int b);\nint str_len(const char *s);\nint proto_only(int x);\n".to_vec(),
    );
    srcs.insert(
        "provider.c".to_string(),
        b"#include \"api.h\"\nint add(int x, int y) { return x + y; }\nint str_len(const char * const p) { return 0; }\n".to_vec(),
    );
    srcs.insert(
        "main.c".to_string(),
        b"#include \"api.h\"\nint run(void) { return add(1, 2) + str_len(\"hi\") + proto_only(3); }\n".to_vec(),
    );
    let b_pos = CGraphBuilder::build_from_sources(&srcs);
    let g = b_pos.graph();
    assert!(has_import_edge(g, "main.c", "api.h"));
    assert!(has_call_edge(g, "main.c::run#function", "provider.c::add#function"));
    assert!(has_call_edge(g, "main.c::run#function", "provider.c::str_len#function"));
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "main.c" && u.raw_target == "proto_only" && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));

    // Unsupported K&R, variadic, typedef param, array param, char* vs const char* mismatch
    let unsup = BTreeMap::from([
        (
            "bad.c".to_string(),
            b"typedef int i32;\nint kr(); int kr() { return 0; }\nint var_fn(int a, ...) { return a; }\nint td_fn(i32 x) { return x; }\nint arr_fn(int a[]) { return 0; }\nint cp_fn(char *p);\nint cp_fn(const char *p) { return 0; }\nint caller(void) { return kr() + var_fn(1, 2) + td_fn(1) + arr_fn(0) + cp_fn(0); }\n".to_vec(),
        ),
    ]);
    let b_unsup = CGraphBuilder::build_from_sources(&unsup);
    assert!(b_unsup.graph().edges.is_empty());
}

#[test]
fn c_c04_c_c05_c_c16_c_c17_tu_order_effective_linkage_and_header_context() {
    // Frozen C-C16 negative control: static decl followed by extern definition -> Internal linkage only!
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "prov.c".to_string(),
        b"static int helper(int x);\nextern int helper(int x) { return x; }\nint use_local(void) { return helper(1); }\n".to_vec(),
    );
    srcs.insert(
        "caller.c".to_string(),
        b"int helper(int x);\nint bad_call(void) { return helper(2); }\n".to_vec(),
    );
    let b_link = CGraphBuilder::build_from_sources(&srcs);
    assert!(has_call_edge(
        b_link.graph(),
        "prov.c::use_local#function",
        "prov.c::helper#function"
    ));
    assert!(!has_call_edge(
        b_link.graph(),
        "caller.c::bad_call#function",
        "prov.c::helper#function"
    ));

    // Frozen C-C17 negative control: call BEFORE #include "api.h"
    let order_srcs = BTreeMap::from([
        ("api.h".to_string(), b"int fn_ok(int x);\n".to_vec()),
        ("impl.c".to_string(), b"#include \"api.h\"\nint fn_ok(int x) { return x; }\n".to_vec()),
        (
            "main.c".to_string(),
            b"int before_inc(void) { return fn_ok(1); }\n#include \"api.h\"\nint after_inc(void) { return fn_ok(2); }\n".to_vec(),
        ),
    ]);
    let b_ord = CGraphBuilder::build_from_sources(&order_srcs);
    assert!(!has_call_edge(
        b_ord.graph(),
        "main.c::before_inc#function",
        "impl.c::fn_ok#function"
    ));
    assert!(has_call_edge(
        b_ord.graph(),
        "main.c::after_inc#function",
        "impl.c::fn_ok#function"
    ));

    // Multi-includer header context-independence (C-C17)
    let hdr = b"#pragma once\nstatic inline int leaf(int x) { return x + 1; }\nstatic inline int wrap(int x) { return leaf(x); }\n";
    let clean_multi = BTreeMap::from([
        ("util.h".to_string(), hdr.to_vec()),
        ("a.c".to_string(), b"#include \"util.h\"\nint a(void) { return wrap(1); }\n".to_vec()),
        ("b.c".to_string(), b"#include \"util.h\"\nint b(void) { return wrap(2); }\n".to_vec()),
    ]);
    let b_clean = CGraphBuilder::build_from_sources(&clean_multi);
    assert!(has_call_edge(
        b_clean.graph(),
        "util.h::wrap#function",
        "util.h::leaf#function"
    ));

    // When one includer (`b.c`) introduces a prior macro before `#include "util.h"`, `util.h::wrap -> leaf`
    // is includer-dependent and must NOT emit an unconditional edge!
    let tainted_multi = BTreeMap::from([
        ("util.h".to_string(), hdr.to_vec()),
        ("a.c".to_string(), b"#include \"util.h\"\nint a(void) { return wrap(1); }\n".to_vec()),
        ("b.c".to_string(), b"#define leaf(y) 0\n#include \"util.h\"\nint b(void) { return wrap(2); }\n".to_vec()),
    ]);
    let b_tainted = CGraphBuilder::build_from_sources(&tainted_multi);
    assert!(!has_call_edge(
        b_tainted.graph(),
        "util.h::wrap#function",
        "util.h::leaf#function"
    ));

    // Conflicting post-definition static declaration blocks external linkage (C-C16)
    let post_static = BTreeMap::from([
        ("api.h".to_string(), b"int post_fn(int x);\n".to_vec()),
        ("prov.c".to_string(), b"int post_fn(int x) { return x; }\nstatic int post_fn(int x);\n".to_vec()),
        ("caller.c".to_string(), b"#include \"api.h\"\nint run(void) { return post_fn(1); }\n".to_vec()),
    ]);
    assert!(!has_call_edge(
        CGraphBuilder::build_from_sources(&post_static).graph(),
        "caller.c::run#function",
        "prov.c::post_fn#function"
    ));

    // Nested call inside undeclared macro invocation argument blocked (C-C18)
    let nested_macro = BTreeMap::from([(
        "m.c".to_string(),
        b"int ok(int x) { return x; }\nint run(void) { return UNKNOWN_MACRO(ok(1)); }\n".to_vec(),
    )]);
    assert!(!has_call_edge(
        CGraphBuilder::build_from_sources(&nested_macro).graph(),
        "m.c::run#function",
        "m.c::ok#function"
    ));

    // Bare inline, extern inline, weak attribute, and competing unsupported def blocks uniqueness (C-C16)
    let weak_srcs = BTreeMap::from([
        ("api.h".to_string(), b"int svc(int x);\n".to_vec()),
        ("good.c".to_string(), b"#include \"api.h\"\nint svc(int x) { return x; }\n".to_vec()),
        ("weak.c".to_string(), b"#include \"api.h\"\n__attribute__((weak)) int svc(int x) { return 0; }\n".to_vec()),
        ("main.c".to_string(), b"#include \"api.h\"\nint run(void) { return svc(1); }\n".to_vec()),
    ]);
    let b_weak = CGraphBuilder::build_from_sources(&weak_srcs);
    assert!(!has_call_edge(b_weak.graph(), "main.c::run#function", "good.c::svc#function"));
}

#[test]
fn c_c06_c_c07_c_c08_c_c18_c_c19_preprocessor_indirect_and_provider_completeness() {
    // Canonical guard & #pragma once positive control
    let guarded = BTreeMap::from([
        (
            "g.h".to_string(),
            b"#ifndef G_H\n#define G_H\nint ok_g(int x);\n#endif\n".to_vec(),
        ),
        (
            "m.c".to_string(),
            b"#include \"g.h\"\n#include \"g.h\"\nint ok_g(int x) { return x; }\nint main(void) { return ok_g(1); }\n".to_vec(),
        ),
    ]);
    let bg = CGraphBuilder::build_from_sources(&guarded);
    assert!(has_call_edge(bg.graph(), "m.c::main#function", "m.c::ok_g#function"));
    assert_eq!(bg.graph().files["m.c"].resolution_completeness, IrResolutionCompleteness::Complete);

    // Identical guard name collision across two headers -> blocked!
    let guard_collide = BTreeMap::from([
        ("a.h".to_string(), b"#ifndef SAME_H\n#define SAME_H\nint fa(int x);\n#endif\n".to_vec()),
        ("b.h".to_string(), b"#ifndef SAME_H\n#define SAME_H\nint fb(int x);\n#endif\n".to_vec()),
        ("impl.c".to_string(), b"int fa(int x) { return x; }\n".to_vec()),
        ("m.c".to_string(), b"#include \"a.h\"\n#include \"b.h\"\nint main(void) { return fa(1); }\n".to_vec()),
    ]);
    assert!(!has_call_edge(
        CGraphBuilder::build_from_sources(&guard_collide).graph(),
        "m.c::main#function",
        "impl.c::fa#function"
    ));

    // Guard pre-defined before inclusion, guard #undef, macro invocation distinct from callee,
    // angle-bracket <stdio.h>, missing header, cycle, conditional, and indirect fn-ptrs
    let hazards = BTreeMap::from([
        ("a.h".to_string(), b"#ifndef G1\n#define G1\nint fa(int x);\n#endif\n".to_vec()),
        ("cyc1.h".to_string(), b"#include \"cyc2.h\"\n".to_vec()),
        ("cyc2.h".to_string(), b"#include \"cyc1.h\"\n".to_vec()),
        ("impl.c".to_string(), b"#include <stdio.h>\nint fa(int x) { return x; }\n".to_vec()),
        (
            "m.c".to_string(),
            b"#define G1\n#include \"a.h\"\n#include \"cyc1.h\"\nint fn(int x) { return x; }\nint main(void) {\n    int (*fp)(int) = fn;\n    return fp(1) + (*fp)(2) + fa(3) + fn(4);\n}\n".to_vec(),
        ),
    ]);
    let bh = CGraphBuilder::build_from_sources(&hazards);
    assert!(bh.graph().edges.iter().all(|e| e.relation != RelationKind::Calls));
    assert!(bh.graph().unresolved_references.iter().any(|u| {
        u.file == "cyc1.h" && u.kind == UnresolvedRefKind::Import && u.reason == UnresolvedRefReason::ReExportCycle
    }));
    // Provider completeness (C-C19): `impl.c` had `#include <stdio.h>`, so even with clean `m2.c`,
    // `m2.c` preserves `ImportsFrom` (`a.h`) and rejects `Calls` to incomplete `impl.c::fa`.
    let prov_inc = BTreeMap::from([
        ("a.h".to_string(), b"int fa(int x);\n".to_vec()),
        ("impl.c".to_string(), b"#include <stdio.h>\n#include \"a.h\"\nint fa(int x) { return x; }\n".to_vec()),
        ("m2.c".to_string(), b"#include \"a.h\"\nint main(void) { return fa(1); }\n".to_vec()),
    ]);
    let b_pi = CGraphBuilder::build_from_sources(&prov_inc);
    assert!(has_import_edge(b_pi.graph(), "m2.c", "a.h"));
    assert!(!has_call_edge(b_pi.graph(), "m2.c::main#function", "impl.c::fa#function"));
    assert!(b_pi
        .graph()
        .dependencies
        .forward_deps
        .get("m2.c")
        .is_some_and(|d| d.contains("impl.c")));

    // Quoted search-path ambiguity (D-CC-4 P1)
    let amb_inc = BTreeMap::from([
        ("api.h".to_string(), b"int f(int x);\n".to_vec()),
        ("sub/api.h".to_string(), b"int f(int x);\n".to_vec()),
        ("m.c".to_string(), b"#include \"api.h\"\nint f(int x) { return x; }\nint run(void) { return f(1); }\n".to_vec()),
    ]);
    let b_amb = CGraphBuilder::build_from_sources(&amb_inc);
    assert!(!has_import_edge(b_amb.graph(), "m.c", "api.h"));
    assert!(b_amb.graph().unresolved_references.iter().any(|u| {
        u.file == "m.c" && u.kind == UnresolvedRefKind::Import && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
}

#[test]
fn c_c09_c_c10_c_c20_five_way_lifecycle_and_meaningful_transitions() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let api_h = b"#ifndef API_H\n#define API_H\nint svc(int x);\n#endif\n";
    let prov_c = b"#include \"api.h\"\nint svc(int x) { return x + 1; }\n";
    let main_c = b"#include \"api.h\"\nint run(void) { return svc(1); }\n";
    fs::write(ws.join("api.h"), api_h).unwrap();
    fs::write(ws.join("prov.c"), prov_c).unwrap();
    fs::write(ws.join("main.c"), main_c).unwrap();

    let initial_map = BTreeMap::from([
        ("api.h".to_string(), api_h.to_vec()),
        ("prov.c".to_string(), prov_c.to_vec()),
        ("main.c".to_string(), main_c.to_vec()),
    ]);
    let mut inc = CGraphBuilder::build_from_sources(&initial_map);
    assert!(has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 1: Competing provider added -> AmbiguousTarget (5-way equal)
    let comp_c = b"#include \"api.h\"\nint svc(int x) { return x + 2; }\n";
    let upd1 = BTreeMap::from([("comp.c".to_string(), comp_c.to_vec())]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &upd1, &BTreeSet::new());
    inc.apply_changes(&upd1, &BTreeSet::new()).unwrap();
    assert!(!has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 2: Competing provider removed -> Calls restored (5-way equal)
    let rem2 = BTreeSet::from(["comp.c".to_string()]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &BTreeMap::new(), &rem2);
    inc.apply_changes(&BTreeMap::new(), &rem2).unwrap();
    assert!(has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 3: .h dialect flip (H1-strict rejects C++ marker in api.h) -> Calls drops
    let cpp_api = b"class CppMarker {};\nint svc(int x);\n";
    let upd3 = BTreeMap::from([("api.h".to_string(), cpp_api.to_vec())]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &upd3, &BTreeSet::new());
    inc.apply_changes(&upd3, &BTreeSet::new()).unwrap();
    assert!(!inc.graph().files.contains_key("api.h"));
    assert!(!has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 4: Restore C-safe api.h -> Calls restored
    let upd4 = BTreeMap::from([("api.h".to_string(), api_h.to_vec())]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &upd4, &BTreeSet::new());
    inc.apply_changes(&upd4, &BTreeSet::new()).unwrap();
    assert!(has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 5: Effective linkage flip (`static` on prov.c::svc) -> Calls drops
    let static_prov = b"#include \"api.h\"\nstatic int svc(int x) { return x; }\n";
    let upd5 = BTreeMap::from([("prov.c".to_string(), static_prov.to_vec())]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &upd5, &BTreeSet::new());
    inc.apply_changes(&upd5, &BTreeSet::new()).unwrap();
    assert!(!has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 6: Restore external linkage -> Calls restored
    let upd6 = BTreeMap::from([("prov.c".to_string(), prov_c.to_vec())]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &upd6, &BTreeSet::new());
    inc.apply_changes(&upd6, &BTreeSet::new()).unwrap();
    assert!(has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));

    // Transition 7: Macro uncertainty introduced then removed
    let macro_main = b"#define MY_FLAG 1\n#include \"api.h\"\nint run(void) { return svc(1); }\n";
    let upd7 = BTreeMap::from([("main.c".to_string(), macro_main.to_vec())]);
    assert_five_way_lifecycle_equality(&ws, inc.clone(), &upd7, &BTreeSet::new());
    inc.apply_changes(&upd7, &BTreeSet::new()).unwrap();
    assert!(!has_call_edge(inc.graph(), "main.c::run#function", "prov.c::svc#function"));
}

#[test]
fn c_c12_c_c13_c_c14_csr_mmap_registry_combined_cpp_pending_and_non_interference() {
    // Registry status: C Implemented, Cpp Implemented (epoch Some(1) when lang-cpp compiled)
    let c_desc = descriptor_for(LanguageId::C);
    assert_eq!(c_desc.support_status, LanguageSupportStatus::Implemented);
    assert_eq!(c_desc.grammar_epoch, Some(1));
    let cpp_desc = descriptor_for(LanguageId::Cpp);
    assert_eq!(cpp_desc.support_status, LanguageSupportStatus::Implemented);
    if cfg!(feature = "lang-cpp") {
        assert_eq!(cpp_desc.grammar_epoch, Some(1));
        assert_ne!(enabled_implemented_langs_mask() & LANG_MASK_CPP, 0);
    } else {
        assert_eq!(cpp_desc.grammar_epoch, None);
        assert_eq!(enabled_implemented_langs_mask() & LANG_MASK_CPP, 0);
    }
    assert_ne!(enabled_implemented_langs_mask() & LANG_MASK_C, 0);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("api.h"), "int compute_ok(int x);\n").unwrap();
    fs::write(ws.join("main.c"), "#include \"api.h\"\nint compute_ok(int x) { return x; }\nint run(void) { return compute_ok(1); }\n").unwrap();
    fs::write(ws.join("ignored.cpp"), "int cpp_only() { return 1; }\n").unwrap();
    fs::write(ws.join("ignored.hpp"), "class CppOnly {};\n").unwrap();

    // Publish with LANG_MASK_C isolation: C++ files are excluded when only LANG_MASK_C is enabled
    let pub_res = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_C,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(pub_res.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let view = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(view.file_capability("api.h").unwrap().language, "c");
    assert_eq!(view.file_capability("main.c").unwrap().call_graph, "c_ast_v2_cross_file");
    assert!(view.file_capability("ignored.cpp").is_none());
    assert!(view.file_capability("ignored.hpp").is_none());
    let sym = view
        .lookup_symbol("main.c::compute_ok#function")
        .expect("compute_ok in MmapCsrView");
    assert_eq!(view.incoming_edges(sym.id).len(), 1);
    assert!(!view.symbols_in_file("main.c").is_empty());

    #[cfg(feature = "lang-cpp")]
    {
        let graphs_combined = tmp.path().join("graphs_combined");
        let pub_comb = GraphPublisher::publish_worktree_with_scan_options(
            &ws,
            &graphs_combined,
            &PublishOptions::default(),
            &mut Default::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_C | LANG_MASK_CPP,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(matches!(pub_comb.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        let layout_comb = GraphPublisher::layout_for_worktree(&ws, &graphs_combined).unwrap();
        let view_comb = unsafe { MmapCsrView::open_latest(&layout_comb) }.unwrap();
        assert_eq!(view_comb.file_capability("api.h").unwrap().language, "c");
        assert_eq!(view_comb.file_capability("main.c").unwrap().language, "c");
        assert_eq!(view_comb.file_capability("ignored.cpp").unwrap().language, "cpp");
        assert_eq!(view_comb.file_capability("ignored.hpp").unwrap().language, "cpp");
    }

    // Single-parse invariant (1 .c + 1 admitted .h = 2 parses; rejected C++ .h = 0 parses)
    reset_c_thread_parse_stats();
    let _single_parse = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_eq!(c_thread_parse_stats().file_parse_calls, 2);

    // Direct CSR FileKind 13/14, exact edge fields, FileKindCapabilityMismatch, and InvalidFileKind(15)
    let ws_builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let run_edge = ws_builder
        .graph()
        .edges
        .iter()
        .find(|e| e.src == "main.c::run#function" && e.dst == "main.c::compute_ok#function")
        .expect("exact direct call edge");
    assert_eq!(run_edge.relation, RelationKind::Calls);
    assert_eq!(run_edge.confidence, Confidence::Extracted);
    assert_eq!(run_edge.provenance.site_file, "main.c");
    assert_eq!(run_edge.provenance.site_line, 3);

    let mut snap = compile_graph_ir_to_csr(
        ws_builder.graph(),
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0u8; 32],
            dirty_sig: [0u8; 16],
            built_at_unix: 0,
        },
    )
    .unwrap();
    assert_eq!(FileKind::C as u8, 13);
    assert_eq!(FileKind::CHeader as u8, 14);
    let (ok_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    let owned = OwnedCsrView::from_bytes(&ok_bytes).unwrap();
    assert_eq!(owned.file_capability("main.c").unwrap().language, "c");

    let mut bad_cap = snap.clone();
    bad_cap.file_capabilities[0].language = 8; // bash != c
    let (bad_cap_bytes, _) = serialize_framed_snapshot(&bad_cap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_cap_bytes),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    snap.files[0].kind = 19;
    let (bad_kind_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_kind_bytes),
        Err(SnapshotValidationError::InvalidFileKind(19))
    ));

    // C-C14 Non-interference: non-C workspace with H1-excluded .h (and .hpp under LANG_MASK_C)
    // yields identical dirty_sig, sources, and GraphIr
    let ws_non_c_a = tmp.path().join("non_c_a");
    let ws_non_c_b = tmp.path().join("non_c_b");
    fs::create_dir_all(&ws_non_c_a).unwrap();
    fs::create_dir_all(&ws_non_c_b).unwrap();
    fs::write(ws_non_c_a.join("app.py"), "def f():\n    return 1\n").unwrap();
    fs::write(ws_non_c_b.join("app.py"), "def f():\n    return 1\n").unwrap();
    fs::write(ws_non_c_b.join("poly.h"), "#ifdef __cplusplus\nextern \"C\" {}\n#endif\n").unwrap();
    let s1 = scan_workspace_worktree_with_options(
        &ws_non_c_a,
        &ScanHooks::default(),
        ScanOptions::default(),
    )
    .unwrap();
    let s2 = scan_workspace_worktree_with_options(
        &ws_non_c_b,
        &ScanHooks::default(),
        ScanOptions::default(),
    )
    .unwrap();
    assert_eq!(s1.digest.dirty_sig, s2.digest.dirty_sig);
    assert_eq!(s1.sources, s2.sources);
    assert_eq!(
        WorkspaceGraphBuilder::build_full_from_dir(&ws_non_c_a).unwrap().graph(),
        WorkspaceGraphBuilder::build_full_from_dir(&ws_non_c_b).unwrap().graph(),
    );
    fs::write(ws_non_c_b.join("ignored.hpp"), "class CppOnly {};\n").unwrap();
    let c_only_opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_C | priornoesis_graph::scanner::enabled_tier1a_langs_mask(),
        ..ScanOptions::default()
    };
    let s1_c_only =
        scan_workspace_worktree_with_options(&ws_non_c_a, &ScanHooks::default(), c_only_opts)
            .unwrap();
    let s2_c_only =
        scan_workspace_worktree_with_options(&ws_non_c_b, &ScanHooks::default(), c_only_opts)
            .unwrap();
    assert_eq!(s1_c_only.digest.dirty_sig, s2_c_only.digest.dirty_sig);
    assert_eq!(s1_c_only.sources, s2_c_only.sources);
}

#[test]
fn c_r01_call_site_applicability_and_portable_literal_typing() {
    // Exact C-R01 counterexample: read_value(&value) where value is double and param is int*
    let r01_cex = BTreeMap::from([(
        "r01.c".to_string(),
        b"static int read_value(int *p) { return *p; }\nint run(void) {\n    double value = 1.0;\n    return read_value(&value);\n}\n".to_vec(),
    )]);
    let g_cex = CGraphBuilder::build_from_sources(&r01_cex).into_graph();
    assert!(!has_call_edge(&g_cex, "r01.c::run#function", "r01.c::read_value#function"));
    assert!(g_cex.unresolved_references.iter().any(|u| {
        u.file == "r01.c"
            && u.raw_target == "read_value"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // Portable literal typing + unary &id deferral + simple typed local/param identifiers
    let src = br#"
static int take_void(void) { return 1; }
static int take_int(int x) { return x; }
static int take_uint(unsigned int x) { return (int)x; }
static int take_long(long x) { return (int)x; }
static int take_double(double x) { return (int)x; }
static int take_float(float x) { return (int)x; }
static int take_cstr(const char *s) { return s ? 1 : 0; }
static int take_mstr(char *s) { return s ? 1 : 0; }
static int take_iptr(int *p) { return *p; }

int ok_calls(int p_int, const char *p_cstr) {
    int loc_int = 42;
    double loc_dbl = 1.5;
    return take_void()
        + take_int(1)
        + take_int(-32767)
        + take_int('a')
        + take_int(p_int)
        + take_int(loc_int)
        + take_uint(65535u)
        + take_long(2147483647L)
        + take_double(1.5)
        + take_float(1.5f)
        + take_cstr("ok")
        + take_cstr(p_cstr);
}

int bad_calls(double p_dbl) {
    int x = 1;
    return take_int(100000)       // exceeds portable 16-bit int range
        + take_int(1.5)           // double -> int rejected
        + take_int('ab')          // multi-char constant rejected
        + take_uint(-1u)          // negative unsigned rejected
        + take_double(1)          // int -> double implicit conversion rejected
        + take_mstr("ok")         // string literal -> non-const char* rejected
        + take_int(p_dbl)         // double param -> int rejected
        + take_iptr(&x)           // unary &id deferred
        + take_int(x + 1)         // binary expr deferred
        + take_int((int)p_dbl);   // cast deferred
}
"#;
    let g = CGraphBuilder::build_from_sources(&BTreeMap::from([("t.c".to_string(), src.to_vec())]))
        .into_graph();
    for callee in [
        "take_void",
        "take_int",
        "take_uint",
        "take_long",
        "take_double",
        "take_float",
        "take_cstr",
    ] {
        assert!(
            has_call_edge(&g, "t.c::ok_calls#function", &format!("t.c::{callee}#function")),
            "expected positive call to {callee}"
        );
    }
    for callee in ["take_int", "take_uint", "take_double", "take_mstr", "take_iptr"] {
        assert!(
            !has_call_edge(&g, "t.c::bad_calls#function", &format!("t.c::{callee}#function")),
            "prohibited call to {callee} in bad_calls"
        );
    }
}

#[test]
fn c_r02_declarator_point_of_declaration_and_namespaces() {
    // Exact C-R02 counterexample: multi-declarator initializer uses earlier local fn ptr
    let r02_cex = BTreeMap::from([(
        "r02.c".to_string(),
        b"static int helper(void) { return 1; }\nstatic int other(void) { return 2; }\nint run(void) {\n    int (*helper)(void) = other,\n        result = helper();\n    return result;\n}\n".to_vec(),
    )]);
    let g_cex = CGraphBuilder::build_from_sources(&r02_cex).into_graph();
    assert!(!has_call_edge(&g_cex, "r02.c::run#function", "r02.c::helper#function"));
    assert!(g_cex.unresolved_references.iter().any(|u| {
        u.file == "r02.c" && u.raw_target == "helper" && u.reason == UnresolvedRefReason::DynamicCallee
    }));

    // Non-hoisted enumerators + preserved struct tag & label namespaces
    let src = b"static int val(void) { return 1; }\nstatic int tag(void) { return 2; }\nstatic int done(void) { return 3; }\nint run(void) {\n    struct tag { int x; };\n    enum E { A = val(), B = A };\n    int before = val(), val = 0, after = val();\n    if (0) goto done;\n    done:\n    return tag() + done() + before + after + B;\n}\n";
    let g = CGraphBuilder::build_from_sources(&BTreeMap::from([("ns.c".to_string(), src.to_vec())]))
        .into_graph();
    assert!(has_call_edge(&g, "ns.c::run#function", "ns.c::tag#function"));
    assert!(has_call_edge(&g, "ns.c::run#function", "ns.c::done#function"));
    // `A = val()` and `before = val()` occur BEFORE `val` is declared, while `after = val()` is shadowed!
    let val_calls: Vec<_> = g
        .edges
        .iter()
        .filter(|e| e.src == "ns.c::run#function" && e.dst == "ns.c::val#function")
        .collect();
    assert_eq!(val_calls.len(), 2);
    assert!(g.unresolved_references.iter().any(|u| {
        u.file == "ns.c" && u.line == 7 && u.raw_target == "val" && u.reason == UnresolvedRefReason::DynamicCallee
    }));
}

#[test]
fn c_r03_tu_preprocessor_propagation_across_functions_and_headers() {
    // Exact C-R03 counterexample
    let r03_cex = BTreeMap::from([(
        "r03.c".to_string(),
        b"static int helper(void) { return 1; }\nstatic int other(void) { return 2; }\nvoid configure(void) {\n#define helper other\n}\nint run(void) { return helper(); }\n".to_vec(),
    )]);
    let g_cex = CGraphBuilder::build_from_sources(&r03_cex).into_graph();
    assert!(!has_call_edge(&g_cex, "r03.c::run#function", "r03.c::helper#function"));
    assert_eq!(
        g_cex.files["r03.c"].resolution_completeness,
        IrResolutionCompleteness::ConservativeApproximate
    );
    assert!(g_cex.unresolved_references.iter().any(|u| {
        u.file == "r03.c" && u.raw_target == "helper" && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));

    // Body #undef, #if, declarator directive, and included-header body directive propagation
    let hdr_body_dir = BTreeMap::from([
        ("h.h".to_string(), b"static inline void hcfg(void) {\n#undef TARGET\n}\n".to_vec()),
        ("a.c".to_string(), b"#include \"h.h\"\nstatic int fn(void) { return 1; }\nint main(void) { return fn(); }\n".to_vec()),
    ]);
    let g_hdr = CGraphBuilder::build_from_sources(&hdr_body_dir).into_graph();
    assert!(!has_call_edge(&g_hdr, "a.c::main#function", "a.c::fn#function"));
}

#[test]
fn c_r04_header_providers_context_independence_competing_defs_and_rejected_headers() {
    // R04-A: Unincluded unused.h must never supply external provider
    let r04a = BTreeMap::from([
        ("api.h".to_string(), b"int service(void);\n".to_vec()),
        ("unused.h".to_string(), b"int service(void) { return 1; }\n".to_vec()),
        ("main.c".to_string(), b"#include \"api.h\"\nint run(void) { return service(); }\n".to_vec()),
    ]);
    let g_a = CGraphBuilder::build_from_sources(&r04a).into_graph();
    assert!(g_a.nodes.contains_key("unused.h::service#function"));
    assert!(!has_call_edge(&g_a, "main.c::run#function", "unused.h::service#function"));
    assert!(g_a.unresolved_references.iter().any(|u| {
        u.file == "main.c" && u.raw_target == "service" && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));

    // R04-A competing: included def.h non-static definition blocks other.c::service uniqueness
    let r04a_comp = BTreeMap::from([
        ("def.h".to_string(), b"int service(void) { return 1; }\n".to_vec()),
        ("other.c".to_string(), b"int service(void) { return 2; }\n".to_vec()),
        ("main.c".to_string(), b"#include \"def.h\"\nint run(void) { return service(); }\n".to_vec()),
    ]);
    let g_ac = CGraphBuilder::build_from_sources(&r04a_comp).into_graph();
    assert!(!has_call_edge(&g_ac, "main.c::run#function", "other.c::service#function"));

    // R04-B: Transitive SHARED_G guard collision
    let r04b_guard = BTreeMap::from([
        ("first.h".to_string(), b"#ifndef SHARED_G\n#define SHARED_G\n#endif\n".to_vec()),
        ("leaf.h".to_string(), b"#ifndef SHARED_G\n#define SHARED_G\nstatic int leaf(void) { return 1; }\n#endif\n".to_vec()),
        ("wrapper.h".to_string(), b"#include \"leaf.h\"\nstatic int wrap(void) { return leaf(); }\n".to_vec()),
        ("main.c".to_string(), b"#include \"first.h\"\n#include \"wrapper.h\"\nint run(void) { return wrap(); }\n".to_vec()),
    ]);
    let g_bg = CGraphBuilder::build_from_sources(&r04b_guard).into_graph();
    assert!(!has_call_edge(&g_bg, "wrapper.h::wrap#function", "leaf.h::leaf#function"));

    // R04-B: Standalone unincluded header must NOT emit header-originating Calls
    let r04b_uninc = BTreeMap::from([(
        "solo.h".to_string(),
        b"static int leaf(void) { return 1; }\nstatic int wrap(void) { return leaf(); }\n".to_vec(),
    )]);
    let g_solo = CGraphBuilder::build_from_sources(&r04b_uninc).into_graph();
    assert!(!has_call_edge(&g_solo, "solo.h::wrap#function", "solo.h::leaf#function"));

    // R04-B: Competing internal definitions across two included headers must never overwrite
    let r04b_comp = BTreeMap::from([
        ("h1.h".to_string(), b"static int dup(void) { return 1; }\n".to_vec()),
        ("h2.h".to_string(), b"static int dup(void) { return 2; }\n".to_vec()),
        ("main.c".to_string(), b"#include \"h1.h\"\n#include \"h2.h\"\nint run(void) { return dup(); }\n".to_vec()),
    ]);
    let g_bc = CGraphBuilder::build_from_sources(&r04b_comp).into_graph();
    assert!(!has_call_edge(&g_bc, "main.c::run#function", "h2.h::dup#function"));
    assert!(!has_call_edge(&g_bc, "main.c::run#function", "h1.h::dup#function"));

    // R04-C: Competing dialect-rejected header blocks uniqueness across direct-map, on-disk, and publisher;
    // excluded cmake-build-debug/api.h remains outside scanner trust boundary.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::create_dir_all(ws.join("cmake-build-debug")).unwrap();
    fs::write(ws.join("api.h"), b"int svc(int x);\n").unwrap();
    fs::write(ws.join("sub/api.h"), b"class CppOnly {};\n").unwrap();
    fs::write(ws.join("cmake-build-debug/api.h"), b"int svc(int x);\n").unwrap();
    fs::write(ws.join("main.c"), b"#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n").unwrap();

    let g_disk = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
    assert!(!has_import_edge(&g_disk, "main.c", "api.h"));
    assert!(!has_call_edge(&g_disk, "main.c::run#function", "main.c::svc#function"));
    assert!(!g_disk.files.contains_key("sub/api.h"));
    assert!(g_disk.unresolved_references.iter().any(|u| {
        u.file == "main.c"
            && u.kind == UnresolvedRefKind::Import
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { ref candidates } if candidates == &vec!["api.h".to_string(), "sub/api.h".to_string()])
    }));

    // Removing sub/api.h leaves only cmake-build-debug/api.h (excluded by scanner boundary), so api.h is unique
    fs::remove_file(ws.join("sub/api.h")).unwrap();
    let pub_ok = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
    ).unwrap();
    assert!(matches!(pub_ok.outcome, PublishOutcome::Published { .. }));
    let g_clean = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap().into_graph();
    assert!(has_import_edge(&g_clean, "main.c", "api.h"));
    assert!(has_call_edge(&g_clean, "main.c::run#function", "main.c::svc#function"));
}

#[test]
fn c_d_cache_published_v1_invalidation_v2_warm_reuse_and_non_c_preservation() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("api.h"), b"int svc(int x);\n").unwrap();
    fs::write(ws.join("main.c"), b"#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n").unwrap();

    // First publish under C_SEMANTICS_COMPAT_VER=3
    let p1 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
    ).unwrap();
    let (gen1, m1) = match p1.outcome {
        PublishOutcome::Published { generation_id, manifest } => (generation_id, manifest),
        other => panic!("expected Published gen 1, got {other:?}"),
    };
    assert_eq!(gen1, 1);
    // Exact v1 (3cf1b60) and v2 (2f5b073) dirty_sigs must differ from v3
    assert_ne!(m1.dirty_sig_hex, "d4d9d83ac0802f76a2910a82198e6fc5");
    assert_ne!(m1.dirty_sig_hex, "baa4852b548f7c3bc99ee24b5c60ccb1");

    // Simulate legacy C_SEMANTICS_COMPAT_VER=1 and C_SEMANTICS_COMPAT_VER=2 manifests on disk;
    // neither may be reused under v3.
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    for (idx, old_sig) in [
        "d4d9d83ac0802f76a2910a82198e6fc5",
        "baa4852b548f7c3bc99ee24b5c60ccb1",
    ]
    .iter()
    .enumerate()
    {
        let mut legacy_m = m1.clone();
        legacy_m.dirty_sig_hex = (*old_sig).to_string();
        fs::write(&layout.manifest_file, legacy_m.to_bounded_json_bytes().unwrap()).unwrap();

        let p_next = GraphPublisher::publish_worktree_with_scan_options(
            &ws,
            &graphs,
            &PublishOptions::default(),
            &mut Default::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
        )
        .unwrap();
        let gen_next = match p_next.outcome {
            PublishOutcome::Published { generation_id, .. } => generation_id,
            other => panic!("legacy manifest ({old_sig}) must not be reused, got {other:?}"),
        };
        assert_eq!(gen_next, (idx as u64) + 2);
    }

    // Warm reuse on v3
    let p3 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
    ).unwrap();
    assert!(matches!(p3.outcome, PublishOutcome::ReusedExisting { generation_id: 3, .. }));

    // Non-C workspace dirty_sig preserved byte-identically to 3cf1b60 (346d8ad47a6bff910f8963f5406fcf71)
    let ws_non_c = tmp.path().join("non_c");
    let ws_non_c_clean = tmp.path().join("non_c_clean");
    let graphs_non_c = tmp.path().join("graphs_non_c");
    fs::create_dir_all(&ws_non_c).unwrap();
    fs::create_dir_all(&ws_non_c_clean).unwrap();
    fs::write(ws_non_c.join("app.py"), b"def f():\n    return 1\n").unwrap();
    fs::write(ws_non_c_clean.join("app.py"), b"def f():\n    return 1\n").unwrap();
    fs::write(ws_non_c.join("poly.h"), b"#ifdef __cplusplus\nextern \"C\" {}\n#endif\n").unwrap();
    let s_non_c_c_only = scan_workspace_worktree_with_options(
        &ws_non_c,
        &ScanHooks::default(),
        ScanOptions { enabled_langs_mask: LANG_MASK_C, ..ScanOptions::default() },
    )
    .unwrap();
    assert_eq!(hex::encode(s_non_c_c_only.digest.dirty_sig), "346d8ad47a6bff910f8963f5406fcf71");
    let s_non_c_def = scan_workspace_worktree_with_options(&ws_non_c, &ScanHooks::default(), ScanOptions::default()).unwrap();
    let s_non_c_clean_def = scan_workspace_worktree_with_options(&ws_non_c_clean, &ScanHooks::default(), ScanOptions::default()).unwrap();
    assert_eq!(s_non_c_def.digest.dirty_sig, s_non_c_clean_def.digest.dirty_sig);
    let np1 = GraphPublisher::publish_worktree_with_scan_options(
        &ws_non_c,
        &graphs_non_c,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions::default(),
    ).unwrap();
    assert!(matches!(np1.outcome, PublishOutcome::Published { generation_id: 1, .. }));
    let np2 = GraphPublisher::publish_worktree_with_scan_options(
        &ws_non_c,
        &graphs_non_c,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions::default(),
    ).unwrap();
    assert!(matches!(np2.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));
}

#[test]
fn c_r03r_active_guard_macro_collisions_and_inert_controls() {
    // A. Callable spelling collision (#ifndef helper / #define helper / #endif)
    let g_callable = CGraphBuilder::build_from_sources(&BTreeMap::from([
        ("guard.h".to_string(), b"#ifndef helper\n#define helper\n#endif\n".to_vec()),
        (
            "main.c".to_string(),
            b"static int helper(int x) { return x + 1; }\n#include \"guard.h\"\nint run(void) { return helper(1); }\n".to_vec(),
        ),
    ]))
    .into_graph();
    assert!(has_import_edge(&g_callable, "main.c", "guard.h"));
    assert!(!has_call_edge(&g_callable, "main.c::run#function", "main.c::helper#function"));
    assert!(g_callable.unresolved_references.iter().any(|u| {
        u.file == "main.c" && u.raw_target == "helper" && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));

    // B. Local/parameter argument identifier collision (#ifndef x / #define x / #endif)
    let g_arg = CGraphBuilder::build_from_sources(&BTreeMap::from([
        ("guard_x.h".to_string(), b"#ifndef x\n#define x\n#endif\n".to_vec()),
        (
            "arg.c".to_string(),
            b"#include \"guard_x.h\"\nstatic int leaf(int a) { return a; }\nint run(int x) { return leaf(x); }\n".to_vec(),
        ),
    ]))
    .into_graph();
    assert!(has_import_edge(&g_arg, "arg.c", "guard_x.h"));
    assert!(!has_call_edge(&g_arg, "arg.c::run#function", "arg.c::leaf#function"));

    // C. Provider declaration/definition collision + competing blocker preservation
    let g_prov = CGraphBuilder::build_from_sources(&BTreeMap::from([
        ("api.h".to_string(), b"int svc(int a);\n".to_vec()),
        ("guard_svc.h".to_string(), b"#ifndef svc\n#define svc\n#endif\n".to_vec()),
        ("prov.c".to_string(), b"#include \"api.h\"\n#include \"guard_svc.h\"\nint svc(int a) { return a; }\n".to_vec()),
        ("caller.c".to_string(), b"#include \"api.h\"\nint run(void) { return svc(1); }\n".to_vec()),
    ]))
    .into_graph();
    assert!(!has_call_edge(&g_prov, "caller.c::run#function", "prov.c::svc#function"));

    // D. Enclosing callable expression collision (#ifndef wrap / #define wrap / #endif)
    let g_enc = CGraphBuilder::build_from_sources(&BTreeMap::from([
        ("guard_wrap.h".to_string(), b"#ifndef wrap\n#define wrap\n#endif\n".to_vec()),
        (
            "enc.c".to_string(),
            b"#include \"guard_wrap.h\"\nstatic int ok(int v) { return v; }\nstatic int wrap(int v) { return v; }\nint run(void) { return wrap(ok(1)); }\n".to_vec(),
        ),
    ]))
    .into_graph();
    assert!(!has_call_edge(&g_enc, "enc.c::run#function", "enc.c::wrap#function"));
    assert!(!has_call_edge(&g_enc, "enc.c::run#function", "enc.c::ok#function"));

    // E. Subsequent included-header collision
    let g_sub_hdr = CGraphBuilder::build_from_sources(&BTreeMap::from([
        ("guard.h".to_string(), b"#ifndef helper\n#define helper\n#endif\n".to_vec()),
        ("use.h".to_string(), b"static int helper(int x) { return x; }\nstatic int f(void) { return helper(1); }\n".to_vec()),
        ("main.c".to_string(), b"#include \"guard.h\"\n#include \"use.h\"\nint run(void) { return f(); }\n".to_vec()),
    ]))
    .into_graph();
    assert!(!has_call_edge(&g_sub_hdr, "use.h::f#function", "use.h::helper#function"));
    assert!(!has_call_edge(&g_sub_hdr, "main.c::run#function", "use.h::f#function"));

    // F. Non-colliding canonical guard positive control (even if guard spelling appears only in comment)
    let g_clean = CGraphBuilder::build_from_sources(&BTreeMap::from([
        ("guard.h".to_string(), b"#ifndef SAFE_GUARD_H\n#define SAFE_GUARD_H\n#endif\n".to_vec()),
        (
            "main.c".to_string(),
            b"/* SAFE_GUARD_H */\nstatic int helper(int x) { return x + 1; }\n#include \"guard.h\"\nint run(void) { return helper(1); }\n".to_vec(),
        ),
    ]))
    .into_graph();
    assert!(has_import_edge(&g_clean, "main.c", "guard.h"));
    assert!(has_call_edge(&g_clean, "main.c::run#function", "main.c::helper#function"));
}

#[test]
fn c_r04cr_empty_partition_recreation_and_rejected_only_start() {
    let api_h = b"int svc(int x);\n".to_vec();
    let sub_api_h = b"class CppOnly {};\n".to_vec();
    let main_c = b"#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n".to_vec();

    // H, I, J on public CGraphBuilder
    let init_map = BTreeMap::from([
        ("api.h".to_string(), api_h.clone()),
        ("sub/api.h".to_string(), sub_api_h.clone()),
        ("main.c".to_string(), main_c.clone()),
    ]);
    let mut cb = CGraphBuilder::build_from_sources(&init_map);
    assert!(!has_import_edge(cb.graph(), "main.c", "api.h"));
    assert!(!has_call_edge(cb.graph(), "main.c::run#function", "main.c::svc#function"));

    let rem_admitted = BTreeSet::from(["api.h".to_string(), "main.c".to_string()]);
    cb.apply_changes(&BTreeMap::new(), &rem_admitted).unwrap();
    assert!(cb.graph().files.is_empty());
    assert!(cb.graph().nodes.is_empty());
    assert!(cb.graph().edges.is_empty());

    // Mutation 2: restore main.c and api.h WITHOUT resending sub/api.h
    let restore = BTreeMap::from([
        ("api.h".to_string(), api_h.clone()),
        ("main.c".to_string(), main_c.clone()),
    ]);
    cb.apply_changes(&restore, &BTreeSet::new()).unwrap();
    let cold_with_rej = CGraphBuilder::build_from_sources(&init_map);
    assert_eq!(cb.graph(), cold_with_rej.graph());
    assert!(!has_import_edge(cb.graph(), "main.c", "api.h"));
    assert!(!has_call_edge(cb.graph(), "main.c::run#function", "main.c::svc#function"));

    // Mutation 3: remove sub/api.h -> unique bindings restored
    cb.apply_changes(&BTreeMap::new(), &BTreeSet::from(["sub/api.h".to_string()])).unwrap();
    assert!(has_import_edge(cb.graph(), "main.c", "api.h"));
    assert!(has_call_edge(cb.graph(), "main.c::run#function", "main.c::svc#function"));

    // H, I, J on public WorkspaceGraphBuilder
    let mut wb = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&init_map, &BTreeMap::new()).unwrap();
    wb.apply_changes(&BTreeMap::new(), &rem_admitted, &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(wb.graph().files.is_empty());
    wb.apply_changes(&restore, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let cold_ws = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&init_map, &BTreeMap::new()).unwrap();
    assert_eq!(wb.graph(), cold_ws.graph());
    assert!(!has_call_edge(wb.graph(), "main.c::run#function", "main.c::svc#function"));
    wb.apply_changes(&BTreeMap::new(), &BTreeSet::from(["sub/api.h".to_string()]), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert!(has_import_edge(wb.graph(), "main.c", "api.h"));
    assert!(has_call_edge(wb.graph(), "main.c::run#function", "main.c::svc#function"));

    // K: Start with rejected sub/api.h only, then add admitted main.c + api.h via delta
    let rej_only = BTreeMap::from([("sub/api.h".to_string(), sub_api_h)]);
    let mut wb_k = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&rej_only, &BTreeMap::new()).unwrap();
    assert!(wb_k.graph().files.is_empty());
    wb_k.apply_changes(&restore, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    assert_eq!(wb_k.graph(), cold_ws.graph());
    assert!(!has_call_edge(wb_k.graph(), "main.c::run#function", "main.c::svc#function"));
}
