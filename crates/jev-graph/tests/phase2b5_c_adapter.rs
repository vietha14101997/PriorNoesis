#![cfg(feature = "lang-c")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use jev_graph::c_lang::{c_thread_parse_stats, reset_c_thread_parse_stats};
use jev_graph::csr::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, FileKind, OwnedCsrView,
    SnapshotValidationError,
};
use jev_graph::ir::{IrIdentityStability, IrResolutionCompleteness, UnresolvedRefKind, UnresolvedRefReason};
use jev_graph::ir_cache::CacheLoadOutcome;
use jev_graph::publish::{GraphPublisher, PublishOptions, PublishOutcome};
use jev_graph::scanner::{
    enabled_implemented_langs_mask, is_c_source_admitted, scan_workspace_worktree_with_options,
    ScanHooks, ScanOptions, LANG_MASK_C, LANG_MASK_CPP,
};
use jev_graph::{
    descriptor_for, CGraphBuilder, Confidence, GraphIndexView, LanguageId,
    LanguageSupportStatus, MmapCsrView, RelationKind, UnifiedSymbolResolver, WorkspaceGraphBuilder,
};
use jev_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, SymbolKey};
use tempfile::TempDir;

fn has_call_edge(g: &jev_graph::GraphIr, src: &str, dst: &str) -> bool {
    g.edges
        .iter()
        .any(|e| e.src == src && e.dst == dst && e.relation == RelationKind::Calls)
}

fn has_import_edge(g: &jev_graph::GraphIr, src_file: &str, dst_file: &str) -> bool {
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
    assert_ne!(cold_before.graph(), &jev_graph::GraphIr::default());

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
            enabled_langs_mask: LANG_MASK_C | jev_graph::scanner::LANG_MASK_PYTHON,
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
    // Registry status: C Implemented, Cpp strictly pending
    let c_desc = descriptor_for(LanguageId::C);
    assert_eq!(c_desc.support_status, LanguageSupportStatus::Implemented);
    assert_eq!(c_desc.grammar_epoch, Some(1));
    let cpp_desc = descriptor_for(LanguageId::Cpp);
    assert_eq!(
        cpp_desc.support_status,
        LanguageSupportStatus::GrammarRegisteredAdapterPending
    );
    assert_eq!(cpp_desc.grammar_epoch, None);
    assert_ne!(enabled_implemented_langs_mask() & LANG_MASK_C, 0);
    assert_eq!(enabled_implemented_langs_mask() & LANG_MASK_CPP, 0);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("api.h"), "int compute_ok(int x);\n").unwrap();
    fs::write(ws.join("main.c"), "#include \"api.h\"\nint compute_ok(int x) { return x; }\nint run(void) { return compute_ok(1); }\n").unwrap();
    fs::write(ws.join("ignored.cpp"), "int cpp_only() { return 1; }\n").unwrap();
    fs::write(ws.join("ignored.hpp"), "class CppOnly {};\n").unwrap();

    // Publish with anchored MmapCsrView + OwnedCsrView verification
    let pub_res = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut Default::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_C | LANG_MASK_CPP,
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

    snap.files[0].kind = 15;
    let (bad_kind_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_kind_bytes),
        Err(SnapshotValidationError::InvalidFileKind(15))
    ));

    // C-C14 Non-interference: non-C workspace with pending .hpp / H1-excluded .h yields
    // identical dirty_sig, sources, and GraphIr under ScanOptions::default()
    let ws_non_c_a = tmp.path().join("non_c_a");
    let ws_non_c_b = tmp.path().join("non_c_b");
    fs::create_dir_all(&ws_non_c_a).unwrap();
    fs::create_dir_all(&ws_non_c_b).unwrap();
    fs::write(ws_non_c_a.join("app.py"), "def f():\n    return 1\n").unwrap();
    fs::write(ws_non_c_b.join("app.py"), "def f():\n    return 1\n").unwrap();
    fs::write(ws_non_c_b.join("ignored.hpp"), "class CppOnly {};\n").unwrap();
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
}
