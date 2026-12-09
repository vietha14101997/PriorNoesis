#![cfg(feature = "lang-cpp")]

use priornoesis_graph::cpp_lang::{cpp_thread_parse_stats, reset_cpp_thread_parse_stats};
use priornoesis_graph::csr::{
    compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, FileKind, OwnedCsrView,
    SnapshotValidationError,
};
use priornoesis_graph::ir::{
    EdgeProvenanceKind, GraphIr, UnresolvedRefKind, UnresolvedRefReason,
};
use priornoesis_graph::lang_registry::{
    descriptor_for, enabled_implemented_langs_mask, LanguageId, LanguageSupportStatus,
};
use priornoesis_graph::publish::{GraphPublisher, PublishHooks, PublishOptions, PublishOutcome};
use priornoesis_graph::scanner::{
    is_cpp_candidate_path, is_cpp_header_path, is_cpp_source_admitted,
    scan_workspace_worktree_with_options, ScanHooks, ScanOptions, LANG_MASK_CPP,
};
use priornoesis_graph::{
    Confidence, GraphIndexView, MmapCsrView, RelationKind, UnifiedSymbolResolver,
    WorkspaceGraphBuilder,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use tempfile::TempDir;

fn build_cpp_map(files: &[(&str, &[u8])]) -> GraphIr {
    let map: BTreeMap<String, Vec<u8>> = files
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_vec()))
        .collect();
    WorkspaceGraphBuilder::build_full_from_map_with_manifests(&map, &BTreeMap::new())
        .unwrap()
        .into_graph()
}

fn has_call(g: &GraphIr, src: &str, dst: &str, prov: EdgeProvenanceKind) -> bool {
    g.edges.iter().any(|e| {
        e.src == src
            && e.dst == dst
            && e.relation == RelationKind::Calls
            && e.provenance.kind == prov
    })
}

#[test]
fn cpp_c01_admission_exclusions_cmake_build_lex_and_single_parse() {
    for ok in ["a.cpp", "b.cc", "c.cxx", "d.hpp", "e.hh", "f.hxx"] {
        assert!(is_cpp_candidate_path(ok), "expected candidate: {ok}");
        assert!(
            is_cpp_source_admitted(ok, b"int x = 1;\n"),
            "expected admitted: {ok}"
        );
    }
    for bad in ["a.c", "b.h", "C.CPP", "D.HPP", "e.ipp", "f.ixx", "g.cppm"] {
        assert!(!is_cpp_candidate_path(bad), "expected excluded path: {bad}");
        assert!(!is_cpp_source_admitted(bad, b"int x = 1;\n"));
    }
    assert!(is_cpp_header_path("a.hpp"));
    assert!(is_cpp_header_path("a.hh"));
    assert!(is_cpp_header_path("a.hxx"));
    assert!(!is_cpp_header_path("a.h"));

    // Reject BOM, NUL, invalid UTF-8, trigraphs, digraphs, whitespace-after-backslash
    assert!(!is_cpp_source_admitted("a.cpp", b"\xEF\xBB\xBFint x = 1;\n"));
    assert!(!is_cpp_source_admitted("a.cpp", b"int x = 1;\0\n"));
    assert!(!is_cpp_source_admitted("a.cpp", b"int x = \xFF;\n"));
    assert!(!is_cpp_source_admitted("a.cpp", b"int x = 1; ??/\n"));
    assert!(!is_cpp_source_admitted("a.cpp", b"int a<:1:>;\n"));
    assert!(!is_cpp_source_admitted("a.cpp", b"int x = 1; \\ \nint y = 2;\n"));

    // D-CPP-LEX: valid C++14 digit separators & raw strings admitted; malformed fail-closed
    assert!(is_cpp_source_admitted(
        "a.cpp",
        b"int a = 1'000'000; int b = 0xFF'FF;\n"
    ));
    assert!(is_cpp_source_admitted(
        "a.cpp",
        b"const char* s = R\"tag(// #include \"x.hpp\"\n)tag\";\n"
    ));
    assert!(!is_cpp_source_admitted("a.cpp", b"int bad = 1''000;\n"));
    assert!(!is_cpp_source_admitted(
        "a.cpp",
        b"const char* bad = R\"tag(unterminated\";\n"
    ));

    // cmake-build-* suppressed while build/ and out/ admitted
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("cmake-build-debug")).unwrap();
    fs::create_dir_all(ws.join("build")).unwrap();
    fs::create_dir_all(ws.join("out")).unwrap();
    fs::write(ws.join("main.cpp"), b"int main_fn() { return 1; }\n").unwrap();
    fs::write(ws.join("build/b.cpp"), b"int b_fn() { return 2; }\n").unwrap();
    fs::write(ws.join("out/o.cc"), b"int o_fn() { return 3; }\n").unwrap();
    fs::write(
        ws.join("cmake-build-debug/gen.cpp"),
        b"int gen_fn() { return 4; }\n",
    )
    .unwrap();

    let snap = scan_workspace_worktree_with_options(
        &ws,
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(snap.sources.contains_key("main.cpp"));
    assert!(snap.sources.contains_key("build/b.cpp"));
    assert!(snap.sources.contains_key("out/o.cc"));
    assert!(!snap.sources.contains_key("cmake-build-debug/gen.cpp"));

    // Single-parse invariant: 3 admitted files => 3 parse calls
    reset_cpp_thread_parse_stats();
    let b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_eq!(cpp_thread_parse_stats().file_parse_calls, 3);
    assert_eq!(b.graph().files.len(), 3);
}

#[test]
fn cpp_c02_namespaces_reopening_aliases_and_anonymous_isolation() {
    let g = build_cpp_map(&[
        (
            "ns.hpp",
            b"namespace a { namespace b { inline int f(int x); } }\nnamespace a::b { inline int f(int x) { return x + 1; } }\n",
        ),
        (
            "main.cpp",
            b"#include \"ns.hpp\"\nnamespace x = a::b;\nnamespace { int secret(int v) { return v; } }\nint run() { return ::a::b::f(1) + x::f(2) + secret(3); }\n",
        ),
        (
            "other.cpp",
            b"namespace { int secret(int v) { return v + 9; } }\nint call_other() { return secret(4); }\n",
        ),
    ]);
    assert!(g.nodes.contains_key("ns.hpp::a.b.f#function"));
    assert!(has_call(
        &g,
        "main.cpp::run#function",
        "ns.hpp::a.b.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));
    assert!(has_call(
        &g,
        "main.cpp::run#function",
        "main.cpp::<anon>.secret#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(has_call(
        &g,
        "other.cpp::call_other#function",
        "other.cpp::<anon>.secret#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(!g.edges.iter().any(|e| {
        e.src == "main.cpp::run#function" && e.dst == "other.cpp::<anon>.secret#function"
    }));
}

#[test]
fn cpp_c03_class_member_ctor_dtor_out_of_class_and_prototype_exclusions() {
    let g = build_cpp_map(&[(
        "foo.cpp",
        b"namespace ns {\nusing Id = int;\nclass Cls {\npublic:\n    Cls() {}\n    ~Cls() {}\n    int m(int x);\n    int proto_only(int x);\n    int def_fn(int x) = delete;\n    virtual int pure(int x) = 0;\n    int operator+(int x) { return x; }\n};\nint Cls::m(int x) { return x; }\n}\n",
    )]);
    assert!(g.nodes.contains_key("foo.cpp::ns.Id#type_alias"));
    assert!(g.nodes.contains_key("foo.cpp::ns.Cls#class"));
    assert!(g.nodes.contains_key("foo.cpp::ns.Cls.Cls#constructor"));
    assert!(g.nodes.contains_key("foo.cpp::ns.Cls.~Cls#destructor"));
    assert!(g.nodes.contains_key("foo.cpp::ns.Cls.m#method"));
    assert!(!g.nodes.contains_key("foo.cpp::ns.Cls.proto_only#method"));
    assert!(!g.nodes.contains_key("foo.cpp::ns.Cls.def_fn#method"));
    assert!(!g.nodes.contains_key("foo.cpp::ns.Cls.pure#method"));
    assert!(!g.nodes.keys().any(|k| k.contains("operator+")));
}

#[test]
fn cpp_c04_include_resolution_p1_u1_cycles_and_competing_basenames() {
    let g_ok = build_cpp_map(&[
        ("inc/api.hpp", b"int svc(int x);\n"),
        (
            "src/main.cpp",
            b"#include \"../inc/api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n",
        ),
    ]);
    assert!(g_ok.edges.iter().any(|e| {
        e.src == "src/main.cpp::<module>#module"
            && e.dst == "inc/api.hpp::<module>#module"
            && e.relation == RelationKind::ImportsFrom
            && e.provenance.kind == EdgeProvenanceKind::RelativeImportModule
    }));

    let g_bad = build_cpp_map(&[
        ("c_hdr.h", b"int c_f(int x);\n"),
        ("cyc_a.hpp", b"#include \"cyc_b.hpp\"\n"),
        ("cyc_b.hpp", b"#include \"cyc_a.hpp\"\n"),
        (
            "main.cpp",
            b"#include \"c_hdr.h\"\n#include <vector>\n#include \"missing.hpp\"\n#include HDR_MACRO\n#include \"cyc_a.hpp\"\nint helper(int x) { return x; }\nint run() { return helper(1); }\n",
        ),
    ]);
    assert!(!has_call(
        &g_bad,
        "main.cpp::run#function",
        "main.cpp::helper#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(g_bad.unresolved_references.iter().any(|u| {
        u.file == "cyc_a.hpp" && u.reason == UnresolvedRefReason::ReExportCycle
    }));
}

#[test]
fn cpp_c05_c23_decl_def_compat_and_portable_literal_typing() {
    let g = build_cpp_map(&[(
        "main.cpp",
        b"int f_int(int x);\nint f_int(int x) { return x; }\nchar f_char(char c) { return c; }\nbool f_bool(bool b) { return b; }\ndouble f_dbl(double d) { return d; }\nint mismatch(int x);\ndouble mismatch(double x) { return x; }\nint run() {\n    int x = 1;\n    int a = f_int(1);\n    char b = f_char('a');\n    bool c = f_bool(true);\n    int d = f_int('a');\n    int e = f_int(true);\n    double f = f_dbl(1);\n    int g = f_int(40000);\n    int h = f_int(&x);\n    return a + b + c + d + e + f + g + h;\n}\n",
    )]);
    assert!(has_call(
        &g,
        "main.cpp::run#function",
        "main.cpp::f_int#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(has_call(
        &g,
        "main.cpp::run#function",
        "main.cpp::f_char#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(has_call(
        &g,
        "main.cpp::run#function",
        "main.cpp::f_bool#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(!has_call(
        &g,
        "main.cpp::run#function",
        "main.cpp::f_dbl#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert_eq!(
        g.edges
            .iter()
            .filter(|e| e.src == "main.cpp::run#function" && e.dst == "main.cpp::f_int#function")
            .count(),
        1
    );
}

#[test]
fn cpp_c06_c21_o2_overload_completeness_and_redecl_equivalence() {
    let g_pos = build_cpp_map(&[(
        "ok.cpp",
        b"int run_fn(int x);\nint run_fn(const int x);\nint run_fn(int x) { return x; }\nint caller() { return run_fn(1); }\n",
    )]);
    assert!(has_call(
        &g_pos,
        "ok.cpp::caller#function",
        "ok.cpp::run_fn#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    let g_neg = build_cpp_map(&[(
        "ov.cpp",
        b"int ov1(int x) { return x; }\nint ov1(int x, int y) { return x + y; }\nint ov2(int x) { return x; }\ndouble ov2(double x) { return x; }\ntemplate<typename T> T tpl(T x) { return x; }\nint tpl(int x) { return x; }\nstruct DelBox {\n    int del(int x) = delete;\n    int del(double x) { return 1; }\n    int cm(int x) { return x; }\n    int cm(int x) const { return x; }\n    int run_del() { return del(1) + cm(1); }\n};\nint caller() { return ov1(1) + ov2(1) + tpl(1); }\n",
    )]);
    assert!(!g_neg
        .edges
        .iter()
        .any(|e| e.src == "ov.cpp::caller#function" && e.relation == RelationKind::Calls));
    assert!(!g_neg
        .edges
        .iter()
        .any(|e| e.src == "ov.cpp::DelBox.run_del#method" && e.relation == RelationKind::Calls));
    assert_eq!(
        g_neg
            .unresolved_references
            .iter()
            .filter(|u| {
                u.file == "ov.cpp"
                    && u.kind == UnresolvedRefKind::Call
                    && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
            })
            .count(),
        5
    );
}

#[test]
fn cpp_c07_adl_and_using_uncertainty() {
    let g = build_cpp_map(&[(
        "adl.cpp",
        b"namespace ns {\nstruct S { int v; };\nint f(int x) { return x; }\nint g(S s) { return s.v; }\n}\nnamespace tainted {\nusing namespace ns;\nint h(int x) { return x; }\n}\nusing ns::f;\nint run() {\n    ns::S s;\n    int a = ns::f(1);\n    int b = f(2);\n    int c = g(s);\n    int d = tainted::h(3);\n    return a + b + c + d;\n}\n",
    )]);
    assert!(has_call(
        &g,
        "adl.cpp::run#function",
        "adl.cpp::ns.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));
    assert!(has_call(
        &g,
        "adl.cpp::run#function",
        "adl.cpp::ns.f#function",
        EdgeProvenanceKind::ImportedDirectCall
    ));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.dst == "adl.cpp::ns.g#function" && e.relation == RelationKind::Calls));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.dst == "adl.cpp::tainted.h#function" && e.relation == RelationKind::Calls));
}

#[test]
fn cpp_c08_lexical_ordering_and_declarator_shadowing() {
    let g = build_cpp_map(&[(
        "ord.cpp",
        b"int helper(int x) { return x; }\nint bad_order() { return later(1); }\nint later(int x) { return x; }\nint shadow() { int helper = helper(1); return helper; }\nstruct Box {\n    int a() { return b(1); }\n    int b(int x) { return x; }\n};\n",
    )]);
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "ord.cpp::bad_order#function" && e.relation == RelationKind::Calls));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "ord.cpp::shadow#function" && e.relation == RelationKind::Calls));
    assert!(has_call(
        &g,
        "ord.cpp::Box.a#method",
        "ord.cpp::Box.b#method",
        EdgeProvenanceKind::SelfDirectMethodCall
    ));
}

#[test]
fn cpp_c09_preprocessor_and_active_guard_macro_collisions() {
    let g_inert = build_cpp_map(&[
        (
            "guard.hpp",
            b"#ifndef GUARD_HPP\n#define GUARD_HPP\nint helper(int x);\n#endif\n",
        ),
        (
            "main.cpp",
            b"#include \"guard.hpp\"\nint helper(int x) { return x; }\nint run() { return helper(1); }\n",
        ),
    ]);
    assert!(has_call(
        &g_inert,
        "main.cpp::run#function",
        "main.cpp::helper#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    let g_collide = build_cpp_map(&[
        (
            "guard.hpp",
            b"#ifndef helper\n#define helper\nint other(int x);\n#endif\n",
        ),
        (
            "main.cpp",
            b"#include \"guard.hpp\"\nint helper(int x) { return x; }\nint run() { return helper(1); }\n",
        ),
    ]);
    assert!(!g_collide
        .edges
        .iter()
        .any(|e| e.src == "main.cpp::run#function" && e.relation == RelationKind::Calls));
    assert!(g_collide.unresolved_references.iter().any(|u| {
        u.file == "main.cpp" && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));
}

#[test]
fn cpp_c10_c24_header_context_independence_and_anon_ns_isolation() {
    let g_ok = build_cpp_map(&[
        (
            "hdr.hpp",
            b"namespace { int priv(int x) { return x; } }\ninline int pub_leaf(int x) { return x; }\ninline int pub_call(int x) { return pub_leaf(x); }\n",
        ),
        (
            "tu1.cpp",
            b"#include \"hdr.hpp\"\nint u1() { return pub_call(1) + priv(1); }\n",
        ),
        (
            "tu2.cpp",
            b"#include \"hdr.hpp\"\nint u2() { return pub_call(2); }\n",
        ),
    ]);
    assert!(has_call(
        &g_ok,
        "hdr.hpp::pub_call#function",
        "hdr.hpp::pub_leaf#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    // CPP-C24: anon-ns in header never exported to tu1.cpp
    assert!(!g_ok.edges.iter().any(|e| {
        e.src == "tu1.cpp::u1#function" && e.dst == "hdr.hpp::<anon>.priv#function"
    }));

    // Negative context-dependent header check: one includer taints via #define pub_leaf other
    let g_tainted = build_cpp_map(&[
        (
            "hdr.hpp",
            b"inline int pub_leaf(int x) { return x; }\ninline int pub_call(int x) { return pub_leaf(x); }\n",
        ),
        (
            "tu1.cpp",
            b"#include \"hdr.hpp\"\nint u1() { return pub_call(1); }\n",
        ),
        (
            "tu2.cpp",
            b"#define pub_leaf other\n#include \"hdr.hpp\"\nint u2() { return pub_call(2); }\n",
        ),
    ]);
    assert!(!has_call(
        &g_tainted,
        "hdr.hpp::pub_call#function",
        "hdr.hpp::pub_leaf#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
}

#[test]
fn cpp_c11_c22_c25_m2_member_calls_hiding_and_inherited_virtual() {
    let g = build_cpp_map(&[(
        "cls.cpp",
        b"namespace ns {\nclass Base {\npublic:\n    static int sfn(int x) { return x; }\n    int m(int x) { return x; }\n    int cm(int x) const { return m(x); }\n    virtual int vrun(int x) { return x; }\n    int hrun(int x) { return x; }\nprivate:\n    int priv(int x) { return x; }\n};\nclass Derived : public Base {\npublic:\n    int call_self() { return this->m(1) + m(2); }\n    int vrun(int x) { return x + 1; }\n    int exec_virt() { return vrun(1); }\n};\nclass Hider : public Base {\npublic:\n    int hrun;\n    int exec_hide() { return hrun(1); }\n};\n}\nint caller(ns::Derived d, ns::Derived* p, ns::Derived& r) {\n    int a = ns::Base::sfn(1);\n    int b = d.m(1);\n    int c = p->m(1);\n    int e = r.m(1);\n    return a + b + c + e;\n}\n",
    )]);
    assert!(g.edges.iter().any(|e| {
        e.src == "cls.cpp::ns.Derived#class"
            && e.dst == "cls.cpp::ns.Base#class"
            && e.relation == RelationKind::Inherits
            && e.provenance.kind == EdgeProvenanceKind::ExplicitClassBase
    }));
    assert!(has_call(
        &g,
        "cls.cpp::caller#function",
        "cls.cpp::ns.Base.sfn#method",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));
    assert_eq!(
        g.edges
            .iter()
            .filter(|e| {
                e.src == "cls.cpp::ns.Derived.call_self#method"
                    && e.dst == "cls.cpp::ns.Base.m#method"
                    && e.relation == RelationKind::Calls
                    && e.provenance.kind == EdgeProvenanceKind::SelfDirectMethodCall
            })
            .count(),
        2
    );
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "cls.cpp::caller#function" && e.dst == "cls.cpp::ns.Base.m#method"));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "cls.cpp::ns.Base.cm#method" && e.relation == RelationKind::Calls));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "cls.cpp::ns.Derived.exec_virt#method" && e.relation == RelationKind::Calls));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "cls.cpp::ns.Hider.exec_hide#method" && e.relation == RelationKind::Calls));

    // Negative: private/protected external call, friend non-grant, volatile/&/&&, multiple/virtual base
    let g_neg = build_cpp_map(&[(
        "neg_cls.cpp",
        b"class A { public: int a(int x) { return x; } };\nclass B { public: int b(int x) { return x; } };\nclass Multi : public A, public B { public: int m() { return a(1); } };\nclass VirtBase : public virtual A { public: int m() { return a(1); } };\nclass Guarded {\n    friend int fr_fn(Guarded&);\n    int secret(int x) { return x; }\npublic:\n    static int s_priv(int x) { return x; }\n    int vol_m(int x) volatile { return x; }\n    int lref_m(int x) & { return x; }\n    int rref_m(int x) && { return x; }\n    int call_qual() { return vol_m(1) + lref_m(1) + rref_m(1); }\n};\nint fr_fn(Guarded&) { return Guarded::s_priv(1); }\n",
    )]);
    assert!(!g_neg
        .edges
        .iter()
        .any(|e| e.src == "neg_cls.cpp::Guarded.call_qual#method" && e.relation == RelationKind::Calls));
    assert!(!g_neg
        .edges
        .iter()
        .any(|e| e.src == "neg_cls.cpp::Multi.m#method" && e.relation == RelationKind::Calls));
    assert!(!g_neg
        .edges
        .iter()
        .any(|e| e.src == "neg_cls.cpp::VirtBase.m#method" && e.relation == RelationKind::Calls));
    // Note: s_priv is private, fr_fn has friend (non-granted in source-only)
    assert!(!g_neg
        .edges
        .iter()
        .any(|e| e.src == "neg_cls.cpp::fr_fn#function" && e.relation == RelationKind::Calls));
}

#[test]
fn cpp_c12_c26_rejected_header_inventory_and_empty_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_rej");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::write(ws.join("api.hpp"), b"int svc(int x);\n").unwrap();
    fs::write(ws.join("sub/api.hpp"), b"\xEF\xBB\xBFint other(int x);\n").unwrap();
    fs::write(
        ws.join("main.cpp"),
        b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n",
    )
    .unwrap();
    let b = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert!(b.graph().unresolved_references.iter().any(|u| {
        u.file == "main.cpp"
            && matches!(
                u.reason,
                UnresolvedRefReason::AmbiguousTarget { ref candidates }
                    if candidates == &vec!["api.hpp".to_string(), "sub/api.hpp".to_string()]
            )
    }));
    fs::remove_file(ws.join("sub/api.hpp")).unwrap();
    let b2 = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert!(has_call(
        b2.graph(),
        "main.cpp::run#function",
        "main.cpp::svc#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
}

#[test]
fn cpp_c13_effective_linkage_and_extern_c_isolation() {
    let g = build_cpp_map(&[
        ("a.cpp", b"static int helper(int x) { return x; }\n"),
        (
            "b.cpp",
            b"int helper(int x);\nint run() { return helper(1); }\n",
        ),
        (
            "ec.cpp",
            b"extern \"C\" int ec_fn(int x);\nint ec_fn(int x) { return x; }\nint run_ec() { return ec_fn(1); }\n",
        ),
    ]);
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "b.cpp::run#function" && e.relation == RelationKind::Calls));
    assert!(!g
        .edges
        .iter()
        .any(|e| e.src == "ec.cpp::run_ec#function" && e.relation == RelationKind::Calls));

    #[cfg(feature = "lang-c")]
    {
        // extern "C" in .cpp never bridges to a .c definition in PartitionKind::C
        let g_cross = build_cpp_map(&[
            ("c_impl.c", b"int cross_fn(int x) { return x; }\n"),
            (
                "cpp_call.cpp",
                b"extern \"C\" int cross_fn(int x);\nint run_cross() { return cross_fn(1); }\n",
            ),
        ]);
        assert!(!g_cross
            .edges
            .iter()
            .any(|e| e.src == "cpp_call.cpp::run_cross#function" && e.relation == RelationKind::Calls));
    }
}

#[test]
fn cpp_c14_five_way_lifecycle_and_transitions() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();

    let api_hpp = b"int svc(int x);\n";
    let main_cpp =
        b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";
    fs::write(ws.join("api.hpp"), api_hpp).unwrap();
    fs::write(ws.join("main.cpp"), main_cpp).unwrap();

    let mut inc = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let p1 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        p1.outcome,
        PublishOutcome::Published { generation_id: 1, .. }
    ));

    // Transition: Add overload -> O2 AmbiguousTarget -> remove overload -> restored
    let main_ov = b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint svc(int x, int y) { return x + y; }\nint run() { return svc(1); }\n";
    fs::write(ws.join("main.cpp"), main_ov).unwrap();
    let upd_ov = BTreeMap::from([("main.cpp".to_string(), main_ov.to_vec())]);
    inc.apply_changes(&upd_ov, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let cold_ov = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_eq!(inc.graph(), cold_ov.graph());
    assert!(!cold_ov
        .graph()
        .edges
        .iter()
        .any(|e| e.relation == RelationKind::Calls));

    fs::write(ws.join("main.cpp"), main_cpp).unwrap();
    let upd_ok = BTreeMap::from([("main.cpp".to_string(), main_cpp.to_vec())]);
    inc.apply_changes(&upd_ok, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let cold_ok = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    assert_eq!(inc.graph(), cold_ok.graph());
    assert!(has_call(
        cold_ok.graph(),
        "main.cpp::run#function",
        "main.cpp::svc#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
}

#[test]
fn cpp_c17_c19_c20_csr_unified_and_registry() {
    let d = descriptor_for(LanguageId::Cpp);
    assert_eq!(d.support_status, LanguageSupportStatus::Implemented);
    assert_eq!(d.grammar_epoch, Some(1));
    assert_ne!(enabled_implemented_langs_mask() & LANG_MASK_CPP, 0);

    for ext in ["a.cpp", "b.cc", "c.cxx", "d.hpp", "e.hh", "f.hxx"] {
        assert_eq!(
            UnifiedSymbolResolver::expected_ast_v2_lang_for_path(ext),
            Some("cpp")
        );
    }

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("api.hpp"), b"int svc(int x);\n").unwrap();
    fs::write(
        ws.join("main.cpp"),
        b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n",
    )
    .unwrap();

    let ws_builder = WorkspaceGraphBuilder::build_full_from_dir(&ws).unwrap();
    let run_edge = ws_builder
        .graph()
        .edges
        .iter()
        .find(|e| e.src == "main.cpp::run#function" && e.dst == "main.cpp::svc#function")
        .expect("exact direct call edge");
    assert_eq!(run_edge.relation, RelationKind::Calls);
    assert_eq!(run_edge.confidence, Confidence::Extracted);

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
    assert_eq!(FileKind::Cpp as u8, 15);
    assert_eq!(FileKind::CppHeader as u8, 16);
    let (bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    let view = OwnedCsrView::from_bytes(&bytes).unwrap();
    assert_eq!(view.file_capability("api.hpp").unwrap().language, "cpp");
    assert_eq!(
        view.file_capability("main.cpp").unwrap().call_graph,
        "cpp_ast_v2_cross_file"
    );

    // FileKindCapabilityMismatch rejected
    let mut bad_cap = snap.clone();
    bad_cap.file_capabilities[1].language = 9;
    let (bad_cap_bytes, _) = serialize_framed_snapshot(&bad_cap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_cap_bytes),
        Err(SnapshotValidationError::FileKindCapabilityMismatch { .. })
    ));

    snap.files[0].kind = 19;
    let (bad_bytes, _) = serialize_framed_snapshot(&snap).unwrap();
    assert!(matches!(
        OwnedCsrView::from_bytes(&bad_bytes),
        Err(SnapshotValidationError::InvalidFileKind(19))
    ));

    // Unified AST-v2 symbol verification & relocation on shifted C++ function
    use priornoesis_symbol::AnchorResolver;
    let shifted_src = b"#include \"api.hpp\"\nint padding() { return 0; }\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";
    let svc_node = ws_builder.graph().nodes.get("main.cpp::svc#function").unwrap();
    let resolver = UnifiedSymbolResolver::new();
    let ver = resolver.verify_anchor_bytes(
        &priornoesis_symbol::AnchorVerifyInput {
            rel_path: "main.cpp",
            symbol_name: Some("svc"),
            canonical_key: Some("main.cpp::svc#function"),
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: svc_node.ast_v2_fp.as_deref(),
        },
        shifted_src,
    );
    assert_eq!(ver.state, priornoesis_symbol::AnchorState::AnchorUnchanged);

    let pub_res = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        pub_res.outcome,
        PublishOutcome::Published { generation_id: 1, .. }
    ));
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    let sym = mmap.lookup_symbol("main.cpp::svc#function").unwrap();
    assert_eq!(mmap.incoming_edges(sym.id).len(), 1);
}

#[cfg(feature = "lang-c")]
#[test]
fn cpp_c18_mixed_c_and_cpp_disjointness_and_active_c_only_fixture() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_mix");
    let graphs_c_only = tmp.path().join("graphs_c_only");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("api.h"), b"int svc(int x);\n").unwrap();
    fs::write(
        ws.join("main.c"),
        b"#include \"api.h\"\nint svc(int x) { return x; }\nint run(void) { return svc(1); }\n",
    )
    .unwrap();
    fs::write(ws.join("cpp_api.hpp"), b"int cpp_fn(int x);\n").unwrap();
    fs::write(
        ws.join("cpp_main.cpp"),
        b"#include \"cpp_api.hpp\"\nint cpp_fn(int x) { return x; }\nint cpp_run() { return cpp_fn(1); }\n",
    )
    .unwrap();

    // Active C-only fixture under combined C+C++ binary with LANG_MASK_C excludes .cpp/.hpp
    // and preserves exact accepted C dirty_sig 4c588d6cd1a9c066fe0333b401368993
    let p_c1 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs_c_only,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: priornoesis_graph::scanner::LANG_MASK_C,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let m1 = match p_c1.outcome {
        PublishOutcome::Published { generation_id: 1, manifest } => manifest,
        other => panic!("expected Published gen 1, got {other:?}"),
    };
    assert_eq!(m1.dirty_sig_hex, "4c588d6cd1a9c066fe0333b401368993");
    let layout_c = GraphPublisher::layout_for_worktree(&ws, &graphs_c_only).unwrap();
    let view_c = unsafe { MmapCsrView::open_latest(&layout_c) }.unwrap();
    assert_eq!(view_c.file_capability("main.c").unwrap().language, "c");
    assert!(view_c.file_capability("cpp_main.cpp").is_none());
    assert!(view_c.file_capability("cpp_api.hpp").is_none());

    let p_c2 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs_c_only,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: priornoesis_graph::scanner::LANG_MASK_C,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        p_c2.outcome,
        PublishOutcome::ReusedExisting { generation_id: 1, .. }
    ));

    let g_mix = WorkspaceGraphBuilder::build_full_from_dir(&ws)
        .unwrap()
        .into_graph();
    assert!(has_call(
        &g_mix,
        "main.c::run#function",
        "main.c::svc#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(has_call(
        &g_mix,
        "cpp_main.cpp::cpp_run#function",
        "cpp_main.cpp::cpp_fn#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
}

#[test]
fn cpp_r01_lexical_guard_collision_duplicate_guard_and_body_local_preproc() {
    // R01-A: Canonical guard colliding with keyword, declaration, param, or enclosing-call target
    let g_kw = build_cpp_map(&[
        ("g.hpp", b"#ifndef return\n#define return\nint hdr_fn();\n#endif\n"),
        (
            "main.cpp",
            b"#include \"g.hpp\"\nint leaf(int x) { return x; }\nint run() { return leaf(1); }\n",
        ),
    ]);
    assert!(!g_kw.edges.iter().any(|e| e.relation == RelationKind::Calls));

    let g_decl = build_cpp_map(&[
        ("g.hpp", b"#ifndef helper\n#define helper\nint x;\n#endif\n"),
        (
            "main.cpp",
            b"#include \"g.hpp\"\nint helper(int x) { return x; }\nint run() { return helper(1); }\n",
        ),
    ]);
    assert!(!g_decl.edges.iter().any(|e| e.relation == RelationKind::Calls));

    let g_param_encl = build_cpp_map(&[
        ("g.hpp", b"#ifndef inner\n#define inner\nint x;\n#endif\n"),
        (
            "main.cpp",
            b"#include \"g.hpp\"\nint inner(int v) { return v; }\nint outer(int a) { return a; }\nint run() { return outer(inner(1)); }\n",
        ),
    ]);
    assert!(!g_param_encl.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // R01-A positive exclusion: guard spelling ONLY inside comments/strings/raw-strings does NOT collide
    let g_safe_str = build_cpp_map(&[
        ("g.hpp", b"#ifndef GUARD_SAFE_HPP\n#define GUARD_SAFE_HPP\nint leaf(int x);\n#endif\n"),
        (
            "main.cpp",
            b"#include \"g.hpp\"\n// GUARD_SAFE_HPP\n/* GUARD_SAFE_HPP */\nconst char* s = \"GUARD_SAFE_HPP\";\nconst char* r = R\"tag(GUARD_SAFE_HPP)tag\";\nint leaf(int x) { return x; }\nint run() { return leaf(1); }\n",
        ),
    ]);
    assert!(has_call(
        &g_safe_str,
        "main.cpp::run#function",
        "main.cpp::leaf#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    // R01-B: Duplicate guard macro ownership across first.hpp & second.hpp taints TU
    let g_dup = build_cpp_map(&[
        ("first.hpp", b"#ifndef SHARED_G\n#define SHARED_G\nint a();\n#endif\n"),
        ("second.hpp", b"#ifndef SHARED_G\n#define SHARED_G\nint leaf(int x) { return x; }\n#endif\n"),
        (
            "main.cpp",
            b"#include \"first.hpp\"\n#include \"second.hpp\"\nint leaf(int x) { return x; }\nint run() { return leaf(1); }\n",
        ),
    ]);
    assert!(!g_dup.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // R01-C: Body-local preprocessor directives inside function bodies
    for body_stmt in [
        "#define helper other",
        "#undef helper",
        "#ifdef FOO\nint y = 0;\n#endif",
        "#include \"api.hpp\"",
    ] {
        let main_src = format!(
            "#include \"api.hpp\"\nint helper(int x) {{ return x; }}\nint other(int x) {{ return x; }}\nvoid configure() {{\n{body_stmt}\n}}\nint caller() {{ return helper(1); }}\n"
        );
        let g_r01c = build_cpp_map(&[
            ("api.hpp", b"int api_decl(int x);\n"),
            ("main.cpp", main_src.as_bytes()),
        ]);
        assert!(
            !g_r01c.edges.iter().any(|e| e.relation == RelationKind::Calls),
            "body-local directive '{body_stmt}' must suppress Calls"
        );
        assert!(g_r01c.edges.iter().any(|e| {
            e.src == "main.cpp::<module>#module"
                && e.dst == "api.hpp::<module>#module"
                && e.relation == RelationKind::ImportsFrom
        }));
    }
}

#[test]
fn cpp_r02_multi_declarator_shadowed_ns_alias_and_winning_scope_lookup() {
    // R02-A: Local & top-level multi-declarators (including function-pointer declarators) block shadowing
    let g_local_fnptr = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nint other(int x) { return x + 1; }\nint run() {\n    int unused = 0, (*helper)(int) = other;\n    return helper(1);\n}\n",
    )]);
    assert!(!g_local_fnptr.edges.iter().any(|e| e.relation == RelationKind::Calls));

    let g_local_var = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nint run() {\n    int a = 0, helper = 1;\n    return helper;\n}\nint caller() { return helper(1); }\n",
    )]);
    assert!(has_call(
        &g_local_var,
        "main.cpp::caller#function",
        "main.cpp::helper#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    let g_top_fnptr = build_cpp_map(&[(
        "main.cpp",
        b"int other(int x) { return x + 1; }\nint x = 0, (*helper)(int) = other;\nint run() { return helper(1); }\n",
    )]);
    assert!(!g_top_fnptr.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // R02-B: Shadowed inner namespace alias wins over outer namespace alias (call & inheritance)
    let g_alias_shadow = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } struct Base {}; }\nnamespace B { int f(int x) { return x + 1; } struct Base {}; }\nnamespace X = A;\nnamespace N {\n    namespace X = B;\n    struct D : X::Base {};\n    int run() { return X::f(1); }\n}\n",
    )]);
    assert!(has_call(
        &g_alias_shadow,
        "main.cpp::N.run#function",
        "main.cpp::B.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));
    assert!(!has_call(
        &g_alias_shadow,
        "main.cpp::N.run#function",
        "main.cpp::A.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));
    assert!(g_alias_shadow.edges.iter().any(|e| {
        e.src == "main.cpp::N.D#struct"
            && e.dst == "main.cpp::B.Base#struct"
            && e.relation == RelationKind::Inherits
    }));
    assert!(!g_alias_shadow.edges.iter().any(|e| {
        e.src == "main.cpp::N.D#struct"
            && e.dst == "main.cpp::A.Base#struct"
            && e.relation == RelationKind::Inherits
    }));

    // R02-C: Winning lexical scope stops at nearer namespace/class/type-alias/non-func without outer fallthrough
    let g_ns_stop = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } struct Base {}; }\nnamespace N {\n    namespace A { int g(int x) { return x; } struct Other {}; }\n    struct D : A::Base {};\n    int run() { return A::f(1); }\n}\n",
    )]);
    assert!(!g_ns_stop.edges.iter().any(|e| e.relation == RelationKind::Calls));
    assert!(!g_ns_stop.edges.iter().any(|e| e.relation == RelationKind::Inherits));

    let g_nonfunc_stop = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nnamespace N {\n    int A = 0;\n    int run() { return A::f(1); }\n}\n",
    )]);
    assert!(!g_nonfunc_stop.edges.iter().any(|e| e.relation == RelationKind::Calls));
}

#[test]
fn cpp_r03_provider_taint_effective_internal_linkage_and_unincluded_header_defs() {
    // R03-A: Tainted provider TU blocked for free functions & out-of-class member defs
    let g_taint_prov = build_cpp_map(&[
        ("api.hpp", b"int service(int x);\nstruct S { static int sm(int x); int m(int x); };\n"),
        (
            "provider.cpp",
            b"#include \"api.hpp\"\n#define service other\nint service(int x) { return x; }\nint S::sm(int x) { return x; }\nint S::m(int x) { return x; }\n",
        ),
        (
            "main.cpp",
            b"#include \"api.hpp\"\nstruct D : S { int call_m() { return m(1); } };\nint run() { return service(1) + S::sm(2); }\n",
        ),
    ]);
    assert!(!g_taint_prov.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // R03-B: Effective internal linkage via prior `static` declaration in provider TU or included header
    let g_eff_static = build_cpp_map(&[
        ("api.hpp", b"int helper(int x);\n"),
        ("priv.hpp", b"static int hdr_priv(int x);\n"),
        (
            "provider.cpp",
            b"#include \"priv.hpp\"\nstatic int helper(int x);\nint helper(int x) { return x; }\nint hdr_priv(int x) { return x; }\nint local_call() { return helper(1) + hdr_priv(2); }\n",
        ),
        (
            "main.cpp",
            b"#include \"api.hpp\"\nint hdr_priv(int x);\nint run() { return helper(1) + hdr_priv(2); }\n",
        ),
    ]);
    assert!(!g_eff_static.edges.iter().any(|e| e.src == "main.cpp::run#function"));
    assert!(has_call(
        &g_eff_static,
        "provider.cpp::local_call#function",
        "provider.cpp::helper#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    // R03-C: Unincluded inline header never exports cross-TU; competing unsupported def blocks resolution
    let g_uninc = build_cpp_map(&[
        ("api.hpp", b"int hfn(int x);\n"),
        ("uninc.hpp", b"inline int hfn(int x) { return x; }\n"),
        ("main.cpp", b"#include \"api.hpp\"\nint run() { return hfn(1); }\n"),
    ]);
    assert!(!g_uninc.edges.iter().any(|e| e.relation == RelationKind::Calls));

    let g_competing_bad = build_cpp_map(&[
        ("api.hpp", b"int svc(int x);\n"),
        ("good.cpp", b"#include \"api.hpp\"\nint svc(int x) { return x; }\n"),
        ("bad.cpp", b"template <typename T> int svc(T x) { return x; }\n"),
        ("main.cpp", b"#include \"api.hpp\"\nint run() { return svc(1); }\n"),
    ]);
    assert!(!g_competing_bad.edges.iter().any(|e| e.relation == RelationKind::Calls));
}

#[test]
fn cpp_r04_header_context_independence_and_unincluded_standalone_headers() {
    // R04 overload injection before #include drops header-originating Calls
    let g_overload = build_cpp_map(&[
        (
            "api.hpp",
            b"namespace N {\ninline int f(int x) { return x; }\ninline int run() { return f(1); }\n}\n",
        ),
        (
            "main.cpp",
            b"namespace N { int f(double); }\n#include \"api.hpp\"\nint caller() { return N::run(); }\n",
        ),
    ]);
    assert!(!g_overload
        .edges
        .iter()
        .any(|e| e.src == "api.hpp::N.run#function" && e.relation == RelationKind::Calls));

    // Standalone unincluded header retains physical nodes + ImportsFrom and emits 0 Calls / 0 Inherits
    let g_standalone = build_cpp_map(&[
        ("base.hpp", b"struct Base { int x; };\n"),
        (
            "api.hpp",
            b"#include \"base.hpp\"\nstruct Derived : Base {};\nnamespace N {\ninline int f(int x) { return x; }\ninline int run() { return f(1); }\n}\n",
        ),
    ]);
    assert!(g_standalone.nodes.contains_key("api.hpp::N.run#function"));
    assert!(g_standalone.nodes.contains_key("api.hpp::Derived#struct"));
    assert!(g_standalone.edges.iter().any(|e| {
        e.src == "api.hpp::<module>#module"
            && e.dst == "base.hpp::<module>#module"
            && e.relation == RelationKind::ImportsFrom
    }));
    assert!(!g_standalone
        .edges
        .iter()
        .any(|e| matches!(e.relation, RelationKind::Calls | RelationKind::Inherits)));

    // Clean multi-TU inclusion emits both Calls & Inherits; adding conflicting tu3 drops them
    let base_hpp = b"struct Base { int x; };\n";
    let api_hpp = b"#include \"base.hpp\"\nstruct Derived : Base {};\nnamespace N {\ninline int f(int x) { return x; }\ninline int run() { return f(1); }\n}\n";
    let tu1 = b"#include \"api.hpp\"\nint u1() { return N::run(); }\n";
    let tu2 = b"#include \"api.hpp\"\nint u2() { return N::run(); }\n";
    let g_clean = build_cpp_map(&[
        ("base.hpp", base_hpp),
        ("api.hpp", api_hpp),
        ("tu1.cpp", tu1),
        ("tu2.cpp", tu2),
    ]);
    assert!(has_call(
        &g_clean,
        "api.hpp::N.run#function",
        "api.hpp::N.f#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(g_clean.edges.iter().any(|e| {
        e.src == "api.hpp::Derived#struct"
            && e.dst == "base.hpp::Base#struct"
            && e.relation == RelationKind::Inherits
    }));

    let g_tainted_tu3 = build_cpp_map(&[
        ("base.hpp", base_hpp),
        ("api.hpp", api_hpp),
        ("tu1.cpp", tu1),
        ("tu2.cpp", tu2),
        ("tu3.cpp", b"struct Base {};\n#include \"api.hpp\"\n"),
    ]);
    assert!(!g_tainted_tu3.edges.iter().any(|e| {
        e.src == "api.hpp::Derived#struct" && e.relation == RelationKind::Inherits
    }));
}

#[test]
fn cpp_c26_public_cpp_and_workspace_builder_rejected_header_lifecycle() {
    let api_hpp = b"int svc(int x);\n";
    let sub_rej = b"\xEF\xBB\xBFint bad(int x);\n";
    let main_cpp = b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n";

    // 1. Public CppGraphBuilder: rejected-only initial -> add api.hpp + main.cpp -> remove both -> recreate -> remove rejected
    let mut cpp_b = priornoesis_graph::CppGraphBuilder::build_from_sources(&BTreeMap::from([(
        "sub/api.hpp".to_string(),
        sub_rej.to_vec(),
    )]));
    assert!(cpp_b.graph().files.is_empty());
    cpp_b
        .apply_changes(
            &BTreeMap::from([
                ("api.hpp".to_string(), api_hpp.to_vec()),
                ("main.cpp".to_string(), main_cpp.to_vec()),
            ]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(!cpp_b.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
    assert!(cpp_b.graph().unresolved_references.iter().any(|u| {
        u.file == "main.cpp" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));

    // Rollback on invalid update preserves State A + rejected inventory
    cpp_b
        .apply_changes(
            &BTreeMap::new(),
            &BTreeSet::from(["api.hpp".to_string(), "main.cpp".to_string()]),
        )
        .unwrap();
    assert!(cpp_b.graph().files.is_empty());
    cpp_b
        .apply_changes(
            &BTreeMap::from([
                ("api.hpp".to_string(), api_hpp.to_vec()),
                ("main.cpp".to_string(), main_cpp.to_vec()),
            ]),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(!cpp_b.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));

    cpp_b
        .apply_changes(&BTreeMap::new(), &BTreeSet::from(["sub/api.hpp".to_string()]))
        .unwrap();
    assert!(has_call(
        cpp_b.graph(),
        "main.cpp::run#function",
        "main.cpp::svc#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    // 2. Public WorkspaceGraphBuilder: same rejected-only -> add -> remove -> recreate -> remove rejected
    let mut ws_b = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &BTreeMap::from([("sub/api.hpp".to_string(), sub_rej.to_vec())]),
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(ws_b.graph().files.is_empty());
    ws_b.apply_changes(
        &BTreeMap::from([
            ("api.hpp".to_string(), api_hpp.to_vec()),
            ("main.cpp".to_string(), main_cpp.to_vec()),
        ]),
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(!ws_b.graph().edges.iter().any(|e| e.relation == RelationKind::Calls));
    ws_b.apply_changes(
        &BTreeMap::new(),
        &BTreeSet::from(["sub/api.hpp".to_string()]),
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(has_call(
        ws_b.graph(),
        "main.cpp::run#function",
        "main.cpp::svc#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
}

#[test]
fn cpp_scan1_legacy_v1_snapshot_rejected_and_active_c_preserved() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_scan1");
    let graphs = tmp.path().join("graphs_scan1");
    fs::create_dir_all(&ws).unwrap();
    // Exact pinned `af35bbe` v1 fixture bytes
    fs::write(ws.join("api.hpp"), b"int svc(int x);\n").unwrap();
    fs::write(
        ws.join("main.cpp"),
        b"#include \"api.hpp\"\nint svc(int x) { return x; }\nint run() { return svc(1); }\n",
    )
    .unwrap();

    const LEGACY_AF35BBE_V1_DIRTY_SIG: &str = "e9e69190badd332c3e4fcf09491ac849";
    const LEGACY_A4B8556_V2_DIRTY_SIG: &str = "b7d2977e513fba4fb8444eedd3c6e76f";
    let scan_v3 = scan_workspace_worktree_with_options(
        &ws,
        &ScanHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let v3_sig = hex::encode(scan_v3.digest.dirty_sig);
    assert_ne!(v3_sig, LEGACY_AF35BBE_V1_DIRTY_SIG);
    assert_ne!(v3_sig, LEGACY_A4B8556_V2_DIRTY_SIG);

    let p1 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(p1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    // Reconstructed v1 & v2 manifests using the actual `af35bbe` v1 & `a4b8556` v2 dirty_sig_hex (NOT claimed as raw disk captures)
    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let manifest_path = layout.worktree_dir.join("manifest.json");
    let manifest_txt = fs::read_to_string(&manifest_path).unwrap();
    let v1_manifest_txt = manifest_txt.replace(&v3_sig, LEGACY_AF35BBE_V1_DIRTY_SIG);
    assert_ne!(v1_manifest_txt, manifest_txt);
    fs::write(&manifest_path, v1_manifest_txt).unwrap();

    let p2 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let m2 = match p2.outcome {
        PublishOutcome::Published { generation_id: 2, manifest } => manifest,
        other => panic!("expected Published gen 2 rejecting reconstructed v1 manifest, got {other:?}"),
    };
    assert_eq!(m2.dirty_sig_hex, v3_sig);

    let m2_txt = fs::read_to_string(&manifest_path).unwrap();
    let v2_manifest_txt = m2_txt.replace(&v3_sig, LEGACY_A4B8556_V2_DIRTY_SIG);
    assert_ne!(v2_manifest_txt, m2_txt);
    fs::write(&manifest_path, v2_manifest_txt).unwrap();

    let p2_v2 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let m3 = match p2_v2.outcome {
        PublishOutcome::Published { generation_id: 3, manifest } => manifest,
        other => panic!("expected Published gen 3 rejecting reconstructed v2 manifest, got {other:?}"),
    };
    assert_eq!(m3.dirty_sig_hex, v3_sig);

    let p3 = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        ScanOptions {
            enabled_langs_mask: LANG_MASK_CPP,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        p3.outcome,
        PublishOutcome::ReusedExisting { generation_id: 3, .. }
    ));

    #[cfg(feature = "lang-c")]
    {
        let ws_non_c = tmp.path().join("ws_non_c");
        fs::create_dir_all(&ws_non_c).unwrap();
        fs::write(ws_non_c.join("app.py"), b"def f():\n    return 1\n").unwrap();
        fs::write(
            ws_non_c.join("poly.h"),
            b"#ifdef __cplusplus\nextern \"C\" {}\n#endif\n",
        )
        .unwrap();
        let s_non_c = scan_workspace_worktree_with_options(
            &ws_non_c,
            &ScanHooks::default(),
            ScanOptions {
                enabled_langs_mask: priornoesis_graph::scanner::LANG_MASK_C,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            hex::encode(s_non_c.digest.dirty_sig),
            "346d8ad47a6bff910f8963f5406fcf71"
        );
    }
}

#[test]
fn cpp_r02_r1_declaration_time_ns_alias_and_using_decl_binding() {
    // Exact CPP-R02-R1 witness: `namespace X = A;` bound before `namespace N::A` is declared
    let g_alias = build_cpp_map(&[(
        "main.cpp",
        b"namespace A {\n    int f(int x) { return x; }\n}\nnamespace N {\n    namespace X = A;\n    namespace A {\n        int f(int x) { return x + 1; }\n    }\n    int run() { return X::f(1); }\n}\n",
    )]);
    assert!(has_call(
        &g_alias,
        "main.cpp::N.run#function",
        "main.cpp::A.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));
    assert!(!g_alias.edges.iter().any(|e| {
        e.src == "main.cpp::N.run#function" && e.dst == "main.cpp::N.A.f#function"
    }));

    // Cross-header declaration-time alias binding
    let g_hdr_alias = build_cpp_map(&[
        ("h1.hpp", b"namespace A { int f(int x); }\n"),
        ("h2.hpp", b"namespace N { namespace X = A; }\n"),
        (
            "main.cpp",
            b"#include \"h1.hpp\"\n#include \"h2.hpp\"\nnamespace A { int f(int x) { return x; } }\nnamespace N {\n    namespace A { int f(int x) { return x + 1; } }\n    int run() { return X::f(1); }\n}\n",
        ),
    ]);
    assert!(has_call(
        &g_hdr_alias,
        "main.cpp::N.run#function",
        "main.cpp::A.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));

    // Conflicting redeclaration of alias (`X = A` before `N::A`, then `X = A` after `N::A`) -> blocked
    let g_redecl_conflict = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nnamespace N {\n    namespace X = A;\n    namespace A { int f(int x) { return x + 1; } }\n    namespace X = A;\n    int run() { return X::f(1); }\n}\n",
    )]);
    assert!(!g_redecl_conflict.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // Alias chain (`Y = A; X = Y;`) -> conservatively blocked
    let g_chain = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nnamespace Y = A;\nnamespace X = Y;\nint run() { return X::f(1); }\n",
    )]);
    assert!(!g_chain.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // Explicit using-decl: `using X::f;` before `namespace X = B;` stays bound to `A::f`
    let g_using_alias = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nnamespace B { int f(int x) { return x + 1; } }\nnamespace N {\n    namespace X = A;\n    using X::f;\n    namespace X = B;\n    int run() { return f(1); }\n}\n",
    )]);
    assert!(has_call(
        &g_using_alias,
        "main.cpp::N.run#function",
        "main.cpp::A.f#function",
        EdgeProvenanceKind::ImportedDirectCall
    ));
    assert!(!g_using_alias.edges.iter().any(|e| {
        e.src == "main.cpp::N.run#function" && e.dst == "main.cpp::B.f#function"
    }));

    // Explicit using-decl: relative target `using A::f;` inside `namespace N` resolves `N::A::f`, never `::A::f`
    let g_using_rel = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nnamespace N {\n    namespace A { int f(int x) { return x + 1; } }\n    using A::f;\n    int run() { return f(1); }\n}\n",
    )]);
    assert!(has_call(
        &g_using_rel,
        "main.cpp::N.run#function",
        "main.cpp::N.A.f#function",
        EdgeProvenanceKind::ImportedDirectCall
    ));
    assert!(!g_using_rel.edges.iter().any(|e| {
        e.src == "main.cpp::N.run#function" && e.dst == "main.cpp::A.f#function"
    }));

    // Outer `using A::f;` must NOT override nearer `N::f`
    let g_using_outer = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nusing A::f;\nnamespace N {\n    int f(int x) { return x + 1; }\n    int run() { return f(1); }\n}\n",
    )]);
    assert!(has_call(
        &g_using_outer,
        "main.cpp::N.run#function",
        "main.cpp::N.f#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));
    assert!(!g_using_outer.edges.iter().any(|e| {
        e.src == "main.cpp::N.run#function" && e.dst == "main.cpp::A.f#function"
    }));

    // Later overload added to A after `using A::f;` is NOT imported; later compatible def binds cleanly
    let g_using_later_ov = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x); }\nnamespace N { using A::f; }\nnamespace A { int f(double x); int f(int x) { return x; } }\nnamespace N { int run() { return f(1); } }\n",
    )]);
    assert!(has_call(
        &g_using_later_ov,
        "main.cpp::N.run#function",
        "main.cpp::A.f#function",
        EdgeProvenanceKind::ImportedDirectCall
    ));

    // Qualified call into namespace containing `using A::f;`
    let g_qual_using = build_cpp_map(&[(
        "main.cpp",
        b"namespace A { int f(int x) { return x; } }\nnamespace N { using A::f; }\nint run() { return N::f(1); }\n",
    )]);
    assert!(has_call(
        &g_qual_using,
        "main.cpp::run#function",
        "main.cpp::A.f#function",
        EdgeProvenanceKind::ModuleQualifiedCall
    ));

    // Header-defined `using A::f;` where root .cpp has `using namespace` before `#include` -> fails closed
    let g_hdr_using_dir = build_cpp_map(&[
        ("api.hpp", b"namespace N { using A::f; }\n"),
        (
            "main.cpp",
            b"namespace B { int g(int x) { return x; } }\nnamespace A { using namespace B; int f(int x) { return x; } }\n#include \"api.hpp\"\nnamespace N { int run() { return f(1); } }\n",
        ),
    ]);
    assert!(!g_hdr_using_dir.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // Inner namespace `struct f {};` hides outer `int f()` -> no false edge to `::f`
    let g_inner_type_hides = build_cpp_map(&[(
        "main.cpp",
        b"int f(int x) { return x; }\nnamespace N {\n    struct f {};\n    int run() { return f(1); }\n}\n",
    )]);
    assert!(!g_inner_type_hides.edges.iter().any(|e| e.relation == RelationKind::Calls));
}

#[test]
fn cpp_r02_r2_static_member_class_scope_effective_staticness_and_blockers() {
    // Exact CPP-R02-R2 witness: static member `run()` calling `helper(1)` binds to `Service::helper`, never `::helper`
    let g_static = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Service {\n    static int helper(int x) { return x + 1; }\n    static int run() {\n        return helper(1);\n    }\n};\n",
    )]);
    assert!(has_call(
        &g_static,
        "main.cpp::Service.run#method",
        "main.cpp::Service.helper#method",
        EdgeProvenanceKind::SelfDirectMethodCall
    ));
    assert!(!g_static.edges.iter().any(|e| {
        e.src == "main.cpp::Service.run#method" && e.dst == "main.cpp::helper#function"
    }));

    // Static member calling non-static class member -> blocked (`DynamicReceiver`), never falls back to `::helper`
    let g_static_to_nonstatic = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Service {\n    int helper(int x) { return x + 1; }\n    static int run() { return helper(1); }\n};\n",
    )]);
    assert!(!g_static_to_nonstatic.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // Out-of-class definition of static member derives effective staticness from in-class decl
    let g_ooc_static = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Service {\n    static int helper(int x) { return x + 1; }\n    int inst(int x) { return x + 2; }\n    static int run();\n    static int bad_inst();\n};\nint Service::run() { return helper(1); }\nint Service::bad_inst() { return inst(1); }\n",
    )]);
    assert!(has_call(
        &g_ooc_static,
        "main.cpp::Service.run#method",
        "main.cpp::Service.helper#method",
        EdgeProvenanceKind::SelfDirectMethodCall
    ));
    assert!(!g_ooc_static.edges.iter().any(|e| e.src == "main.cpp::Service.bad_inst#method"));

    // Winning-scope blockers inside static member bodies (NONE may fall back to `::helper`)
    for member_decl in [
        "int helper;",
        "static int helper = 1;",
        "static int (*helper)(int);",
        "struct helper {};",
        "using helper = int;",
        "typedef int helper;",
        "enum { helper = 1 };",
        "template<typename T> static int helper;",
        "template<typename T> static int helper(T x) { return x; }",
    ] {
        let src = format!(
            "int helper(int x) {{ return x; }}\nstruct Service {{\n    {member_decl}\n    static int run() {{ return helper(1); }}\n}};\n"
        );
        let g = build_cpp_map(&[("main.cpp", src.as_bytes())]);
        assert!(
            !g.edges.iter().any(|e| e.relation == RelationKind::Calls),
            "class member '{member_decl}' must block free ::helper fallback"
        );
    }

    // Scoped `enum class E { helper = 1 };` does NOT introduce `helper` into enclosing class scope
    let g_scoped_enum = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Service {\n    enum class E { helper = 1 };\n    static int run() { return helper(1); }\n};\n",
    )]);
    assert!(has_call(
        &g_scoped_enum,
        "main.cpp::Service.run#method",
        "main.cpp::helper#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    // Inherited data member hiding base static method blocks free `::helper` fallback
    let g_inh_hide = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Base { static int helper(int x) { return x; } };\nstruct Derived : public Base {\n    int helper;\n    static int run() { return helper(1); }\n};\n",
    )]);
    assert!(!g_inh_hide.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // Unresolved base class / using-member decl / multiple bases block fallback to `::helper`
    let g_unres_base = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Derived : public MissingBase {\n    static int run() { return helper(1); }\n};\n",
    )]);
    assert!(!g_unres_base.edges.iter().any(|e| e.relation == RelationKind::Calls));

    // Proven absence of class/base declaration still resolves free `free_fn(1)`
    let g_clean_free = build_cpp_map(&[(
        "main.cpp",
        b"int free_fn(int x) { return x; }\nstruct Clean {\n    static int run() { return free_fn(1); }\n};\n",
    )]);
    assert!(has_call(
        &g_clean_free,
        "main.cpp::Clean.run#method",
        "main.cpp::free_fn#function",
        EdgeProvenanceKind::LexicalDirectCall
    ));

    // Header-defined Base/Derived static-to-static inherited call included after >200 bytes of leading comments
    let pad = "// padding comment line 1234567890123456789012345678901234567890\n".repeat(5);
    let main_hdr_inh = format!("{pad}#include \"hier.hpp\"\n");
    let g_hdr_inh = build_cpp_map(&[
        (
            "hier.hpp",
            b"struct Base { static int helper(int x) { return x; } };\nstruct Derived : public Base { static int run() { return helper(1); } };\n",
        ),
        ("main.cpp", main_hdr_inh.as_bytes()),
    ]);
    assert!(has_call(
        &g_hdr_inh,
        "hier.hpp::Derived.run#method",
        "hier.hpp::Base.helper#method",
        EdgeProvenanceKind::SelfDirectMethodCall
    ));

    // Nested class Outer::Inner::run() with Outer::helper and global ::helper -> no false edge to ::helper
    let g_nested_cls = build_cpp_map(&[(
        "main.cpp",
        b"int helper(int x) { return x; }\nstruct Outer {\n    static int helper(int x) { return x + 1; }\n    struct Inner {\n        static int run() { return helper(1); }\n    };\n};\n",
    )]);
    assert!(!g_nested_cls.edges.iter().any(|e| {
        e.src == "main.cpp::Outer.Inner.run#method" && e.dst == "main.cpp::helper#function"
    }));
}
