#![cfg(all(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust"
))]

use priornoesis_graph::ast_v2::{
    AST_V2_NORMALIZER_VER, JAVASCRIPT_GRAMMAR_EPOCH, RUST_GRAMMAR_EPOCH,
    TYPESCRIPT_GRAMMAR_EPOCH,
};
use priornoesis_graph::ir::IrIdentityStability;
use priornoesis_graph::rust_lang::{extract_rust_file, CfgStatus, RustParseStatus};
use priornoesis_graph::ts_js::{extract_ts_js_file, TsJsParseStatus};
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_symbol::{AnchorResolver, AnchorState, AnchorVerifyInput, SymbolKey};

#[test]
fn p2a5_t05_t06_ts_js_ast_v2_comments_pragmas_decorators_exports_directives() {
    let base = b"\"use client\";\n\
// ordinary comment\n\
/** JSDoc comment */\n\
export function verify(token: string): boolean {\n\
  return token.length > 3;\n\
}\n";

    let comment_edited = b"\"use client\";\n\
// completely different ordinary comment\n\
/** Updated JSDoc with more words */\n\
export function verify(token: string): boolean {\n\
  return token.length > 3;\n\
}\n";

    let pragma_edited = b"\"use client\";\n\
// @ts-expect-error deliberate pragma\n\
export function verify(token: string): boolean {\n\
  return token.length > 3;\n\
}\n";

    let non_export = b"\"use client\";\n\
function verify(token: string): boolean {\n\
  return token.length > 3;\n\
}\n";

    let ret_type_edited = b"\"use client\";\n\
export function verify(token: string): number {\n\
  return token.length > 3;\n\
}\n";

    let directive_edited = b"\"use server\";\n\
export function verify(token: string): boolean {\n\
  return token.length > 3;\n\
}\n";

    let e_base = extract_ts_js_file("auth.ts", base);
    let e_comment = extract_ts_js_file("auth.ts", comment_edited);
    let e_pragma = extract_ts_js_file("auth.ts", pragma_edited);
    let e_non_export = extract_ts_js_file("auth.ts", non_export);
    let e_ret = extract_ts_js_file("auth.ts", ret_type_edited);
    let e_dir = extract_ts_js_file("auth.ts", directive_edited);

    let fp_base = e_base.symbols[0].fingerprint.as_ref().unwrap().as_storage_string();
    assert!(fp_base.starts_with(&format!(
        "ast-v2:typescript:{AST_V2_NORMALIZER_VER}:{TYPESCRIPT_GRAMMAR_EPOCH}:"
    )));
    assert_eq!(
        fp_base,
        e_comment.symbols[0].fingerprint.as_ref().unwrap().as_storage_string(),
        "ordinary/JSDoc comment edits must be AST-v2 invariant"
    );
    assert_ne!(fp_base, e_pragma.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());
    assert_ne!(fp_base, e_non_export.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());
    assert_ne!(fp_base, e_ret.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());
    assert_ne!(fp_base, e_dir.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());

    // const vs let arrow function + decorator sensitivity
    let dec1 = b"@sealed\nexport const run = (x: number): number => x + 1;\n";
    let dec2 = b"@other\nexport const run = (x: number): number => x + 1;\n";
    let dec_let = b"@sealed\nexport let run = (x: number): number => x + 1;\n";
    let f1 = extract_ts_js_file("a.ts", dec1).symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let f2 = extract_ts_js_file("a.ts", dec2).symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let f3 = extract_ts_js_file("a.ts", dec_let).symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    assert_ne!(f1, f2);
    assert_ne!(f1, f3);
}

#[test]
fn p2a5_t07_t08_jsx_literal_fidelity_and_parse_error_isolation() {
    // T07: JSX whitespace + template literal fidelity
    let jsx1 = b"export function Badge() { return <div>a  b</div>; }\n";
    let jsx2 = b"export function Badge() { return <div>a b</div>; }\n";
    let e1 = extract_ts_js_file("badge.tsx", jsx1);
    let e2 = extract_ts_js_file("badge.tsx", jsx2);
    assert_ne!(
        e1.symbols[0].fingerprint.as_ref().unwrap().as_storage_string(),
        e2.symbols[0].fingerprint.as_ref().unwrap().as_storage_string(),
        "significant JSX text whitespace must be preserved"
    );

    let tmpl1 = b"export function fmt(x) { return `hi  ${x}`; }\n";
    let tmpl2 = b"export function fmt(x) { return `hi ${x}`; }\n";
    let t1 = extract_ts_js_file("fmt.js", tmpl1);
    let t2 = extract_ts_js_file("fmt.js", tmpl2);
    let fp_js = t1.symbols[0].fingerprint.as_ref().unwrap().as_storage_string();
    assert!(fp_js.starts_with(&format!(
        "ast-v2:javascript:{AST_V2_NORMALIZER_VER}:{JAVASCRIPT_GRAMMAR_EPOCH}:"
    )));
    assert_ne!(fp_js, t2.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());

    // T08: Broken syntax inside bad() alongside clean sibling ok() across .ts, .tsx, .js, .jsx
    for path in ["mod.ts", "mod.tsx", "mod.js", "mod.jsx"] {
        let src = b"export function bad() { let = ; }\nexport function ok() { return 42; }\n";
        let ext = extract_ts_js_file(path, src);
        assert_ne!(ext.parse_status, TsJsParseStatus::Ok);
        let ok_sym = ext.symbols.iter().find(|s| s.name == "ok").expect("clean sibling ok()");
        assert!(!ok_sym.has_parse_error, "clean sibling in {path} must not be poisoned");
        assert!(ok_sym.fingerprint.is_some());
        if let Some(bad_sym) = ext.symbols.iter().find(|s| s.name == "bad") {
            assert!(bad_sym.has_parse_error);
            assert!(bad_sym.fingerprint.is_none());
        }
    }
}

#[test]
fn p2a5_t09_t10_t11_rust_ast_v2_attrs_impl_raw_strings_and_parse_isolation() {
    let r_base = b"/// Doc comment 1\n#[inline]\n#[doc(hidden)]\npub fn helper() -> &'static str {\n    r#\"raw  text\"#\n}\n";
    let r_doc = b"/// Changed doc comment\n#[inline]\n#[doc(hidden)]\npub fn helper() -> &'static str {\n    r#\"raw  text\"#\n}\n";
    let r_attr = b"/// Doc comment 1\n#[inline(always)]\n#[doc(hidden)]\npub fn helper() -> &'static str {\n    r#\"raw  text\"#\n}\n";
    let r_doc_attr = b"/// Doc comment 1\n#[inline]\n#[doc = \"changed\"]\npub fn helper() -> &'static str {\n    r#\"raw  text\"#\n}\n";
    let r_doc_inc1 = b"#[doc = include_str!(\"a.md\")]\npub fn helper() -> &'static str { \"x\" }\n";
    let r_doc_inc2 = b"#[doc = include_str!(\"b.md\")]\npub fn helper() -> &'static str { \"x\" }\n";
    let r_raw_str = b"/// Doc comment 1\n#[inline]\n#[doc(hidden)]\npub fn helper() -> &'static str {\n    r#\"raw text\"#\n}\n";

    let e_base = extract_rust_file("lib.rs", r_base);
    let e_doc = extract_rust_file("lib.rs", r_doc);
    let e_attr = extract_rust_file("lib.rs", r_attr);
    let e_doc_attr = extract_rust_file("lib.rs", r_doc_attr);
    let e_inc1 = extract_rust_file("lib.rs", r_doc_inc1);
    let e_inc2 = extract_rust_file("lib.rs", r_doc_inc2);
    let e_raw = extract_rust_file("lib.rs", r_raw_str);

    let fp_base = e_base.symbols[0].fingerprint.as_ref().unwrap().as_storage_string();
    assert!(fp_base.starts_with(&format!(
        "ast-v2:rust:{AST_V2_NORMALIZER_VER}:{RUST_GRAMMAR_EPOCH}:"
    )));
    assert_eq!(fp_base, e_doc.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());
    assert_ne!(fp_base, e_attr.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());
    assert_ne!(fp_base, e_doc_attr.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());
    assert_ne!(
        e_inc1.symbols[0].fingerprint.as_ref().unwrap().as_storage_string(),
        e_inc2.symbols[0].fingerprint.as_ref().unwrap().as_storage_string()
    );
    assert_ne!(fp_base, e_raw.symbols[0].fingerprint.as_ref().unwrap().as_storage_string());

    // T10: Enclosing impl<T> where clause change alters method hash
    let im1 = b"impl<T> Foo<T> where T: Clone {\n    pub fn run(&self) {}\n}\n";
    let im2 = b"impl<T> Foo<T> where T: Copy {\n    pub fn run(&self) {}\n}\n";
    let m1 = extract_rust_file("a.rs", im1)
        .symbols
        .into_iter()
        .find(|s| s.name == "run")
        .unwrap();
    let m2 = extract_rust_file("a.rs", im2)
        .symbols
        .into_iter()
        .find(|s| s.name == "run")
        .unwrap();
    assert_ne!(
        m1.fingerprint.as_ref().unwrap().as_storage_string(),
        m2.fingerprint.as_ref().unwrap().as_storage_string()
    );

    // T11: Broken fn bad() alongside clean sibling fn ok()
    let broken = b"pub fn bad( { let x = ; }\npub fn ok() -> i32 { 7 }\n";
    let ext = extract_rust_file("broken.rs", broken);
    assert_ne!(ext.parse_status, RustParseStatus::Ok);
    let ok_sym = ext.symbols.iter().find(|s| s.name == "ok").unwrap();
    assert!(!ok_sym.has_parse_error);
    assert!(ok_sym.fingerprint.is_some());
}

#[test]
fn p2a5_t12_t13_t14_canonical_identity_overloads_traits_and_collisions() {
    // T12: TS getter/setter, overloads, anonymous default export, computed property
    let ts_src = b"export class Box {\n\
  get value(): number { return 1; }\n\
  set value(v: number) {}\n\
  [Symbol.iterator]() {}\n\
}\n\
export function parse(x: string): string;\n\
export function parse(x: number): number;\n\
export function parse(x: string | number): string | number { return x; }\n\
export default function() { return 1; }\n";

    let ext = extract_ts_js_file("box.ts", ts_src);
    assert_eq!(ext.parse_status, TsJsParseStatus::Ok);
    let getter = ext.symbols.iter().find(|s| s.kind == "getter").unwrap();
    let setter = ext.symbols.iter().find(|s| s.kind == "setter").unwrap();
    assert_ne!(getter.key.to_canonical_string(), setter.key.to_canonical_string());

    let overloads: Vec<_> = ext
        .symbols
        .iter()
        .filter(|s| s.name == "parse" && s.kind == "overload_decl")
        .collect();
    assert_eq!(overloads.len(), 2);
    assert_ne!(overloads[0].key.sig_hash, overloads[1].key.sig_hash);
    assert!(overloads.iter().all(|o| o.identity_stability == IrIdentityStability::DurableCanonical));

    let def_fn = ext.symbols.iter().find(|s| s.name == "<default>").unwrap();
    assert!(SymbolKey::from_canonical_string(&def_fn.key.to_canonical_string()).is_some());
    assert!(ext
        .unrepresentable_symbols
        .iter()
        .any(|u| u.raw_name.contains("Symbol.iterator")));

    // T13: Rust trait_method vs method, multi-trait impl #sig_hash, #[cfg], inline mod #mod, reorder
    let rs_a = b"pub trait T { fn f(&self); }\n\
pub trait U { fn f(&self); }\n\
pub struct S;\n\
impl T for S { fn f(&self) {} }\n\
impl U for S { fn f(&self) {} }\n\
#[cfg(test)]\nmod tests {\n    pub fn helper() {}\n}\n";
    let rs_b = b"#[cfg(test)]\nmod tests {\n    pub fn helper() {}\n}\n\
impl U for S { fn f(&self) {} }\n\
impl T for S { fn f(&self) {} }\n\
pub struct S;\n\
pub trait U { fn f(&self); }\n\
pub trait T { fn f(&self); }\n";

    let ea = extract_rust_file("traits.rs", rs_a);
    let eb = extract_rust_file("traits.rs", rs_b);
    let mods: Vec<_> = ea.symbols.iter().filter(|s| s.name == "tests").collect();
    assert_eq!(mods[0].kind, "mod");
    assert_eq!(mods[0].cfg_status, CfgStatus::CfgTest);

    let tm_t = ea
        .symbols
        .iter()
        .find(|s| s.kind == "trait_method" && s.container.as_deref() == Some("T"))
        .unwrap();
    assert_eq!(tm_t.key.to_canonical_string(), "traits.rs::T.f#trait_method");

    let keys_a: std::collections::BTreeSet<_> =
        ea.symbols.iter().map(|s| s.key.to_canonical_string()).collect();
    let keys_b: std::collections::BTreeSet<_> =
        eb.symbols.iter().map(|s| s.key.to_canonical_string()).collect();
    assert_eq!(keys_a, keys_b, "reordering independent decls must preserve canonical keys");

    // T14: Identical duplicate definitions -> SnapshotOrdinalOnly (rejected for durable anchor)
    let dup_ts = b"function dup(x: number) { return x; }\nfunction dup(x: number) { return x; }\n";
    let dup_ext = extract_ts_js_file("dup.ts", dup_ts);
    assert!(dup_ext
        .symbols
        .iter()
        .all(|s| s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly));
    let resolver = UnifiedSymbolResolver::new();
    let err = resolver
        .build_anchor_from_bytes("dup.ts", dup_ts, Some("dup"))
        .unwrap_err();
    assert!(matches!(err, priornoesis_symbol::ResolveError::Ambiguous { .. }));
}

#[test]
fn p2a5_t15_r1_same_target_legacy_proof_and_no_silent_downgrade() {
    let resolver = UnifiedSymbolResolver::new();

    // 1) Unique TS symbol with preceding comments + multi-byte UTF-8 prefix -> proves same target & upgrades
    let ts_src = "// header comment: \u{00e9}\u{1f680}\n\
/* block\n   comment \u{4e2d}\u{6587} */\n\
export function verifyToken(t: string): boolean {\n\
  return t.length > 0;\n\
}\n";
    let fp_v1 = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(ts_src, "verifyToken").unwrap();
    let res = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.ts",
            symbol_name: Some("verifyToken"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1),
            fp_v2_ast: None,
        },
        ts_src.as_bytes(),
    );
    assert_eq!(res.state, AnchorState::AnchorUnchanged);
    assert!(res.upgrade.is_some(), "unique TS target with proven span must upgrade");

    // 2) Duplicate leaf names (ValidatorA.verify + ValidatorB.verify):
    //    legacy regex hashes ValidatorA.verify even when caller asks for ValidatorB.verify!
    let dup_leaf_ts = b"export class ValidatorA {\n\
  verify(t: string): boolean { return t.length > 1; }\n\
}\n\
export class ValidatorB {\n\
  verify(t: string): boolean { return t.length > 2; }\n\
}\n";
    let fp_v1_dup = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        std::str::from_utf8(dup_leaf_ts).unwrap(),
        "ValidatorB.verify",
    )
    .unwrap();
    let res_b = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "val.ts",
            symbol_name: Some("ValidatorB.verify"),
            canonical_key: Some("val.ts::ValidatorB.verify#method"),
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1_dup),
            fp_v2_ast: None,
        },
        dup_leaf_ts,
    );
    assert_eq!(res_b.state, AnchorState::VerificationUnavailable);
    assert!(res_b.upgrade.is_none(), "must NEVER upgrade ValidatorA's legacy hash to ValidatorB");

    // Bare leaf hint "verify" -> AmbiguousTarget
    let res_bare = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "val.ts",
            symbol_name: Some("verify"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1_dup),
            fp_v2_ast: None,
        },
        dup_leaf_ts,
    );
    assert_eq!(res_bare.state, AnchorState::AmbiguousTarget);
    assert!(res_bare.upgrade.is_none());

    // 3) .mts / .cts legacy limitation -> VerificationUnavailable, no upgrade
    let res_mts = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.mts",
            symbol_name: Some("verifyToken"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1),
            fp_v2_ast: None,
        },
        ts_src.as_bytes(),
    );
    assert_eq!(res_mts.state, AnchorState::VerificationUnavailable);
    assert!(res_mts.upgrade.is_none());

    // 4) Wrong AST-v2 epoch/family must NOT silently downgrade to legacy
    let res_wrong_epoch = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.ts",
            symbol_name: Some("verifyToken"),
            canonical_key: Some("auth.ts::verifyToken#function"),
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1),
            fp_v2_ast: Some("ast-v2:typescript:1:999:00000000000000000000000000000000"),
        },
        ts_src.as_bytes(),
    );
    assert_eq!(res_wrong_epoch.state, AnchorState::VerificationUnavailable);
    assert!(res_wrong_epoch.upgrade.is_none());

    // 5) Contradictory canonical_key vs signature_hash -> VerificationUnavailable
    let res_contra = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.ts",
            symbol_name: Some("verifyToken"),
            canonical_key: Some("auth.ts::verifyToken#function"),
            signature_hash: Some("deadbeef12345678"),
            fp_v1_legacy: Some(&fp_v1),
            fp_v2_ast: None,
        },
        ts_src.as_bytes(),
    );
    assert_eq!(res_contra.state, AnchorState::VerificationUnavailable);
    assert!(res_contra.upgrade.is_none());

    // 6) Rust unique fn legacy upgrade
    let rs_src = "// \u{00e9}\npub fn check_ok(x: i32) -> bool { x > 0 }\n".as_bytes();
    let fp_v1_rs = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        std::str::from_utf8(rs_src).unwrap(),
        "check_ok",
    )
    .unwrap();
    let res_rs = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "lib.rs",
            symbol_name: Some("check_ok"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1_rs),
            fp_v2_ast: None,
        },
        rs_src,
    );
    assert_eq!(res_rs.state, AnchorState::AnchorUnchanged);
    assert!(res_rs.upgrade.is_some());

    // 7) Nested declaration trap (TS & Rust): legacy regex matches inner nested fn, not outer target
    let nested_ts = b"export function outer() {\n  function helper() { return 1; }\n  return helper();\n}\nexport function helper() { return 2; }\n";
    let fp_nested_ts = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        std::str::from_utf8(nested_ts).unwrap(),
        "helper",
    )
    .unwrap();
    let res_nested_ts = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "nested.ts",
            symbol_name: Some("helper"),
            canonical_key: Some("nested.ts::helper#function"),
            signature_hash: None,
            fp_v1_legacy: Some(&fp_nested_ts),
            fp_v2_ast: None,
        },
        nested_ts,
    );
    assert_eq!(res_nested_ts.state, AnchorState::VerificationUnavailable);
    assert!(res_nested_ts.upgrade.is_none());

    let nested_rs = b"pub fn outer() {\n    fn helper() -> i32 { 1 }\n}\npub fn helper() -> i32 { 2 }\n";
    let fp_nested_rs = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        std::str::from_utf8(nested_rs).unwrap(),
        "helper",
    )
    .unwrap();
    let res_nested_rs = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "nested.rs",
            symbol_name: Some("helper"),
            canonical_key: Some("nested.rs::helper#function"),
            signature_hash: None,
            fp_v1_legacy: Some(&fp_nested_rs),
            fp_v2_ast: None,
        },
        nested_rs,
    );
    assert_eq!(res_nested_rs.state, AnchorState::VerificationUnavailable);
    assert!(res_nested_rs.upgrade.is_none());

    // 8) String-literal regex trap
    let str_trap = b"const s = \"function target() {}\";\nexport function target() { return 1; }\n";
    let fp_str_trap = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        std::str::from_utf8(str_trap).unwrap(),
        "target",
    )
    .unwrap();
    let res_str_trap = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "trap.ts",
            symbol_name: Some("target"),
            canonical_key: Some("trap.ts::target#function"),
            signature_hash: None,
            fp_v1_legacy: Some(&fp_str_trap),
            fp_v2_ast: None,
        },
        str_trap,
    );
    assert_eq!(res_str_trap.state, AnchorState::VerificationUnavailable);
    assert!(res_str_trap.upgrade.is_none());

    // 9) Parse-error on TS/Rust legacy target & wrong AST-v2 language family
    let broken_ts = b"export function bad() { let = ; }\n";
    if let Some(fp_bad) = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        std::str::from_utf8(broken_ts).unwrap(),
        "bad",
    ) {
        let res_bad = resolver.verify_anchor_bytes(
            &AnchorVerifyInput {
                rel_path: "bad.ts",
                symbol_name: Some("bad"),
                canonical_key: None,
                signature_hash: None,
                fp_v1_legacy: Some(&fp_bad),
                fp_v2_ast: None,
            },
            broken_ts,
        );
        assert_eq!(res_bad.state, AnchorState::VerificationUnavailable);
        assert!(res_bad.upgrade.is_none());
    }

    let res_wrong_family = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "auth.ts",
            symbol_name: Some("verifyToken"),
            canonical_key: Some("auth.ts::verifyToken#function"),
            signature_hash: None,
            fp_v1_legacy: Some(&fp_v1),
            fp_v2_ast: Some("ast-v2:python:1:1:00000000000000000000000000000000"),
        },
        ts_src.as_bytes(),
    );
    assert_eq!(res_wrong_family.state, AnchorState::VerificationUnavailable);
    assert!(res_wrong_family.upgrade.is_none());

    // 10) H1 adversarial traps:
    //     (a) U+00A0 NBSP in preceding string literal (distinct body) -> MUST reject without AnchorUpgrade
    let nbsp_distinct =
        "const msg = \"function\u{00a0}run() { return 1; }\";\nexport function run() { return 2; }\n";
    let fp_nbsp_distinct =
        priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(nbsp_distinct, "run").unwrap();
    let res_nbsp_distinct = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "nbsp_distinct.ts",
            symbol_name: Some("run"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_nbsp_distinct),
            fp_v2_ast: None,
        },
        nbsp_distinct.as_bytes(),
    );
    assert_eq!(res_nbsp_distinct.state, AnchorState::VerificationUnavailable);
    assert!(res_nbsp_distinct.upgrade.is_none());

    //     (b) U+00A0 NBSP in preceding string literal (identical body) -> MUST reject without AnchorUpgrade
    let nbsp_ident =
        "const msg = \"function\u{00a0}run() { return 2; }\";\nexport function run() { return 2; }\n";
    let fp_nbsp_ident = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(nbsp_ident, "run").unwrap();
    let res_nbsp_ident = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "nbsp_ident.ts",
            symbol_name: Some("run"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_nbsp_ident),
            fp_v2_ast: None,
        },
        nbsp_ident.as_bytes(),
    );
    assert_eq!(res_nbsp_ident.state, AnchorState::VerificationUnavailable);
    assert!(res_nbsp_ident.upgrade.is_none());

    //     (c) ASCII \x0b vertical tab in preceding string literal -> MUST reject without AnchorUpgrade
    let vtab_trap =
        "const msg = \"function\x0brun() { return 1; }\";\nexport function run() { return 2; }\n";
    let fp_vtab = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(vtab_trap, "run").unwrap();
    let res_vtab = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "vtab.ts",
            symbol_name: Some("run"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_vtab),
            fp_v2_ast: None,
        },
        vtab_trap.as_bytes(),
    );
    assert_eq!(res_vtab.state, AnchorState::VerificationUnavailable);
    assert!(res_vtab.upgrade.is_none());

    //     (d) Non-ASCII text in code/string outside comments -> restricted ASCII proof domain fails closed
    let non_ascii_code =
        "const label = \"\u{4e2d}\u{6587}\";\nexport function run() { return 2; }\n";
    let fp_non_ascii =
        priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(non_ascii_code, "run").unwrap();
    let res_non_ascii = resolver.verify_anchor_bytes(
        &AnchorVerifyInput {
            rel_path: "non_ascii.ts",
            symbol_name: Some("run"),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: Some(&fp_non_ascii),
            fp_v2_ast: None,
        },
        non_ascii_code.as_bytes(),
    );
    assert_eq!(res_non_ascii.state, AnchorState::VerificationUnavailable);
    assert!(res_non_ascii.upgrade.is_none());
}

#[test]
fn p2a5_t16_ts_service_ground_truth_and_inferred_dispatch() {
    use priornoesis_graph::{Confidence, RelationKind, WorkspaceGraphBuilder};
    use std::path::PathBuf;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/golden_fixtures/sample_repos/ts_service");

    let builder = WorkspaceGraphBuilder::build_full_from_dir(&root).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    // All 4 ground_truth symbols
    assert!(ir.nodes.contains_key("validator.ts::TokenValidator#interface"));
    assert!(ir.nodes.contains_key("validator.ts::DefaultValidator#class"));
    assert!(ir.nodes.contains_key("validator.ts::DefaultValidator.verify#method"));
    assert!(ir.nodes.contains_key("service.ts::runAuth#function"));

    // Ground truth edges
    let call_verify = ir.edges.iter().find(|e| {
        e.src == "service.ts::runAuth#function"
            && e.dst == "validator.ts::DefaultValidator.verify#method"
            && e.relation == RelationKind::Calls
    });
    assert!(call_verify.is_some(), "missing service.ts::runAuth -> DefaultValidator.verify");
    assert_eq!(call_verify.unwrap().confidence, Confidence::Inferred);

    let test_calls_run_auth = ir.edges.iter().find(|e| {
        e.src == "service.test.ts::<module>#module"
            && e.dst == "service.ts::runAuth#function"
            && e.relation == RelationKind::Calls
    });
    assert!(test_calls_run_auth.is_some(), "missing service.test.ts -> service.ts::runAuth");
}

#[test]
fn p2a5_t17_t18_ts_js_profiles_t17_precedence_and_wildcards() {
    use priornoesis_graph::ir::UnresolvedRefReason;
    use priornoesis_graph::{RelationKind, TsJsGraphBuilder};
    use std::collections::BTreeMap;

    // 1) NodeNext ESM: extensionless fails closed; TS .js->.ts succeeds when only .ts exists;
    //    coexisting foo.ts + foo.js fails closed (AmbiguousTarget); JS importer stays literal .js
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "NodeNext" } }"#.to_vec(),
    );
    srcs.insert("only_ts.ts".to_string(), b"export function alpha() { return 1; }\n".to_vec());
    srcs.insert("only_js.js".to_string(), b"export function beta() { return 2; }\n".to_vec());
    srcs.insert("both.ts".to_string(), b"export function gamma() { return 3; }\n".to_vec());
    srcs.insert("both.js".to_string(), b"export function gamma() { return 4; }\n".to_vec());
    srcs.insert(
        "app.ts".to_string(),
        b"import type { T } from './only_ts.js';\n\
          import { alpha } from './only_ts.js';\n\
          import { beta } from './only_js.js';\n\
          import { gamma } from './both.js';\n\
          import { x } from './only_ts';\n\
          const dyn = import('./only_ts.js');\n\
          export function main() { return alpha() + beta(); }\n"
            .to_vec(),
    );
    srcs.insert(
        "js_imp.mjs".to_string(),
        b"import { alpha } from './only_ts.js';\n".to_vec(),
    );
    srcs.insert(
        "cjs_imp.cjs".to_string(),
        b"const m = require('./js_imp.mjs');\n".to_vec(),
    );

    let builder = TsJsGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    let ir = builder.graph();

    assert!(ir.edges.iter().any(|e| {
        e.src == "app.ts::<module>#module"
            && e.dst == "only_ts.ts::alpha#function"
            && e.relation == RelationKind::ImportsFrom
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "app.ts::<module>#module"
            && e.dst == "only_ts.ts::<module>#module"
            && e.relation == RelationKind::References
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "app.ts::<module>#module"
            && e.dst == "only_js.js::beta#function"
            && e.relation == RelationKind::ImportsFrom
    }));
    // Competing both.ts + both.js -> AmbiguousTarget
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "app.ts"
            && u.raw_target == "./both.js"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    // Extensionless in NodeNext -> UnsupportedBuildConfig
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "app.ts"
            && u.raw_target == "./only_ts"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    // Dynamic import -> DynamicImportOrRequire
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "app.ts" && u.reason == UnresolvedRefReason::DynamicImportOrRequire
    }));
    // JS importer does NOT substitute .js -> .ts
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "js_imp.mjs"
            && u.raw_target == "./only_ts.js"
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));
    // CJS require refuses .mjs
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "cjs_imp.cjs"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // T18: Dual export * ambiguity + UnknownWildcard + tsconfig paths + package.json exports
    let mut s2 = BTreeMap::new();
    let mut m2 = BTreeMap::new();
    m2.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "bundler", "baseUrl": ".", "paths": { "@core/*": ["src/*"] } } }"#.to_vec(),
    );
    s2.insert("src/a.ts".to_string(), b"export function dup() { return 1; }\n".to_vec());
    s2.insert("src/b.ts".to_string(), b"export function dup() { return 2; }\n".to_vec());
    s2.insert("src/barrel.ts".to_string(), b"export * from './a';\nexport * from './b';\n".to_vec());
    s2.insert("src/ext_barrel.ts".to_string(), b"export * from 'external-pkg';\n".to_vec());
    s2.insert(
        "src/consumer.ts".to_string(),
        b"import { dup } from '@core/barrel';\nimport { missing } from './ext_barrel';\n".to_vec(),
    );
    let b2 = TsJsGraphBuilder::build_full_from_map_with_manifests(&s2, &m2).unwrap();
    let ir2 = b2.graph();
    assert!(ir2.unresolved_references.iter().any(|u| {
        u.file == "src/consumer.ts" && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    assert!(ir2.unresolved_references.iter().any(|u| {
        u.file == "src/consumer.ts" && u.reason == UnresolvedRefReason::WildcardSourceUnavailable
    }));

    // T18b: package.json "exports" & conflicting tsconfig.json + jsconfig.json -> UnsupportedBuildConfig
    let mut s3 = BTreeMap::new();
    let mut m3 = BTreeMap::new();
    m3.insert(
        "package.json".to_string(),
        br#"{"name":"app","exports":{".":"./index.js"}}"#.to_vec(),
    );
    s3.insert("a.ts".to_string(), b"import { x } from 'pkg/sub';\n".to_vec());
    let b3 = TsJsGraphBuilder::build_full_from_map_with_manifests(&s3, &m3).unwrap();
    assert!(b3.graph().unresolved_references.iter().any(|u| {
        u.file == "a.ts" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    let mut m4 = BTreeMap::new();
    m4.insert("tsconfig.json".to_string(), b"{}".to_vec());
    m4.insert("jsconfig.json".to_string(), b"{}".to_vec());
    let b4 = TsJsGraphBuilder::build_full_from_map_with_manifests(&s3, &m4).unwrap();
    assert!(b4.graph().unresolved_references.iter().any(|u| {
        u.file == "a.ts" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
}

#[test]
fn p2a5_t19_rust_mini_ground_truth_and_macro_argument_call() {
    use priornoesis_graph::{Confidence, RelationKind, WorkspaceGraphBuilder};
    use std::path::PathBuf;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/golden_fixtures/sample_repos/rust_mini");

    let builder = WorkspaceGraphBuilder::build_full_from_dir(&root).unwrap();
    let ir = builder.graph();
    ir.validate_invariants().unwrap();

    assert!(ir.nodes.contains_key("verifier.rs::Verifier#trait"));
    assert!(ir.nodes.contains_key("verifier.rs::StrictVerifier#struct"));
    assert!(ir.nodes.contains_key("verifier.rs::StrictVerifier.verify#method"));
    assert!(ir.nodes.contains_key("lib.rs::check_payload#function"));

    let call_verify = ir.edges.iter().find(|e| {
        e.src == "lib.rs::check_payload#function"
            && e.dst == "verifier.rs::StrictVerifier.verify#method"
            && e.relation == RelationKind::Calls
    });
    assert!(call_verify.is_some(), "missing lib.rs::check_payload -> StrictVerifier.verify");
    assert_eq!(call_verify.unwrap().confidence, Confidence::Inferred);

    let macro_call = ir.edges.iter().find(|e| {
        e.src == "lib.rs::tests.test_check_payload#function"
            && e.dst == "lib.rs::check_payload#function"
            && e.relation == RelationKind::Calls
    });
    assert!(macro_call.is_some(), "assert!(check_payload(...)) should emit Inferred call");
    assert_eq!(macro_call.unwrap().confidence, Confidence::Inferred);
}

#[test]
fn p2a5_t20_rust_t20_contexts_cfg_e0761_trait_dispatch_and_macros() {
    use priornoesis_graph::ir::{EdgeProvenanceKind, UnresolvedRefReason};
    use priornoesis_graph::{RelationKind, RustGraphBuilder};
    use std::collections::BTreeMap;

    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "Cargo.toml".to_string(),
        b"[workspace]\nmembers = [\"crate_a\", \"crate_b\", \"crate_dev\", \"crate_build\", \"crate_unlinked\"]\n".to_vec(),
    );
    manifests.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n\n[dependencies]\nalias_b = { path = \"../crate_b\", package = \"crate-b\" }\n\n[dev-dependencies]\ncrate-dev = { path = \"../crate_dev\" }\n\n[build-dependencies]\ncrate-build = { path = \"../crate_build\" }\n".to_vec(),
    );
    manifests.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    manifests.insert("crate_dev/Cargo.toml".to_string(), b"[package]\nname = \"crate-dev\"\n".to_vec());
    manifests.insert("crate_build/Cargo.toml".to_string(), b"[package]\nname = \"crate-build\"\n".to_vec());
    manifests.insert("crate_unlinked/Cargo.toml".to_string(), b"[package]\nname = \"crate-unlinked\"\n".to_vec());

    srcs.insert(
        "crate_b/src/lib.rs".to_string(),
        b"pub fn b_fn() {}\n#[cfg(feature = \"extra\")]\npub fn gated_fn() {}\n".to_vec(),
    );
    srcs.insert("crate_dev/src/lib.rs".to_string(), b"pub fn dev_fn() {}\n".to_vec());
    srcs.insert("crate_build/src/lib.rs".to_string(), b"pub fn build_fn() {}\n".to_vec());
    srcs.insert("crate_unlinked/src/lib.rs".to_string(), b"pub fn unlinked_fn() {}\n".to_vec());

    srcs.insert(
        "crate_a/src/lib.rs".to_string(),
        b"mod amb;\n\
          use alias_b::b_fn;\n\
          use alias_b::gated_fn;\n\
          use crate_dev::dev_fn;\n\
          use crate_unlinked::unlinked_fn;\n\
          pub trait Greeter { fn greet(&self); }\n\
          pub struct Bot;\n\
          impl Greeter for Bot { fn greet(&self) {} }\n\
          pub fn run(g: &dyn Greeter) {\n\
              b_fn();\n\
              g.greet();\n\
              my_custom_macro!(1);\n\
          }\n\
          #[cfg(test)]\n\
          mod tests {\n\
              use crate_dev::dev_fn;\n\
              pub fn it() { dev_fn(); }\n\
          }\n"
            .to_vec(),
    );
    // E0761 ambiguity: both amb.rs and amb/mod.rs
    srcs.insert("crate_a/src/amb.rs".to_string(), b"pub fn a() {}\n".to_vec());
    srcs.insert("crate_a/src/amb/mod.rs".to_string(), b"pub fn a() {}\n".to_vec());
    // Build script uses build-dep
    srcs.insert("crate_a/build.rs".to_string(), b"use crate_build::build_fn;\nfn main() { build_fn(); }\n".to_vec());
    // Integration test uses dev-dep
    srcs.insert("crate_a/tests/it.rs".to_string(), b"use crate_dev::dev_fn;\nfn test_it() { dev_fn(); }\n".to_vec());
    // Orphaned file not declared via mod
    srcs.insert("crate_a/src/orphan.rs".to_string(), b"use alias_b::b_fn;\npub fn o() { b_fn(); }\n".to_vec());

    let builder = RustGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    let ir = builder.graph();

    // alias_b::b_fn resolves via package="crate-b"
    assert!(ir.edges.iter().any(|e| {
        e.src == "crate_a/src/lib.rs::run#function"
            && e.dst == "crate_b/src/lib.rs::b_fn#function"
            && e.relation == RelationKind::Calls
    }));
    // dyn Greeter targets ONLY #trait_method
    assert!(ir.edges.iter().any(|e| {
        e.src == "crate_a/src/lib.rs::run#function"
            && e.dst == "crate_a/src/lib.rs::Greeter.greet#trait_method"
            && e.provenance.kind == EdgeProvenanceKind::RustTraitInterfaceDispatch
    }));
    // build.rs resolves build_deps; tests/it.rs resolves dev_deps
    assert!(ir.edges.iter().any(|e| {
        e.src == "crate_a/build.rs::main#function"
            && e.dst == "crate_build/src/lib.rs::build_fn#function"
    }));
    assert!(ir.edges.iter().any(|e| {
        e.src == "crate_a/tests/it.rs::test_it#function"
            && e.dst == "crate_dev/src/lib.rs::dev_fn#function"
    }));
    // Single-decl unknown #[cfg(feature="extra")] fails closed -> MacroOrCfgUnsupported
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && u.raw_target == "gated_fn"
            && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));
    // dev-dep used in normal non-test lib.rs fails closed; unlinked workspace member fails closed
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && u.raw_target.contains("crate_dev")
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && u.raw_target.contains("crate_unlinked")
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));
    // E0761 amb.rs vs amb/mod.rs -> AmbiguousTarget
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && u.raw_target == "amb"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    // Custom macro -> MacroOrCfgUnsupported
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && u.raw_target == "my_custom_macro!"
            && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));
    // Orphaned file fails closed for cross-crate use
    assert!(ir.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/orphan.rs"
            && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));

    // T20b: Non-test fn CANNOT use #[cfg(test)] mod tests's import; build.rs cannot use normal dep;
    //       [target.'cfg(unix)'.dependencies] fails closed; literal #[path] vs escaping #[path]; multi-trait ambiguity
    let mut s2 = BTreeMap::new();
    let mut m2 = BTreeMap::new();
    m2.insert(
        "Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n\n[dependencies]\ndep-norm = { path = \"dep_norm\" }\n\n[dev-dependencies]\ndep-dev = { path = \"dep_dev\" }\n\n[target.'cfg(unix)'.dependencies]\ndep-unix = { path = \"dep_unix\" }\n".to_vec(),
    );
    m2.insert("dep_norm/Cargo.toml".to_string(), b"[package]\nname = \"dep-norm\"\n".to_vec());
    m2.insert("dep_dev/Cargo.toml".to_string(), b"[package]\nname = \"dep-dev\"\n".to_vec());
    m2.insert("dep_unix/Cargo.toml".to_string(), b"[package]\nname = \"dep-unix\"\n".to_vec());
    s2.insert("dep_norm/src/lib.rs".to_string(), b"pub fn norm_fn() {}\n".to_vec());
    s2.insert("dep_dev/src/lib.rs".to_string(), b"pub fn dev_fn() {}\n".to_vec());
    s2.insert("dep_unix/src/lib.rs".to_string(), b"pub fn unix_fn() {}\n".to_vec());
    s2.insert("src/custom/h.rs".to_string(), b"pub fn h_fn() {}\n".to_vec());
    s2.insert("escape.rs".to_string(), b"pub fn esc() {}\n".to_vec());
    s2.insert(
        "src/lib.rs".to_string(),
        b"#[path = \"custom/h.rs\"]\nmod h;\n\
          #[path = \"../../escape.rs\"]\nmod bad_esc;\n\
          use dep_unix::unix_fn;\n\
          pub trait TA { fn f(&self); }\n\
          pub trait TB { fn f(&self); }\n\
          pub struct S;\n\
          impl TA for S { fn f(&self) {} }\n\
          impl TB for S { fn f(&self) {} }\n\
          pub fn prod() {\n\
              dev_fn();\n\
              let s = S;\n\
              s.f();\n\
          }\n\
          #[cfg(test)]\n\
          mod tests {\n\
              use dep_dev::dev_fn;\n\
              pub fn t() { dev_fn(); }\n\
          }\n"
            .to_vec(),
    );
    s2.insert(
        "build.rs".to_string(),
        b"use dep_norm::norm_fn;\nfn main() { norm_fn(); }\n".to_vec(),
    );
    let b2 = RustGraphBuilder::build_full_from_map_with_manifests(&s2, &m2).unwrap();
    let ir2 = b2.graph();
    // prod() MUST NOT resolve dev_fn() imported in #[cfg(test)] mod tests
    assert!(!ir2.edges.iter().any(|e| {
        e.src == "src/lib.rs::prod#function" && e.dst == "dep_dev/src/lib.rs::dev_fn#function"
    }));
    // tests::t() DOES resolve dev_fn()
    assert!(ir2.edges.iter().any(|e| {
        e.src == "src/lib.rs::tests.t#function" && e.dst == "dep_dev/src/lib.rs::dev_fn#function"
    }));
    // literal #[path = "custom/h.rs"] resolves; escaping #[path] fails closed
    assert!(ir2.edges.iter().any(|e| {
        e.src == "src/lib.rs::<module>#module" && e.dst == "src/custom/h.rs::<module>#module"
    }));
    assert!(ir2.unresolved_references.iter().any(|u| {
        u.file == "src/lib.rs"
            && u.raw_target == "bad_esc"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    // [target.'cfg(unix)'.dependencies] -> MacroOrCfgUnsupported
    assert!(ir2.unresolved_references.iter().any(|u| {
        u.file == "src/lib.rs"
            && u.raw_target == "dep_unix"
            && u.reason == UnresolvedRefReason::MacroOrCfgUnsupported
    }));
    // Multi-trait ambiguity s.f() -> AmbiguousTarget
    assert!(ir2.unresolved_references.iter().any(|u| {
        u.file == "src/lib.rs"
            && u.raw_target == "S::f"
            && matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })
    }));
    // build.rs cannot resolve [dependencies] dep_norm
    assert!(ir2.unresolved_references.iter().any(|u| {
        u.file == "build.rs"
            && u.raw_target.contains("dep_norm")
            && u.reason == UnresolvedRefReason::ExternalOrMissingModule
    }));

    // T20c / H3: Verified path + raw Cargo package identity (fail-closed negative controls + positive controls)
    // 1) Invalid path with same-name existing crate -> MUST NOT fall back by name
    let mut s_h3a = BTreeMap::new();
    s_h3a.insert("crate_a/src/lib.rs".to_string(), b"use alias_b::b_fn;\npub fn run() { b_fn(); }\n".to_vec());
    s_h3a.insert("crate_b/src/lib.rs".to_string(), b"pub fn b_fn() {}\n".to_vec());
    let mut m_h3a = BTreeMap::new();
    m_h3a.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\nalias_b = { path = \"../does_not_exist\", package = \"crate-b\" }\n".to_vec(),
    );
    m_h3a.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    let ir_h3a = RustGraphBuilder::build_full_from_map_with_manifests(&s_h3a, &m_h3a).unwrap().into_graph();
    assert!(!ir_h3a.edges.iter().any(|e| e.dst == "crate_b/src/lib.rs::b_fn#function"));
    assert!(ir_h3a.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // 2) Valid path with implicit package mismatch (wrong_dep != crate-b) -> MUST fail closed
    let mut s_h3b = BTreeMap::new();
    s_h3b.insert("crate_a/src/lib.rs".to_string(), b"use wrong_dep::b_fn;\npub fn run() { b_fn(); }\n".to_vec());
    s_h3b.insert("crate_b/src/lib.rs".to_string(), b"pub fn b_fn() {}\n".to_vec());
    let mut m_h3b = BTreeMap::new();
    m_h3b.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\nwrong_dep = { path = \"../crate_b\" }\n".to_vec(),
    );
    m_h3b.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    let ir_h3b = RustGraphBuilder::build_full_from_map_with_manifests(&s_h3b, &m_h3b).unwrap().into_graph();
    assert!(!ir_h3b.edges.iter().any(|e| e.dst == "crate_b/src/lib.rs::b_fn#function"));
    assert!(ir_h3b.unresolved_references.iter().any(|u| {
        u.file == "crate_a/src/lib.rs"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // 3) Valid path with explicit package mismatch -> MUST fail closed
    let mut m_h3c = BTreeMap::new();
    m_h3c.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\nwrong_dep = { path = \"../crate_b\", package = \"other-pkg\" }\n".to_vec(),
    );
    m_h3c.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    let ir_h3c = RustGraphBuilder::build_full_from_map_with_manifests(&s_h3b, &m_h3c).unwrap().into_graph();
    assert!(!ir_h3c.edges.iter().any(|e| e.dst == "crate_b/src/lib.rs::b_fn#function"));

    // 4) Hyphen/underscore identity mismatch: `crate_b = { path = "../crate_b" }` or `package = "crate_b"`
    //    must NOT match `[package] name = "crate-b"`!
    let mut s_h3d = BTreeMap::new();
    s_h3d.insert("crate_a/src/lib.rs".to_string(), b"use crate_b::b_fn;\npub fn run() { b_fn(); }\n".to_vec());
    s_h3d.insert("crate_b/src/lib.rs".to_string(), b"pub fn b_fn() {}\n".to_vec());
    let mut m_h3d = BTreeMap::new();
    m_h3d.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\ncrate_b = { path = \"../crate_b\" }\n".to_vec(),
    );
    m_h3d.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    let ir_h3d = RustGraphBuilder::build_full_from_map_with_manifests(&s_h3d, &m_h3d).unwrap().into_graph();
    assert!(!ir_h3d.edges.iter().any(|e| e.dst == "crate_b/src/lib.rs::b_fn#function"));

    // 5) Positive controls: unrenamed hyphenated `crate-b = { path = "../crate_b" }` AND
    //    workspace-inherited `crate-b = { workspace = true }` both resolve cleanly.
    let mut m_h3_ok = BTreeMap::new();
    m_h3_ok.insert(
        "Cargo.toml".to_string(),
        b"[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\n[workspace.dependencies]\ncrate-b = { path = \"crate_b\" }\n".to_vec(),
    );
    m_h3_ok.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\ncrate-b = { workspace = true }\n".to_vec(),
    );
    m_h3_ok.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    let ir_h3_ok = RustGraphBuilder::build_full_from_map_with_manifests(&s_h3d, &m_h3_ok).unwrap().into_graph();
    assert!(ir_h3_ok.edges.iter().any(|e| {
        e.src == "crate_a/src/lib.rs::run#function"
            && e.dst == "crate_b/src/lib.rs::b_fn#function"
            && e.relation == RelationKind::Calls
    }));

    // 6) Duplicate workspace.dependencies entry -> fail closed
    let mut m_h3_dup = BTreeMap::new();
    m_h3_dup.insert(
        "Cargo.toml".to_string(),
        b"[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\n[workspace.dependencies]\ncrate-b = { path = \"crate_b\" }\ncrate-b = { path = \"crate_b\" }\n".to_vec(),
    );
    m_h3_dup.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\ncrate-b = { workspace = true }\n".to_vec(),
    );
    m_h3_dup.insert("crate_b/Cargo.toml".to_string(), b"[package]\nname = \"crate-b\"\n".to_vec());
    let ir_h3_dup = RustGraphBuilder::build_full_from_map_with_manifests(&s_h3d, &m_h3_dup).unwrap().into_graph();
    assert!(!ir_h3_dup.edges.iter().any(|e| e.dst == "crate_b/src/lib.rs::b_fn#function"));
}

#[test]
fn p2a5_t21_t22_t23_t24_r2_conservative_invalidation_and_full_equivalence() {
    use priornoesis_graph::workspace_ir::merge_graph_irs;
    use priornoesis_graph::{GraphIr, WorkspaceGraphBuilder};
    use std::collections::{BTreeMap, BTreeSet};

    // 1) Transitive factory return mutation in TS + Rust impl Trait mutation -> full GraphIr equality
    let mut srcs = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    srcs.insert(
        "c.ts".to_string(),
        b"export class Alpha { run() { return 1; } }\n\
          export class Beta { run() { return 2; } }\n\
          export function makeInner() { return new Alpha(); }\n"
            .to_vec(),
    );
    srcs.insert(
        "b.ts".to_string(),
        b"import { makeInner } from './c';\nexport function make() { return makeInner(); }\n".to_vec(),
    );
    srcs.insert(
        "a.ts".to_string(),
        b"import { make } from './b';\nexport function useIt() { const v = make(); return v.run(); }\n".to_vec(),
    );
    srcs.insert(
        "pure.ts".to_string(),
        b"export function add(x: number): number { return x + 1; }\n".to_vec(),
    );
    srcs.insert(
        "r.rs".to_string(),
        b"pub trait T { fn ping(&self); }\npub struct S;\nimpl T for S { fn ping(&self) {} }\n".to_vec(),
    );

    let mut inc = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();

    // T21a-noop: True no-op update -> 0 conservative fallback, all files reused
    let rep_noop = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(!rep_noop.conservative_fallback_triggered);
    assert!(rep_noop.reparsed_files.is_empty());
    assert!(rep_noop.reresolved_files.is_empty());
    assert_eq!(rep_noop.unchanged_reused_files.len(), 5);

    // T21a (Q6): Edit in pure.ts -> sound W1 per-file incremental reuse:
    // only pure.ts is reparsed/reresolved; a.ts, b.ts, c.ts, and r.rs are all reused.
    let mut u1 = BTreeMap::new();
    u1.insert(
        "pure.ts".to_string(),
        b"export function add(x: number): number { return x + 2; }\n".to_vec(),
    );
    srcs.insert("pure.ts".to_string(), u1["pure.ts"].clone());
    let rep1 = inc
        .apply_changes(&u1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(!rep1.conservative_fallback_triggered);
    assert_eq!(rep1.parsed_file_count, 1);
    assert_eq!(rep1.resolved_file_count, 1);
    assert!(rep1.reparsed_files.contains("pure.ts") && rep1.reparsed_files.len() == 1);
    assert!(rep1.reresolved_files.contains("pure.ts") && rep1.reresolved_files.len() == 1);
    for reused in ["a.ts", "b.ts", "c.ts", "r.rs"] {
        assert!(rep1.unchanged_reused_files.contains(reused));
    }
    let full1 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), full1.graph(), "body-only incremental must equal full rebuild");

    // T21b: Transitive factory return change in c.ts (Alpha -> Beta) -> cascades to a.ts
    let mut u2 = BTreeMap::new();
    u2.insert(
        "c.ts".to_string(),
        b"export class Alpha { run() { return 1; } }\n\
          export class Beta { run() { return 2; } }\n\
          export function makeInner() { return new Beta(); }\n"
            .to_vec(),
    );
    srcs.insert("c.ts".to_string(), u2["c.ts"].clone());
    let rep2 = inc
        .apply_changes(&u2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep2.conservative_fallback_triggered);
    let full2 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), full2.graph(), "transitive factory incremental must equal full rebuild");
    assert!(inc
        .graph()
        .edges
        .iter()
        .any(|e| e.src == "a.ts::useIt#function" && e.dst == "c.ts::Beta.run#method"));

    // T22-T23: Manifest mutation + Rust impl edit + parse error mid-edit & recovery
    let mut m3 = BTreeMap::new();
    m3.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "NodeNext" } }"#.to_vec(),
    );
    manifests.insert("tsconfig.json".to_string(), m3["tsconfig.json"].clone());
    let mut u3 = BTreeMap::new();
    u3.insert(
        "r.rs".to_string(),
        b"pub trait T { fn ping(&self); }\npub struct S;\n".to_vec(),
    );
    srcs.insert("r.rs".to_string(), u3["r.rs"].clone());
    let rep3 = inc
        .apply_changes(&u3, &BTreeSet::new(), &m3, &BTreeSet::new())
        .unwrap();
    assert!(rep3.conservative_fallback_triggered);
    let full3 = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), full3.graph(), "manifest + impl incremental must equal full rebuild");

    // T24: merge_graph_irs rejects duplicate file across partitions
    let mut g_dup = GraphIr::default();
    g_dup.files.insert(
        "pure.ts".to_string(),
        inc.graph().files.get("pure.ts").unwrap().clone(),
    );
    assert!(merge_graph_irs(&[("tsjs", inc.graph()), ("rs", &g_dup)]).is_err());

    // T22b: Candidate file appearing wakes unresolved waiter & matches full rebuild
    let mut w_srcs = BTreeMap::new();
    w_srcs.insert(
        "main.ts".to_string(),
        b"import { ping } from './late';\nexport function go() { return ping(); }\n".to_vec(),
    );
    let mut w_inc = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&w_srcs, &BTreeMap::new()).unwrap();
    assert!(!w_inc.graph().dependencies.unresolved_module_waiters.is_empty());
    let mut w_upd = BTreeMap::new();
    w_upd.insert("late.ts".to_string(), b"export function ping() { return 1; }\n".to_vec());
    w_srcs.insert("late.ts".to_string(), w_upd["late.ts"].clone());
    w_inc.apply_changes(&w_upd, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
    let w_full = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&w_srcs, &BTreeMap::new()).unwrap();
    assert_eq!(w_inc.graph(), w_full.graph());
    assert!(w_inc.graph().edges.iter().any(|e| {
        e.src == "main.ts::go#function" && e.dst == "late.ts::ping#function"
    }));

    // H2: Initially absent TS/JS and Rust partitions retain pre-existing manifests,
    // manifest-only updates/removals, first source arrivals, and empty-to-populated transitions.
    let mut h2_srcs = BTreeMap::new();
    h2_srcs.insert("helper.py".to_string(), b"def ok():\n    return 1\n".to_vec());
    let mut h2_manifests = BTreeMap::new();
    h2_manifests.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "NodeNext" } }"#.to_vec(),
    );
    h2_manifests.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\n[dependencies]\ncrate_b = { path = \"../crate_b\", package = \"crate-b\" }\n".to_vec(),
    );
    h2_manifests.insert(
        "crate_b/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-b\"\n".to_vec(),
    );
    let mut h2_inc =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&h2_srcs, &h2_manifests)
            .unwrap();

    // Manifest-only mutation before any TS/JS or Rust sources exist
    let mut h2_m1 = BTreeMap::new();
    h2_m1.insert(
        "crate_b/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-b\"\nversion = \"0.2.0\"\n".to_vec(),
    );
    h2_manifests.insert("crate_b/Cargo.toml".to_string(), h2_m1["crate_b/Cargo.toml"].clone());
    h2_inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &h2_m1, &BTreeSet::new())
        .unwrap();

    // First TS/JS and Rust source arrivals (with empty updated_manifests)
    let mut h2_s1 = BTreeMap::new();
    h2_s1.insert(
        "a.ts".to_string(),
        b"import { f } from './b';\nexport function go() { return f(); }\n".to_vec(),
    );
    h2_s1.insert("b.ts".to_string(), b"export function f() { return 1; }\n".to_vec());
    h2_s1.insert(
        "crate_a/src/lib.rs".to_string(),
        b"use crate_b::b_fn;\npub fn run() { b_fn(); }\n".to_vec(),
    );
    h2_s1.insert("crate_b/src/lib.rs".to_string(), b"pub fn b_fn() {}\n".to_vec());
    for (k, v) in &h2_s1 {
        h2_srcs.insert(k.clone(), v.clone());
    }
    let rep_first = h2_inc
        .apply_changes(&h2_s1, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    assert!(rep_first.conservative_fallback_triggered);
    assert!(rep_first.unchanged_reused_files.contains("helper.py"));
    for f in ["a.ts", "b.ts", "crate_a/src/lib.rs", "crate_b/src/lib.rs"] {
        assert!(rep_first.reparsed_files.contains(f));
        assert!(rep_first.reresolved_files.contains(f));
    }
    let h2_full1 =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&h2_srcs, &h2_manifests)
            .unwrap();
    assert_eq!(h2_inc.graph(), h2_full1.graph());

    // Empty TS/JS partition -> remove tsconfig.json (manifest-only) -> re-add TS files
    let h2_rem_ts: BTreeSet<String> = ["a.ts".to_string(), "b.ts".to_string()].into_iter().collect();
    h2_srcs.remove("a.ts");
    h2_srcs.remove("b.ts");
    h2_inc
        .apply_changes(&BTreeMap::new(), &h2_rem_ts, &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let h2_rem_m: BTreeSet<String> = ["tsconfig.json".to_string()].into_iter().collect();
    h2_manifests.remove("tsconfig.json");
    h2_inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &h2_rem_m)
        .unwrap();
    let mut h2_s2 = BTreeMap::new();
    h2_s2.insert(
        "a.ts".to_string(),
        b"import { f } from './b';\nexport function go() { return f(); }\n".to_vec(),
    );
    h2_s2.insert("b.ts".to_string(), b"export function f() { return 1; }\n".to_vec());
    for (k, v) in &h2_s2 {
        h2_srcs.insert(k.clone(), v.clone());
    }
    h2_inc
        .apply_changes(&h2_s2, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
        .unwrap();
    let h2_full2 =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&h2_srcs, &h2_manifests)
            .unwrap();
    assert_eq!(h2_inc.graph(), h2_full2.graph());
}

#[test]
fn p2a5_t25_t26_t27_t28_polyglot_publish_owned_mmap_parity_abi_v1_and_dirty_sig_v2() {
    use priornoesis_graph::csr::{
        compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, OwnedCsrView,
        CURRENT_ABI_FLAGS, PHASE_2A4_ABI_SCHEMA_VER_1,
    };
    use priornoesis_graph::scanner::{
        enabled_tier1a_langs_mask, ScanOptions, LANG_MASK_PYTHON, RESOLUTION_PROFILE_ID_V1,
    };
    use priornoesis_graph::publish::PublishHooks;
    use priornoesis_graph::{
        GraphIndexView, GraphPublisher, MmapCsrView, PublishOptions, PublishOutcome,
    };
    use std::fs;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("polyglot_ws");
    let graphs = tmp.path().join("graphs");
    fs::create_dir_all(ws.join("src")).unwrap();

    fs::write(ws.join("auth.py"), "def py_ok():\n    return 1\n").unwrap();
    fs::write(
        ws.join("tsconfig.json"),
        r#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#,
    )
    .unwrap();
    fs::write(ws.join("web.ts"), "export function ts_ok(): number { return 2; }\n").unwrap();
    fs::write(ws.join("ui.tsx"), "export function Btn() { return <button>ok</button>; }\n").unwrap();
    fs::write(ws.join("util.js"), "export function js_ok() { return 3; }\n").unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"mini\"\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn rs_ok() -> i32 { 4 }\n").unwrap();

    // 1) T25 + T28: Publish polyglot workspace; verify manifests never appear in CSR files
    let res1 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(res1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

    let layout = GraphPublisher::layout_for_worktree(&ws, &graphs).unwrap();
    let owned = OwnedCsrView::open_latest(&layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(owned.node_count(), mmap.node_count());
    assert_eq!(owned.edge_count(), mmap.edge_count());

    assert_eq!(owned.file_capability("auth.py").unwrap().language, "python");
    assert_eq!(owned.file_capability("web.ts").unwrap().language, "typescript");
    assert_eq!(owned.file_capability("ui.tsx").unwrap().language, "typescript");
    assert_eq!(owned.file_capability("util.js").unwrap().language, "javascript");
    assert_eq!(owned.file_capability("src/lib.rs").unwrap().language, "rust");
    assert!(owned.file_capability("Cargo.toml").is_none());
    assert!(owned.file_capability("tsconfig.json").is_none());
    assert_eq!(
        owned.lookup_symbol("src/lib.rs::rs_ok#function"),
        mmap.lookup_symbol("src/lib.rs::rs_ok#function")
    );

    // 2) T28: No-op reuse, then manifest edit -> forces rebuild gen-2
    let reuse = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(reuse.outcome, PublishOutcome::ReusedExisting { generation_id: 1, .. }));

    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"mini_renamed\"\n",
    )
    .unwrap();
    let res2 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions::default()).unwrap();
    assert!(matches!(res2.outcome, PublishOutcome::Published { generation_id: 2, .. }));

    // 3) T28: Feature-mask transition (lang-python only -> tier1a-langs) forces rebuild
    let py_only_opts = ScanOptions {
        enabled_langs_mask: LANG_MASK_PYTHON,
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
    };
    let res_py_only = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        py_only_opts,
    )
    .unwrap();
    assert!(matches!(res_py_only.outcome, PublishOutcome::Published { generation_id: 3, .. }));
    let owned3 = OwnedCsrView::open_latest(&layout).unwrap();
    assert!(owned3.file_capability("auth.py").is_some());
    assert!(owned3.file_capability("src/lib.rs").is_none());

    let full_opts = ScanOptions {
        enabled_langs_mask: enabled_tier1a_langs_mask(),
        resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
    };
    let res_full = GraphPublisher::publish_worktree_with_scan_options(
        &ws,
        &graphs,
        &PublishOptions::default(),
        &mut PublishHooks::default(),
        full_opts,
    )
    .unwrap();
    assert!(matches!(res_full.outcome, PublishOutcome::Published { generation_id: 4, .. }));

    // 4) T27: Simulate Phase 2A.4 ABI_SCHEMA_VER=1 manifest on disk -> reader rejects, publisher rebuilds gen-5 & keeps gen-1..4
    let mut m_v1 = match res_full.outcome {
        PublishOutcome::Published { manifest, .. } => manifest,
        _ => unreachable!(),
    };
    m_v1.abi_flags = (CURRENT_ABI_FLAGS & !(0xFF << 8)) | PHASE_2A4_ABI_SCHEMA_VER_1;
    let m_path = layout.manifest_file.clone();
    fs::write(&m_path, serde_json::to_vec(&m_v1).unwrap()).unwrap();
    assert!(OwnedCsrView::open_latest(&layout).is_err());

    let res5 = GraphPublisher::publish_worktree(&ws, &graphs, &PublishOptions {
        keep_recent_generations: 10,
        ..PublishOptions::default()
    })
    .unwrap();
    assert!(matches!(res5.outcome, PublishOutcome::Published { generation_id: 5, .. }));
    assert!(layout.snapshot_path(4).exists());

    // Sanity: ABI_SCHEMA_VER=1 direct bytes also rejected
    let ir_empty = priornoesis_graph::GraphIr::default();
    let mut s_v1 = compile_graph_ir_to_csr(
        &ir_empty,
        CsrHeaderMetadata {
            generation_id: 1,
            git_oid_len: 0,
            git_head_oid: [0; 32],
            dirty_sig: [0; 16],
            built_at_unix: 1_764_096_000,
        },
    )
    .unwrap();
    s_v1.header.abi_flags = (CURRENT_ABI_FLAGS & !(0xFF << 8)) | PHASE_2A4_ABI_SCHEMA_VER_1;
    let (v1_bytes, _) = serialize_framed_snapshot(&s_v1).unwrap();
    assert!(OwnedCsrView::from_bytes(&v1_bytes).is_err());

    // T26b: Stage 6 0-module-node & spoofed #module rejections on .ts, .js, .rs (valid outer checksums, empty postings)
    use priornoesis_graph::csr::SnapshotValidationError;
    use priornoesis_graph::{FileCapability, GraphIr};
    for (rel, mod_n, lang, cg) in [
        ("m.ts", "m", "typescript", "typescript_ast_v2_cross_file"),
        ("m.js", "m", "javascript", "javascript_ast_v2_cross_file"),
        ("m.rs", "m", "rust", "rust_ast_v2_cross_file"),
    ] {
        let mut ir0 = GraphIr::default();
        ir0.files.insert(
            rel.to_string(),
            priornoesis_graph::ir::FileIrSummary {
                rel_path: rel.to_string(),
                module_name: mod_n.to_string(),
                content_blake3: "0".repeat(64),
                body_fp: "b".to_string(),
                resolution_fp: "r".to_string(),
                resolution_completeness: priornoesis_graph::ir::IrResolutionCompleteness::Complete,
                has_wildcard_import: false,
                parse_error_count: 0,
                capability: FileCapability {
                    language: lang.to_string(),
                    analysis_tier: 1,
                    parse_status: "ok".to_string(),
                    symbol_resolution: "ast_v2_local".to_string(),
                    call_graph: cg.to_string(),
                    unresolved_references: 0,
                },
            },
        );
        let snap0 = compile_graph_ir_to_csr(
            &ir0,
            CsrHeaderMetadata {
                generation_id: 1,
                git_oid_len: 0,
                git_head_oid: [0; 32],
                dirty_sig: [0; 16],
                built_at_unix: 1_764_096_000,
            },
        )
        .unwrap();
        let (b0, _) = serialize_framed_snapshot(&snap0).unwrap();
        assert!(matches!(
            OwnedCsrView::from_bytes(&b0),
            Err(SnapshotValidationError::InvalidModuleNode { .. })
        ));
    }
}

#[test]
fn p2a5_ast_v2_epoch1_golden_lock() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let golden_path = root.join("tests/golden_fixtures/phase2a5/ast_v2_epoch1_golden.json");
    let ts_fp = extract_ts_js_file("a.ts", b"export function f(x: number): number { return x + 1; }\n").symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let tsx_fp = extract_ts_js_file("a.tsx", b"export function C() { return <div>ok</div>; }\n").symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let js_fp = extract_ts_js_file("a.js", b"export function j(x) { return x * 2; }\n").symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let jsx_fp = extract_ts_js_file("a.jsx", b"export function J() { return <span>hi</span>; }\n").symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let rs_fp = extract_rust_file("a.rs", b"pub fn r(x: i32) -> i32 { x + 1 }\n").symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();

    let golden: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
    assert_eq!(ts_fp, golden["typescript"].as_str().unwrap());
    assert_eq!(tsx_fp, golden["tsx"].as_str().unwrap());
    assert_eq!(js_fp, golden["javascript"].as_str().unwrap());
    assert_eq!(jsx_fp, golden["jsx"].as_str().unwrap());
    assert_eq!(rs_fp, golden["rust"].as_str().unwrap());
}

fn export_graph_ir_for_compare(ir: &priornoesis_graph::GraphIr, is_rust: bool, include_modules: bool) -> serde_json::Value {
    use priornoesis_graph::{NodeIdentityKind, RelationKind};
    use serde_json::json;

    let mut nodes = Vec::new();
    for (ck, n) in &ir.nodes {
        if n.identity_kind == NodeIdentityKind::Module && !include_modules {
            continue;
        }
        let label = if n.identity_kind == NodeIdentityKind::Module {
            n.file_path.clone()
        } else if is_rust {
            n.qualified_name.replace('.', "::")
        } else {
            n.qualified_name.clone()
        };
        nodes.push(json!({
            "id": ck,
            "source_file": n.file_path,
            "label": label,
            "community": 0
        }));
    }
    let mut links = Vec::new();
    for e in &ir.edges {
        if !include_modules
            && (ir.nodes.get(&e.src).is_some_and(|n| n.identity_kind == NodeIdentityKind::Module)
                || ir.nodes.get(&e.dst).is_some_and(|n| n.identity_kind == NodeIdentityKind::Module))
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
            "relation": rel
        }));
    }
    json!({
        "nodes": nodes,
        "links": links
    })
}

fn run_normalize_and_compare(
    cand_json: &serde_json::Value,
    ref_path: &std::path::Path,
) -> serde_json::Value {
    use std::path::PathBuf;
    use std::process::Command;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let script = root.join("benchmarks/differential/normalize_and_compare.py");
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), serde_json::to_vec_pretty(cand_json).unwrap()).unwrap();
    let out = Command::new("python3")
        .arg(&script)
        .arg("--candidate")
        .arg(tmp.path())
        .arg("--reference")
        .arg(ref_path)
        .output()
        .expect("python3 normalize_and_compare.py");
    assert!(
        out.status.success(),
        "normalize_and_compare.py failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation() {
    use priornoesis_graph::{RelationKind, WorkspaceGraphBuilder};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    // Track 2: Exhaustive ground truth (>= 98% symbol P/R/F1, >= 95% edge P/R/F1 per required relation,
    // and strict exhaustive-empty verification on all unannotated symbol-to-symbol relations)
    let exhaustive_cases: [(&str, &str, bool, &[&str]); 3] = [
        ("typescript", "tests/golden_fixtures/phase2a5/ts_app", false, &["calls", "inherits"]),
        ("javascript", "tests/golden_fixtures/phase2a5/js_app", false, &["calls"]),
        ("rust", "tests/golden_fixtures/phase2a5/rust_app", true, &["calls", "inherits"]),
    ];
    for (lang, rel_dir, is_rust, required_rels) in exhaustive_cases {
        let dir = root.join(rel_dir);
        let gt_raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("ground_truth.json")).unwrap())
                .unwrap();
        assert_eq!(gt_raw["exhaustive"].as_bool(), Some(true), "{lang} fixture must be exhaustive");

        let builder = WorkspaceGraphBuilder::build_full_from_dir(&dir).unwrap();
        let cand = export_graph_ir_for_compare(builder.graph(), is_rust, false);
        let rep = run_normalize_and_compare(&cand, &dir.join("ground_truth.json"));
        println!("TRACK2_EXHAUSTIVE [{lang}]: {rep}");

        let sym_p = rep["symbols"]["precision"].as_f64().unwrap();
        let sym_r = rep["symbols"]["recall"].as_f64().unwrap();
        let sym_f1 = rep["symbols"]["f1"].as_f64().unwrap();
        assert!(sym_p >= 0.98, "{lang} symbol precision {sym_p} < 0.98");
        assert!(sym_r >= 0.98, "{lang} symbol recall {sym_r} < 0.98");
        assert!(sym_f1 >= 0.98, "{lang} symbol F1 {sym_f1} < 0.98");

        let rel_map = rep["edges_by_relation"].as_object().unwrap();
        let expected_rel_set: BTreeSet<String> =
            required_rels.iter().map(|s| (*s).to_string()).collect();
        let actual_rel_set: BTreeSet<String> = rel_map.keys().cloned().collect();
        assert_eq!(
            actual_rel_set, expected_rel_set,
            "{lang} comparator relation set mismatch"
        );
        for req_rel in required_rels {
            let metrics = &rel_map[*req_rel];
            let ep = metrics["precision"].as_f64().unwrap();
            let er = metrics["recall"].as_f64().unwrap();
            let ef1 = metrics["f1"].as_f64().unwrap();
            assert!(ep >= 0.95, "{lang} {req_rel} edge precision {ep} < 0.95");
            assert!(er >= 0.95, "{lang} {req_rel} edge recall {er} < 0.95");
            assert!(ef1 >= 0.95, "{lang} {req_rel} edge F1 {ef1} < 0.95");
        }

        // Enforce exhaustive empty sets for all unannotated symbol-to-symbol relations (no silent filtering).
        for link in cand["links"].as_array().unwrap() {
            let rel = link["relation"].as_str().unwrap();
            assert!(
                expected_rel_set.contains(rel),
                "{lang} exhaustive fixture emitted unexpected symbol-to-symbol relation '{rel}': {link}"
            );
        }
    }

    // Track 2: Non-exhaustive legacy fixtures (python_auth, ts_service, rust_mini) ->
    // 100% symbol recall + explicit direct positive-edge checks (distinguishing unannotated relations
    // from exhaustive empty sets) + transparent comparator reporting.
    for (lang, rel_dir, is_rust) in [
        ("python_auth_non_exhaustive", "tests/golden_fixtures/sample_repos/python_auth", false),
        ("ts_service_non_exhaustive", "tests/golden_fixtures/sample_repos/ts_service", false),
        ("rust_mini_non_exhaustive", "tests/golden_fixtures/sample_repos/rust_mini", true),
    ] {
        let dir = root.join(rel_dir);
        let gt_raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("ground_truth.json")).unwrap())
                .unwrap();
        assert_ne!(gt_raw["exhaustive"].as_bool(), Some(true), "{lang} is non-exhaustive");

        let builder = WorkspaceGraphBuilder::build_full_from_dir(&dir).unwrap();
        let ir = builder.graph();
        let cand = export_graph_ir_for_compare(ir, is_rust, false);
        let rep = run_normalize_and_compare(&cand, &dir.join("ground_truth.json"));
        println!("TRACK2_NON_EXHAUSTIVE [{lang}]: {rep}");
        assert_eq!(rep["symbols"]["recall"].as_f64().unwrap(), 1.0);

        match lang {
            "python_auth_non_exhaustive" => {
                assert_eq!(rep["edges_by_relation"]["calls"]["recall"].as_f64().unwrap(), 1.0);
                for (src, dst) in [
                    ("auth.py::AuthService.authenticate#method", "handlers.py::validate_token#function"),
                    ("handlers.py::validate_token#function", "handlers.py::create_handler#function"),
                    ("handlers.py::validate_token#function", "handlers.py::JsonHandler.process#method"),
                    ("tests/test_auth.py::test_authenticate_valid#function", "auth.py::AuthService.authenticate#method"),
                ] {
                    assert!(
                        ir.edges.iter().any(|e| e.src == src && e.dst == dst && e.relation == RelationKind::Calls),
                        "missing annotated python_auth edge {src} -> {dst}"
                    );
                }
            }
            "ts_service_non_exhaustive" => {
                for (src, dst) in [
                    ("service.ts::runAuth#function", "validator.ts::DefaultValidator.verify#method"),
                    ("service.test.ts::<module>#module", "service.ts::runAuth#function"),
                ] {
                    assert!(
                        ir.edges.iter().any(|e| e.src == src && e.dst == dst && e.relation == RelationKind::Calls),
                        "missing annotated ts_service edge {src} -> {dst}"
                    );
                }
            }
            "rust_mini_non_exhaustive" => {
                assert_eq!(rep["edges_by_relation"]["calls"]["recall"].as_f64().unwrap(), 1.0);
                assert!(
                    ir.edges.iter().any(|e| {
                        e.src == "lib.rs::check_payload#function"
                            && e.dst == "verifier.rs::StrictVerifier.verify#method"
                            && e.relation == RelationKind::Calls
                    }),
                    "missing annotated rust_mini edge check_payload -> StrictVerifier.verify"
                );
            }
            _ => unreachable!(),
        }
    }

    // Track 1: Raw unaggregated comparison against Graphify 0.9.112 outputs
    for (lang, repo_dir, graph_file, is_rust) in [
        ("typescript", "tests/golden_fixtures/sample_repos/ts_service", "tests/golden_fixtures/historical_reference_v1/ts_service.graph.json", false),
        ("rust", "tests/golden_fixtures/sample_repos/rust_mini", "tests/golden_fixtures/historical_reference_v1/rust_mini.graph.json", true),
        ("python", "tests/golden_fixtures/sample_repos/python_auth", "tests/golden_fixtures/historical_reference_v1/python_auth.graph.json", false),
    ] {
        let builder = WorkspaceGraphBuilder::build_full_from_dir(&root.join(repo_dir)).unwrap();
        let cand = export_graph_ir_for_compare(builder.graph(), is_rust, true);
        let rep = run_normalize_and_compare(&cand, &root.join(graph_file));
        println!("TRACK1_RAW [{lang}]: {rep}");
    }
}

#[test]
fn p2a5_t32_real_corpus_crates_jev_core_publish_and_determinism() {
    use priornoesis_graph::csr::{compile_graph_ir_to_csr, serialize_framed_snapshot, CsrHeaderMetadata, OwnedCsrView};
    use priornoesis_graph::{
        GraphIndexView, GraphPublisher, MmapCsrView, PublishOptions, WorkspaceGraphBuilder,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use tempfile::TempDir;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let jev_core_dir = root.join("crates/priornoesis-core");

    let builder_dir = WorkspaceGraphBuilder::build_full_from_dir(&jev_core_dir).unwrap();
    let ir_dir = builder_dir.graph();
    ir_dir.validate_invariants().unwrap();
    assert!(ir_dir.files.len() >= 6, "expected >= 6 Rust files in crates/priornoesis-core");
    assert!(ir_dir.nodes.len() >= 20, "expected >= 20 nodes in crates/priornoesis-core");

    // Collect all manifests & .rs files from crates/priornoesis-core in deterministic order
    let mut files_vec: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifests_map = BTreeMap::new();
    manifests_map.insert(
        "Cargo.toml".to_string(),
        std::fs::read(jev_core_dir.join("Cargo.toml")).unwrap(),
    );
    fn collect_rs(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut ents: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
        ents.sort();
        for p in ents {
            if p.is_dir() {
                collect_rs(base, &p, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.push((rel, std::fs::read(&p).unwrap()));
            }
        }
    }
    collect_rs(&jev_core_dir, &jev_core_dir.join("src"), &mut files_vec);
    // Same file set as `build_full_from_dir`, which scans the whole crate (incl. integration tests).
    if jev_core_dir.join("tests").is_dir() {
        collect_rs(&jev_core_dir, &jev_core_dir.join("tests"), &mut files_vec);
    }

    // 1) Forward-ordered & reverse-ordered full map builds
    let mut fwd_map = BTreeMap::new();
    for (k, v) in &files_vec {
        fwd_map.insert(k.clone(), v.clone());
    }
    let mut rev_map = BTreeMap::new();
    for (k, v) in files_vec.iter().rev() {
        rev_map.insert(k.clone(), v.clone());
    }
    let ir_fwd = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&fwd_map, &manifests_map)
        .unwrap()
        .into_graph();
    let ir_rev = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&rev_map, &manifests_map)
        .unwrap()
        .into_graph();
    assert_eq!(ir_dir, &ir_fwd, "dir build must equal forward map build");
    assert_eq!(ir_dir, &ir_rev, "dir build must equal reverse map build");

    // 2) Genuinely reversed incremental execution order (manifests first, then .rs batches in reverse)
    let mut ws_inc_rev =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&BTreeMap::new(), &manifests_map)
            .unwrap();
    for chunk in files_vec.iter().rev().collect::<Vec<_>>().chunks(2) {
        let mut batch = BTreeMap::new();
        for (k, v) in chunk {
            batch.insert(k.clone(), v.clone());
        }
        ws_inc_rev
            .apply_changes(&batch, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
    }
    assert_eq!(ir_dir, ws_inc_rev.graph(), "reversed incremental batches must equal dir build");

    // 3) Byte-for-byte CSR snapshot equality with identical header metadata
    let fixed_meta = CsrHeaderMetadata {
        generation_id: 7,
        git_oid_len: 0,
        git_head_oid: [0; 32],
        dirty_sig: [0x55; 16],
        built_at_unix: 1_764_200_000,
    };
    let (csr_dir, _) = serialize_framed_snapshot(&compile_graph_ir_to_csr(ir_dir, fixed_meta).unwrap()).unwrap();
    let (csr_rev, _) = serialize_framed_snapshot(&compile_graph_ir_to_csr(&ir_rev, fixed_meta).unwrap()).unwrap();
    let (csr_inc_rev, _) =
        serialize_framed_snapshot(&compile_graph_ir_to_csr(ws_inc_rev.graph(), fixed_meta).unwrap()).unwrap();
    assert_eq!(csr_dir, csr_rev, "CSR bytes must be identical across reordered builds");
    assert_eq!(csr_dir, csr_inc_rev, "CSR bytes must be identical across reversed incremental batches");

    let tmp = TempDir::new().unwrap();
    let graphs = tmp.path().join("graphs");
    GraphPublisher::publish_worktree(&jev_core_dir, &graphs, &PublishOptions::default()).unwrap();
    let layout = GraphPublisher::layout_for_worktree(&jev_core_dir, &graphs).unwrap();
    let owned = OwnedCsrView::open_latest(&layout).unwrap();
    let mmap = unsafe { MmapCsrView::open_latest(&layout) }.unwrap();
    assert_eq!(owned.node_count(), mmap.node_count());
    assert_eq!(owned.edge_count(), mmap.edge_count());
    assert_eq!(
        owned.file_capability("src/lib.rs").unwrap().language,
        "rust"
    );
}

#[test]
fn p2a5_h2_r1_manifest_projection_and_complete_graph_ir_equality() {
    use priornoesis_graph::ir::UnresolvedRefReason;
    use priornoesis_graph::{RustGraphBuilder, TsJsGraphBuilder, WorkspaceGraphBuilder};
    use std::collections::{BTreeMap, BTreeSet};

    // 1) Mixed TS + Rust workspace: Cargo.toml add/modify/remove + tsconfig/package.json add/modify/remove
    //    + unrelated manifests + genuine no-op -> complete GraphIr equality & truthful reuse.
    let mut srcs = BTreeMap::new();
    srcs.insert(
        "web.ts".to_string(),
        b"import { f } from './util';\nexport function ping(): number { return f(); }\n".to_vec(),
    );
    srcs.insert(
        "util.ts".to_string(),
        b"export function f(): number { return 1; }\n".to_vec(),
    );
    srcs.insert(
        "crate_a/src/lib.rs".to_string(),
        b"pub fn rs_fn() -> i32 { 1 }\n".to_vec(),
    );

    let mut manifests = BTreeMap::new();
    manifests.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#.to_vec(),
    );
    let mut inc =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(
        inc.graph(),
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .unwrap()
            .graph()
    );

    // 1a) Add Cargo.toml while both partitions are populated -> TS/JS untouched & reused; complete GraphIr equality
    let mut add_rs_m = BTreeMap::new();
    add_rs_m.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\nversion = \"0.1.0\"\n".to_vec(),
    );
    manifests.insert(
        "crate_a/Cargo.toml".to_string(),
        add_rs_m["crate_a/Cargo.toml"].clone(),
    );
    let r_add_rs = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &add_rs_m, &BTreeSet::new())
        .unwrap();
    assert!(r_add_rs.unchanged_reused_files.contains("web.ts"));
    assert!(r_add_rs.unchanged_reused_files.contains("util.ts"));
    assert!(r_add_rs.reresolved_files.contains("crate_a/src/lib.rs"));
    let full_add_rs =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), full_add_rs.graph());

    // 1b) Modify Cargo.toml while both partitions are populated -> TS resolution_fp stays identical
    let mut mod_rs_m = BTreeMap::new();
    mod_rs_m.insert(
        "crate_a/Cargo.toml".to_string(),
        b"[package]\nname = \"crate-a\"\nversion = \"0.2.0\"\n".to_vec(),
    );
    manifests.insert(
        "crate_a/Cargo.toml".to_string(),
        mod_rs_m["crate_a/Cargo.toml"].clone(),
    );
    let r_mod_rs = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &mod_rs_m, &BTreeSet::new())
        .unwrap();
    assert!(r_mod_rs.unchanged_reused_files.contains("web.ts"));
    let full_mod_rs =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), full_mod_rs.graph());

    // 1c) Remove Cargo.toml while both partitions are populated
    let rem_rs_m: BTreeSet<String> = ["crate_a/Cargo.toml".to_string()].into_iter().collect();
    manifests.remove("crate_a/Cargo.toml");
    let r_rem_rs = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &rem_rs_m)
        .unwrap();
    assert!(r_rem_rs.unchanged_reused_files.contains("web.ts"));
    let full_rem_rs =
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap();
    assert_eq!(inc.graph(), full_rem_rs.graph());

    // 1d) Add package.json, modify tsconfig.json (NodeNext), remove tsconfig.json -> Rust untouched & reused
    let mut add_pkg = BTreeMap::new();
    add_pkg.insert("package.json".to_string(), br#"{"name":"web"}"#.to_vec());
    manifests.insert("package.json".to_string(), add_pkg["package.json"].clone());
    let r_add_pkg = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &add_pkg, &BTreeSet::new())
        .unwrap();
    assert!(r_add_pkg.unchanged_reused_files.contains("crate_a/src/lib.rs"));
    assert_eq!(
        inc.graph(),
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .unwrap()
            .graph()
    );

    let mut mod_ts = BTreeMap::new();
    mod_ts.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "NodeNext" } }"#.to_vec(),
    );
    manifests.insert("tsconfig.json".to_string(), mod_ts["tsconfig.json"].clone());
    let r_mod_ts = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &mod_ts, &BTreeSet::new())
        .unwrap();
    assert!(r_mod_ts.unchanged_reused_files.contains("crate_a/src/lib.rs"));
    assert_eq!(
        inc.graph(),
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .unwrap()
            .graph()
    );

    let rem_ts: BTreeSet<String> = ["tsconfig.json".to_string()].into_iter().collect();
    manifests.remove("tsconfig.json");
    let r_rem_ts = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &BTreeMap::new(), &rem_ts)
        .unwrap();
    assert!(r_rem_ts.unchanged_reused_files.contains("crate_a/src/lib.rs"));
    assert_eq!(
        inc.graph(),
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .unwrap()
            .graph()
    );

    // 1e) Unrelated / non-basename-matching manifests + genuine no-op -> zero rebuild
    let mut unrelated_m = BTreeMap::new();
    unrelated_m.insert("README.md".to_string(), b"hi".to_vec());
    unrelated_m.insert("fooCargo.toml".to_string(), b"[package]\nname=\"x\"\n".to_vec());
    unrelated_m.insert("my_tsconfig.json".to_string(), b"{}".to_vec());
    unrelated_m.insert("tsconfig.base.json".to_string(), b"{}".to_vec());
    let r_unrel = inc
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &unrelated_m, &BTreeSet::new())
        .unwrap();
    assert!(!r_unrel.conservative_fallback_triggered);
    assert!(r_unrel.reparsed_files.is_empty());
    assert!(r_unrel.reresolved_files.is_empty());
    assert_eq!(r_unrel.unchanged_reused_files.len(), 3);
    assert_eq!(
        inc.graph(),
        WorkspaceGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests)
            .unwrap()
            .graph()
    );

    // 2) Direct TsJsGraphBuilder & RustGraphBuilder projection + fail-closed tsconfig extends
    let mut ts_only_srcs = BTreeMap::new();
    ts_only_srcs.insert("a.ts".to_string(), b"export function a() { return 1; }\n".to_vec());
    let mut ts_only_m = BTreeMap::new();
    ts_only_m.insert("tsconfig.json".to_string(), b"{}".to_vec());
    let mut ts_b = TsJsGraphBuilder::build_full_from_map_with_manifests(&ts_only_srcs, &ts_only_m).unwrap();
    let mut cross_rs_m = BTreeMap::new();
    cross_rs_m.insert("Cargo.toml".to_string(), b"[package]\nname=\"x\"\n".to_vec());
    cross_rs_m.insert("tsconfig.base.json".to_string(), b"{}".to_vec());
    let r_ts_noop = ts_b
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &cross_rs_m, &BTreeSet::new())
        .unwrap();
    assert!(!r_ts_noop.conservative_fallback_triggered);
    assert!(r_ts_noop.unchanged_reused_files.contains("a.ts"));
    let mut ts_plus_cross_m = ts_only_m.clone();
    for (k, v) in &cross_rs_m {
        ts_plus_cross_m.insert(k.clone(), v.clone());
    }
    assert_eq!(
        ts_b.graph(),
        TsJsGraphBuilder::build_full_from_map_with_manifests(&ts_only_srcs, &ts_plus_cross_m)
            .unwrap()
            .graph()
    );

    let mut rs_only_srcs = BTreeMap::new();
    rs_only_srcs.insert("src/lib.rs".to_string(), b"pub fn a() {}\n".to_vec());
    let mut rs_b = RustGraphBuilder::build_full_from_map_with_manifests(&rs_only_srcs, &cross_rs_m).unwrap();
    let r_rs_noop = rs_b
        .apply_changes(&BTreeMap::new(), &BTreeSet::new(), &ts_only_m, &BTreeSet::new())
        .unwrap();
    assert!(!r_rs_noop.conservative_fallback_triggered);
    assert!(r_rs_noop.unchanged_reused_files.contains("src/lib.rs"));

    // G1: Fail-closed tsconfig extends for ALL value types (string, TS 5.0 array, number, bool, null, object)
    //     + positive no-extends control
    let mut ext_srcs = BTreeMap::new();
    ext_srcs.insert(
        "a.ts".to_string(),
        b"import { b } from './b';\nexport function a() { return b(); }\n".to_vec(),
    );
    ext_srcs.insert("b.ts".to_string(), b"export function b() { return 1; }\n".to_vec());
    for bad_tsconfig in [
        br#"{ "extends": "./tsconfig.base.json" }"#.as_slice(),
        br#"{ "extends": ["./tsconfig.base.json", "./tsconfig.extra.json"] }"#.as_slice(),
        br#"{ "extends": 123 }"#.as_slice(),
        br#"{ "extends": true }"#.as_slice(),
        br#"{ "extends": null }"#.as_slice(),
        br#"{ "extends": {} }"#.as_slice(),
    ] {
        let mut ext_m = BTreeMap::new();
        ext_m.insert("tsconfig.json".to_string(), bad_tsconfig.to_vec());
        ext_m.insert("tsconfig.base.json".to_string(), b"{}".to_vec());
        let ext_b = TsJsGraphBuilder::build_full_from_map_with_manifests(&ext_srcs, &ext_m).unwrap();
        assert!(
            ext_b.graph().edges.is_empty(),
            "tsconfig with extends must not emit concrete cross-file edges: {}",
            String::from_utf8_lossy(bad_tsconfig)
        );
        assert!(ext_b.graph().unresolved_references.iter().any(|u| {
            u.file == "a.ts" && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
        }));
    }

    let mut ok_m = BTreeMap::new();
    ok_m.insert(
        "tsconfig.json".to_string(),
        br#"{ "compilerOptions": { "moduleResolution": "bundler" } }"#.to_vec(),
    );
    let ok_b = TsJsGraphBuilder::build_full_from_map_with_manifests(&ext_srcs, &ok_m).unwrap();
    assert!(ok_b.graph().edges.iter().any(|e| {
        e.src == "a.ts::a#function" && e.dst == "b.ts::b#function"
    }));
}

#[test]
fn p2a5_h3_r1_normalized_alias_occupancy_and_collisions() {
    use priornoesis_graph::ir::UnresolvedRefReason;
    use priornoesis_graph::RustGraphBuilder;
    use std::collections::BTreeMap;

    let mut base_srcs = BTreeMap::new();
    base_srcs.insert(
        "app/src/lib.rs".to_string(),
        b"use engine_core::run;\npub fn entry() { run(); }\n".to_vec(),
    );
    base_srcs.insert(
        "engine_core/src/lib.rs".to_string(),
        b"pub fn run() {}\n".to_vec(),
    );

    // 1) Negative control: registry-first + local-second collision in [dependencies]
    let mut m1 = BTreeMap::new();
    m1.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[dependencies]\nengine-core = \"1.0\"\nengine_core = { path = \"../engine_core\" }\n".to_vec(),
    );
    m1.insert("engine_core/Cargo.toml".to_string(), b"[package]\nname = \"engine_core\"\n".to_vec());
    let ir1 = RustGraphBuilder::build_full_from_map_with_manifests(&base_srcs, &m1)
        .unwrap()
        .into_graph();
    assert!(!ir1.edges.iter().any(|e| e.dst.starts_with("engine_core/")));
    assert!(ir1.unresolved_references.iter().any(|u| {
        u.file == "app/src/lib.rs"
            && u.raw_target == "engine_core"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // 2) Negative control: local-first + registry-second collision in [dependencies]
    let mut m2 = BTreeMap::new();
    m2.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[dependencies]\nengine_core = { path = \"../engine_core\" }\nengine-core = \"1.0\"\n".to_vec(),
    );
    m2.insert("engine_core/Cargo.toml".to_string(), b"[package]\nname = \"engine_core\"\n".to_vec());
    let ir2 = RustGraphBuilder::build_full_from_map_with_manifests(&base_srcs, &m2)
        .unwrap()
        .into_graph();
    assert!(!ir2.edges.iter().any(|e| e.dst.starts_with("engine_core/")));

    // 3) Negative control: cross-table [dependencies] registry + [dev-dependencies] local collision in #[cfg(test)] and tests/*.rs
    let mut s3 = base_srcs.clone();
    s3.insert(
        "app/src/lib.rs".to_string(),
        b"#[cfg(test)]\nmod tests {\n    use engine_core::run;\n    pub fn t() { run(); }\n}\n".to_vec(),
    );
    s3.insert(
        "app/tests/it.rs".to_string(),
        b"use engine_core::run;\nfn it() { run(); }\n".to_vec(),
    );
    let mut m3 = BTreeMap::new();
    m3.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[dependencies]\nengine-core = \"1.0\"\n[dev-dependencies]\nengine_core = { path = \"../engine_core\" }\n".to_vec(),
    );
    m3.insert("engine_core/Cargo.toml".to_string(), b"[package]\nname = \"engine_core\"\n".to_vec());
    let ir3 = RustGraphBuilder::build_full_from_map_with_manifests(&s3, &m3)
        .unwrap()
        .into_graph();
    assert!(!ir3.edges.iter().any(|e| e.dst.starts_with("engine_core/")));
    assert!(ir3.unresolved_references.iter().any(|u| {
        u.file == "app/src/lib.rs"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    assert!(ir3.unresolved_references.iter().any(|u| {
        u.file == "app/tests/it.rs"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));

    // 4) Negative control: identical raw key across [dependencies] (registry) and [dev-dependencies] (local)
    //    must fail closed (no silent normal-to-dev fallback)
    let mut m4 = BTreeMap::new();
    m4.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[dependencies]\nengine_core = \"1.0\"\n[dev-dependencies]\nengine_core = { path = \"../engine_core\" }\n".to_vec(),
    );
    m4.insert("engine_core/Cargo.toml".to_string(), b"[package]\nname = \"engine_core\"\n".to_vec());
    let ir4 = RustGraphBuilder::build_full_from_map_with_manifests(&s3, &m4)
        .unwrap()
        .into_graph();
    assert!(!ir4.edges.iter().any(|e| e.dst.starts_with("engine_core/")));

    // 5) Negative control: [build-dependencies] registry + local collision in build.rs
    let mut s5 = BTreeMap::new();
    s5.insert(
        "app/build.rs".to_string(),
        b"use engine_core::run;\nfn main() { run(); }\n".to_vec(),
    );
    s5.insert("engine_core/src/lib.rs".to_string(), b"pub fn run() {}\n".to_vec());
    let mut m5 = BTreeMap::new();
    m5.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[build-dependencies]\nengine-core = \"1.0\"\nengine_core = { path = \"../engine_core\" }\n".to_vec(),
    );
    m5.insert("engine_core/Cargo.toml".to_string(), b"[package]\nname = \"engine_core\"\n".to_vec());
    let ir5 = RustGraphBuilder::build_full_from_map_with_manifests(&s5, &m5)
        .unwrap()
        .into_graph();
    assert!(!ir5.edges.iter().any(|e| e.dst.starts_with("engine_core/")));

    // 6) Positive control: unique valid local path dependency alongside unrelated registry dep,
    //    and identical raw key resolving to the exact same verified local target in [dependencies] & [dev-dependencies]
    let mut m6 = BTreeMap::new();
    m6.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[dependencies]\nserde = \"1.0\"\nengine_core = { path = \"../engine_core\" }\n[dev-dependencies]\nengine_core = { path = \"../engine_core\" }\n".to_vec(),
    );
    m6.insert("engine_core/Cargo.toml".to_string(), b"[package]\nname = \"engine_core\"\n".to_vec());
    let ir6 = RustGraphBuilder::build_full_from_map_with_manifests(&s3, &m6)
        .unwrap()
        .into_graph();
    assert!(ir6.edges.iter().any(|e| {
        e.src == "app/src/lib.rs::tests.t#function" && e.dst == "engine_core/src/lib.rs::run#function"
    }));
    assert!(ir6.edges.iter().any(|e| {
        e.src == "app/tests/it.rs::it#function" && e.dst == "engine_core/src/lib.rs::run#function"
    }));

    // 7) G2 negative control: duplicate normal/dev External/External declarations must fail closed
    //    to UnsupportedBuildConfig (External == External does not establish identical effective identity)
    let mut s_g2 = BTreeMap::new();
    s_g2.insert(
        "app/src/lib.rs".to_string(),
        b"#[cfg(test)]\nmod tests {\n    use ext_pkg::run;\n    pub fn t() { run(); }\n}\n".to_vec(),
    );
    s_g2.insert(
        "app/tests/it.rs".to_string(),
        b"use ext_pkg::run;\nfn it() { run(); }\n".to_vec(),
    );
    let mut m_g2 = BTreeMap::new();
    m_g2.insert(
        "app/Cargo.toml".to_string(),
        b"[package]\nname = \"app\"\n[dependencies]\next_pkg = \"1.0\"\n[dev-dependencies]\next_pkg = \"2.0\"\n".to_vec(),
    );
    let ir_g2 = RustGraphBuilder::build_full_from_map_with_manifests(&s_g2, &m_g2)
        .unwrap()
        .into_graph();
    assert!(ir_g2.edges.is_empty());
    assert!(ir_g2.unresolved_references.iter().any(|u| {
        u.file == "app/src/lib.rs"
            && u.raw_target == "ext_pkg"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
    assert!(ir_g2.unresolved_references.iter().any(|u| {
        u.file == "app/tests/it.rs"
            && u.raw_target == "ext_pkg"
            && matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })
    }));
}
