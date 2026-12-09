#![cfg(feature = "lang-python")]

use priornoesis_graph::python::{
    extract_python_file, verify_python_symbol_ast_v2, BindingKind, NameResolution, ParseStatus,
    PythonAstResolver, PythonParamKind, ResolutionMetadataCompleteness, ScopeKind,
    UnresolvedReason,
};
use priornoesis_symbol::{AnchorState, ResolveError, SymbolKey, SymbolResolver};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn require_external_fixtures() -> bool {
    std::env::var("JEV_REQUIRE_EXTERNAL_FIXTURES").as_deref() == Ok("1")
}

#[test]
fn extracts_python_auth_golden_fixture_symbols_and_capability() {
    let root = repo_root();
    let handlers_path = root.join("tests/golden_fixtures/sample_repos/python_auth/handlers.py");
    let auth_path = root.join("tests/golden_fixtures/sample_repos/python_auth/auth.py");

    let handlers_bytes = std::fs::read(&handlers_path).unwrap();
    let auth_bytes = std::fs::read(&auth_path).unwrap();

    let h_ext = extract_python_file("handlers.py", &handlers_bytes);
    assert_eq!(h_ext.parse_status, ParseStatus::Ok);
    assert_eq!(h_ext.capability.language, "python");
    assert_eq!(h_ext.capability.analysis_tier, 1);
    assert_eq!(h_ext.capability.unresolved_references, 0);

    let h_names: Vec<&str> = h_ext.symbols.iter().map(|s| s.qualified_name.as_str()).collect();
    assert_eq!(
        h_names,
        vec![
            "JsonHandler",
            "JsonHandler.process",
            "create_handler",
            "validate_token"
        ]
    );
    let create_sym = h_ext
        .symbols
        .iter()
        .find(|s| s.qualified_name == "create_handler")
        .unwrap();
    assert_eq!(create_sym.return_annotation.as_deref(), Some("JsonHandler"));
    assert!(create_sym.fingerprint.is_some());

    // Local binding inside `validate_token` captures `handler = create_handler()`
    let val_scope = h_ext
        .scopes
        .iter()
        .find(|sc| sc.kind == ScopeKind::Function && sc.name == "validate_token")
        .unwrap();
    let NameResolution::Resolved(handler_bind) =
        h_ext.resolve_local_name_at(val_scope.id, "handler", val_scope.end_line)
    else {
        panic!("expected handler binding to resolve");
    };
    assert_eq!(handler_bind.kind, BindingKind::LocalVar);
    assert_eq!(handler_bind.inferred_call.as_deref(), Some("create_handler"));

    let a_ext = extract_python_file("auth.py", &auth_bytes);
    assert_eq!(a_ext.parse_status, ParseStatus::Ok);
    let a_names: Vec<&str> = a_ext.symbols.iter().map(|s| s.qualified_name.as_str()).collect();
    assert_eq!(a_names, vec!["AuthService", "AuthService.authenticate"]);
    assert_eq!(a_ext.imports.len(), 1);
    assert_eq!(a_ext.imports[0].module.as_deref(), Some("handlers"));
    assert_eq!(
        a_ext.imports[0].names,
        vec![("validate_token".to_string(), None)]
    );
}

#[test]
fn mutation_py_indent_shift_changes_ast_v2_fingerprint() {
    let root = repo_root();
    let a =
        std::fs::read(root.join("tests/golden_fixtures/mutations/py_indent_shift_a.py")).unwrap();
    let b =
        std::fs::read(root.join("tests/golden_fixtures/mutations/py_indent_shift_b.py")).unwrap();

    let ext_a = extract_python_file("py_indent_shift.py", &a);
    let ext_b = extract_python_file("py_indent_shift.py", &b);
    let fp_a = ext_a.symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();
    let fp_b = ext_b.symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();

    assert!(fp_a.starts_with("ast-v2:python:1:1:"));
    assert_ne!(
        fp_a, fp_b,
        "indentation shift alters control flow and MUST change ast-v2"
    );
}

#[test]
fn mutation_py_return_type_swap_changes_ast_v2_and_resolution_fp() {
    let root = repo_root();
    let a = std::fs::read(root.join("tests/golden_fixtures/mutations/py_return_type_swap_a.py"))
        .unwrap();
    let b = std::fs::read(root.join("tests/golden_fixtures/mutations/py_return_type_swap_b.py"))
        .unwrap();

    let ext_a = extract_python_file("ret.py", &a);
    let ext_b = extract_python_file("ret.py", &b);

    assert_ne!(ext_a.symbols[0].fingerprint, ext_b.symbols[0].fingerprint);
    assert_ne!(
        ext_a.symbols[0].resolution_fp,
        ext_b.symbols[0].resolution_fp
    );
}

#[test]
fn mutation_syntax_error_mid_edit_is_verification_unavailable() {
    let root = repo_root();
    let broken = std::fs::read(
        root.join("tests/golden_fixtures/mutations/syntax_error_mid_edit.py"),
    )
    .unwrap();
    let ext = extract_python_file("syntax_error_mid_edit.py", &broken);
    assert_ne!(ext.parse_status, ParseStatus::Ok);
    assert!(ext.parse_error_count > 0);

    let key = SymbolKey {
        rel_path: "syntax_error_mid_edit.py".to_string(),
        container: None,
        name: "broken_mid_edit".to_string(),
        kind: "function".to_string(),
        sig_hash: None,
    };
    let state = verify_python_symbol_ast_v2(
        "syntax_error_mid_edit.py",
        &broken,
        &key,
        Some("ast-v2:python:1:1:00112233445566778899aabbccddeeff"),
    );
    assert_eq!(state, AnchorState::VerificationUnavailable);

    // Enclosing broken class scope poisons its methods, while distant clean top-level sibling stays verifiable!
    let mixed = br#"
class BrokenClass:
    def ok_method(self):
        return 1
    def bad_method(self:
        return 2

def clean_top_level():
    return 42
"#;
    let m_ext = extract_python_file("mixed.py", mixed);
    let ok_method = m_ext
        .symbols
        .iter()
        .find(|s| s.qualified_name == "BrokenClass.ok_method")
        .unwrap();
    assert!(ok_method.has_parse_error);
    assert!(ok_method.fingerprint.is_none());

    let clean_top = m_ext
        .symbols
        .iter()
        .find(|s| s.qualified_name == "clean_top_level")
        .unwrap();
    assert!(!clean_top.has_parse_error);
    assert!(clean_top.fingerprint.is_some());
}

#[test]
fn ast_v2_invariance_comments_formatting_docstrings_and_sensitivity_pragmas_decorators_framing() {
    let base = br#"
def compute(x: int) -> int:
    """Compute doubled value."""
    # ordinary comment
    return x * 2
"#;
    let reformatted_comment_docstring = br#"
def compute(
    x: int
) -> int:
    """Updated docstring explanation that does not alter AST."""
    # completely different comment
    return x   *   2
"#;
    let with_pragma = br#"
def compute(x: int) -> int:
    """Compute doubled value."""
    # type: ignore[operator]
    return x * 2
"#;
    let with_decorator = br#"
@cached
def compute(x: int) -> int:
    """Compute doubled value."""
    return x * 2
"#;
    let async_fn = br#"
async def compute(x: int) -> int:
    """Compute doubled value."""
    return x * 2
"#;

    let fp_base = extract_python_file("c.py", base).symbols[0]
        .fingerprint
        .clone()
        .unwrap();
    let fp_reformat = extract_python_file("c.py", reformatted_comment_docstring).symbols[0]
        .fingerprint
        .clone()
        .unwrap();
    let fp_pragma = extract_python_file("c.py", with_pragma).symbols[0]
        .fingerprint
        .clone()
        .unwrap();
    let fp_dec = extract_python_file("c.py", with_decorator).symbols[0]
        .fingerprint
        .clone()
        .unwrap();
    let fp_async = extract_python_file("c.py", async_fn).symbols[0]
        .fingerprint
        .clone()
        .unwrap();

    assert_eq!(fp_base, fp_reformat);
    assert_ne!(fp_base, fp_pragma);
    assert_ne!(fp_base, fp_dec);
    assert_ne!(fp_base, fp_async);

    // Length-prefixed framing prevents structural/literal concatenation collisions
    let call_a = b"def g(f, a, b):\n    return f(a, b)\n";
    let call_b = b"def g(f, a, b):\n    return f(a)(b)\n";
    assert_ne!(
        extract_python_file("f.py", call_a).symbols[0].fingerprint,
        extract_python_file("f.py", call_b).symbols[0].fingerprint
    );

    let str_a = b"def s():\n    return \"ab\" + \"c\"\n";
    let str_b = b"def s():\n    return \"a\" + \"bc\"\n";
    assert_ne!(
        extract_python_file("s.py", str_a).symbols[0].fingerprint,
        extract_python_file("s.py", str_b).symbols[0].fingerprint
    );
}

#[test]
fn scope_resolution_legb_nested_containers_overloads_and_ambiguity() {
    let src = br#"
from typing import overload

GLOBAL_VAL = 10

class Outer:
    CLASS_ATTR = 99

    class Inner:
        def method(self, x: int) -> int:
            return GLOBAL_VAL + x

class PropOwner:
    @property
    def val(self) -> int:
        return 1

    @val.setter
    def val(self, v: int) -> None:
        self._v = v

@overload
def parse(x: int) -> int: ...

@overload
def parse(x: str) -> str: ...
"#;
    let ext = extract_python_file("scopes.py", src);
    let inner_m = ext
        .symbols
        .iter()
        .find(|s| s.qualified_name == "Outer.Inner.method")
        .unwrap();
    assert_eq!(inner_m.container.as_deref(), Some("Outer.Inner"));
    assert_eq!(inner_m.kind, "method");

    let method_scope = ext
        .scopes
        .iter()
        .find(|sc| sc.kind == ScopeKind::Function && sc.name == "method")
        .unwrap();
    assert!(matches!(
        ext.resolve_local_name_at(method_scope.id, "x", method_scope.end_line),
        NameResolution::Resolved(_)
    ));
    assert!(matches!(
        ext.resolve_local_name_at(method_scope.id, "GLOBAL_VAL", method_scope.end_line),
        NameResolution::Resolved(_)
    ));
    assert!(matches!(
        ext.resolve_local_name_at(method_scope.id, "CLASS_ATTR", method_scope.end_line),
        NameResolution::Unresolved(UnresolvedReason::NotFound)
    ));

    // Overloads & property/setter get distinct sig_hashes
    let vals: Vec<_> = ext.symbols.iter().filter(|s| s.name == "val").collect();
    assert_eq!(vals.len(), 2);
    assert!(vals[0].key.sig_hash.is_some());
    assert!(vals[1].key.sig_hash.is_some());
    assert_ne!(vals[0].key.sig_hash, vals[1].key.sig_hash);

    // Unqualified lookup without sig_hash returns AmbiguousTarget
    let amb_key = SymbolKey {
        rel_path: "scopes.py".to_string(),
        container: Some("PropOwner".to_string()),
        name: "val".to_string(),
        kind: "method".to_string(),
        sig_hash: None,
    };
    assert_eq!(
        verify_python_symbol_ast_v2("scopes.py", src, &amb_key, None),
        AnchorState::AmbiguousTarget
    );

    // PythonAstResolver::resolve works from explicit code_root regardless of CWD
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::write(tmp.path().join("scopes.py"), src).unwrap();
    let resolver = PythonAstResolver;
    assert!(matches!(
        resolver.resolve(tmp.path(), &amb_key),
        Err(ResolveError::Ambiguous { .. })
    ));
    let exact_key = vals[0].key.clone();
    let resolved = resolver.resolve(tmp.path(), &exact_key).unwrap();
    assert_eq!(resolved.key, exact_key);
    assert_eq!(resolved.start_line, vals[0].start_line);

    // Verify skipping Class scope when outer function defines `outer_var` and class defines `class_var`
    let legb_src = br#"
def outer_fn():
    outer_var = 1
    class LocalCls:
        class_var = 2
        def inner_m(self):
            return outer_var
"#;
    let legb_ext = extract_python_file("legb.py", legb_src);
    let inner_m_scope = legb_ext
        .scopes
        .iter()
        .find(|sc| sc.kind == ScopeKind::Function && sc.name == "inner_m")
        .unwrap();
    assert!(matches!(
        legb_ext.resolve_local_name_at(inner_m_scope.id, "outer_var", inner_m_scope.end_line),
        NameResolution::Resolved(_)
    ));
    assert!(matches!(
        legb_ext.resolve_local_name_at(inner_m_scope.id, "class_var", inner_m_scope.end_line),
        NameResolution::Unresolved(UnresolvedReason::NotFound)
    ));
}

#[test]
fn epoch_and_family_mismatch_returns_verification_unavailable() {
    let src = b"def hello():\n    return 1\n";
    let key = SymbolKey {
        rel_path: "hello.py".to_string(),
        container: None,
        name: "hello".to_string(),
        kind: "function".to_string(),
        sig_hash: None,
    };
    let ext = extract_python_file("hello.py", src);
    let fp = ext.symbols[0]
        .fingerprint
        .as_ref()
        .unwrap()
        .as_storage_string();

    assert_eq!(
        verify_python_symbol_ast_v2("hello.py", src, &key, Some(&fp)),
        AnchorState::AnchorUnchanged
    );
    assert_eq!(
        verify_python_symbol_ast_v2(
            "hello.py",
            src,
            &key,
            Some("ast-v2:python:1:99:00112233445566778899aabbccddeeff")
        ),
        AnchorState::VerificationUnavailable
    );
    assert_eq!(
        verify_python_symbol_ast_v2("hello.py", src, &key, Some("py-v1-rust:0011223344556677")),
        AnchorState::VerificationUnavailable
    );
    assert_eq!(
        verify_python_symbol_ast_v2("hello.py", src, &key, None),
        AnchorState::VerificationUnavailable
    );
}

#[test]
fn p0_ast_01_docstring_strict_allowlist_and_fstring_side_effects() {
    // 1. Plain, raw, unicode, concatenated plain docstrings stay invariant
    let plain_a = b"def f():\n    \"\"\"doc A\"\"\"\n    return 1\n";
    let plain_b = b"def f():\n    r\"\"\"doc B\"\"\"\n    return 1\n";
    let plain_u = b"def f():\n    u\"doc C\"\n    return 1\n";
    let concat_plain = b"def f():\n    \"doc1 \" \"doc2\"\n    return 1\n";
    let paren_plain = b"def f():\n    (\"paren doc\")\n    return 1\n";

    let ext_a = extract_python_file("d.py", plain_a);
    let ext_b = extract_python_file("d.py", plain_b);
    let ext_u = extract_python_file("d.py", plain_u);
    let ext_c = extract_python_file("d.py", concat_plain);
    let ext_p = extract_python_file("d.py", paren_plain);

    assert_eq!(ext_a.symbols[0].docstring.as_deref(), Some("doc A"));
    assert_eq!(ext_b.symbols[0].docstring.as_deref(), Some("doc B"));
    assert_eq!(ext_u.symbols[0].docstring.as_deref(), Some("doc C"));
    assert_eq!(ext_c.symbols[0].docstring.as_deref(), Some("doc1 doc2"));
    assert_eq!(ext_p.symbols[0].docstring.as_deref(), Some("paren doc"));

    assert_eq!(ext_a.symbols[0].fingerprint, ext_b.symbols[0].fingerprint);
    assert_eq!(ext_a.symbols[0].fingerprint, ext_u.symbols[0].fingerprint);
    assert_eq!(ext_a.symbols[0].fingerprint, ext_c.symbols[0].fingerprint);
    assert_eq!(ext_a.symbols[0].fingerprint, ext_p.symbols[0].fingerprint);

    // 2. F-string with side effect MUST NOT be stripped as docstring
    let fstr_a = b"def f():\n    f\"{side_effect()}\"\n    return 1\n";
    let fstr_b = b"def f():\n    f\"{other_effect()}\"\n    return 1\n";
    let ext_fa = extract_python_file("d.py", fstr_a);
    let ext_fb = extract_python_file("d.py", fstr_b);
    assert_eq!(ext_fa.symbols[0].docstring, None);
    assert_ne!(ext_a.symbols[0].fingerprint, ext_fa.symbols[0].fingerprint);
    assert_ne!(
        ext_fa.symbols[0].fingerprint,
        ext_fb.symbols[0].fingerprint
    );

    // 3. Bytes literal (b"raw") and f-string without interpolation are NOT CPython docstrings
    let bytes_lit = b"def f():\n    b\"raw bytes\"\n    return 1\n";
    let ext_bytes = extract_python_file("d.py", bytes_lit);
    assert_eq!(ext_bytes.symbols[0].docstring, None);
    assert_ne!(
        ext_a.symbols[0].fingerprint,
        ext_bytes.symbols[0].fingerprint
    );

    // 4. Concatenated string containing an f-string segment MUST NOT be stripped
    let concat_fstr = b"def f():\n    \"doc1 \" f\"{side_effect()}\"\n    return 1\n";
    let ext_cf = extract_python_file("d.py", concat_fstr);
    assert_eq!(ext_cf.symbols[0].docstring, None);
    assert_ne!(ext_c.symbols[0].fingerprint, ext_cf.symbols[0].fingerprint);

    // 5. Parenthesized 1-tuple ("doc",) and (f"{x()}") MUST NOT be stripped
    let paren_tuple = b"def f():\n    (\"doc\",)\n    return 1\n";
    let paren_fstr = b"def f():\n    (f\"{side_effect()}\")\n    return 1\n";
    let ext_pt = extract_python_file("d.py", paren_tuple);
    let ext_pf = extract_python_file("d.py", paren_fstr);
    assert_eq!(ext_pt.symbols[0].docstring, None);
    assert_eq!(ext_pf.symbols[0].docstring, None);
    assert_ne!(ext_a.symbols[0].fingerprint, ext_pt.symbols[0].fingerprint);
    assert_ne!(ext_a.symbols[0].fingerprint, ext_pf.symbols[0].fingerprint);
}

#[test]
fn p0_sym_01_local_bindings_match_post_disambiguation_canonical_keys() {
    let src = br#"
from typing import overload

class PropOwner:
    @property
    def val(self) -> int:
        return 1

    @val.setter
    def val(self, v: int) -> None:
        self._v = v

@overload
def parse(x: int) -> bool: ...

@overload
def parse(x: str) -> bool: ...

if True:
    class Config:
        pass
else:
    class Config:
        pass
"#;
    let ext = extract_python_file("integrity.py", src);
    let sym_keys: BTreeSet<String> = ext
        .symbols
        .iter()
        .map(|s| s.key.to_canonical_string())
        .collect();

    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::write(tmp.path().join("integrity.py"), src).unwrap();
    let resolver = PythonAstResolver;

    let mut checked_links = 0usize;
    for scope in &ext.scopes {
        for binding in &scope.bindings {
            if let Some(ref sk) = binding.symbol_key {
                assert!(
                    sym_keys.contains(sk),
                    "dangling LocalBinding.symbol_key '{}' not found in symbols {:?}",
                    sk,
                    sym_keys
                );
                // Also verify sig_hash is present for disambiguated bindings
                if matches!(binding.name.as_str(), "val" | "parse" | "Config") {
                    assert!(
                        sk.matches('#').count() >= 2,
                        "expected disambiguated sig_hash in '{}'",
                        sk
                    );
                }
                let parsed = SymbolKey::from_canonical_string(sk)
                    .expect("canonical key must parse");
                if binding.name == "Config" {
                    assert!(
                        matches!(resolver.resolve(tmp.path(), &parsed), Err(ResolveError::Ambiguous { .. })),
                        "snapshot-local ordinal identity '{sk}' must not resolve as durable"
                    );
                } else {
                    let resolved = resolver
                        .resolve(tmp.path(), &parsed)
                        .expect("linked durable binding key must resolve unambiguously");
                    assert_eq!(resolved.key.to_canonical_string(), *sk);
                }
                checked_links += 1;
            }
        }
    }
    assert!(checked_links >= 7);
}

#[test]
fn p1_scope_01_lexical_ownership_byte_offsets_global_nonlocal_destructuring_ambiguity() {
    // 1. Lexical ownership vs availability + same-line byte offset
    let src_own = br#"
x = 10

def bad():
    y = x
    x = 20
    return y

def same_line_bad():
    y = x; x = 20

def same_line_ok():
    x = 20; y = x
"#;
    let ext_own = extract_python_file("own.py", src_own);
    let bad_sc = ext_own
        .scopes
        .iter()
        .find(|s| s.name == "bad")
        .unwrap();
    let y_eq_x_line = 5;
    assert!(matches!(
        ext_own.resolve_local_name_at(bad_sc.id, "x", y_eq_x_line),
        NameResolution::Unresolved(UnresolvedReason::UnboundBeforeDefinition { .. })
    ));

    let same_bad_sc = ext_own
        .scopes
        .iter()
        .find(|s| s.name == "same_line_bad")
        .unwrap();
    let src_own_str = std::str::from_utf8(src_own).unwrap();
    let byte_y_bad = src_own_str.find("y = x; x = 20").unwrap();
    assert!(matches!(
        ext_own.resolve_local_name_at_byte(same_bad_sc.id, "x", byte_y_bad),
        NameResolution::Unresolved(UnresolvedReason::UnboundBeforeDefinition { .. })
    ));

    let same_ok_sc = ext_own
        .scopes
        .iter()
        .find(|s| s.name == "same_line_ok")
        .unwrap();
    let byte_y_ok = src_own_str.rfind("y = x").unwrap();
    assert!(matches!(
        ext_own.resolve_local_name_at_byte(same_ok_sc.id, "x", byte_y_ok),
        NameResolution::Resolved(b) if b.defined_line == same_ok_sc.end_line
    ));

    // 2. global / nonlocal / destructuring / conditional ambiguity
    let src_lex = br#"
g = 1

def outer():
    g = 2
    n = 3
    def inner():
        global g
        nonlocal n
        g = 99
        n = 88
        return g + n
    a, [b, *rest] = make_pair()
    if True:
        h = 1
    else:
        h = 2
    after_branch = h
    h = 3
    after_uncond = h
"#;
    let ext_lex = extract_python_file("lex.py", src_lex);
    let inner_sc = ext_lex.scopes.iter().find(|s| s.name == "inner").unwrap();
    let outer_sc = ext_lex.scopes.iter().find(|s| s.name == "outer").unwrap();

    // `global g` resolves to module scope (line 2), NOT outer's `g = 2`
    assert!(matches!(
        ext_lex.resolve_local_name_at(inner_sc.id, "g", inner_sc.end_line),
        NameResolution::Resolved(b) if b.defined_line == 2
    ));
    // `nonlocal n` resolves to outer's `n = 3`
    assert!(matches!(
        ext_lex.resolve_local_name_at(inner_sc.id, "n", inner_sc.end_line),
        NameResolution::Resolved(b) if b.defined_line == 6
    ));
    // Destructuring binds `a`, `b`, `rest` with inferred_call == None
    for unpacked in ["a", "b", "rest"] {
        assert!(matches!(
            ext_lex.resolve_local_name_at(outer_sc.id, unpacked, 14),
            NameResolution::Resolved(b) if b.inferred_call.is_none()
        ));
    }
    // Conditional if/else bindings yield Ambiguous; subsequent unconditional assignment resolves!
    assert!(matches!(
        ext_lex.resolve_local_name_at(outer_sc.id, "h", 18),
        NameResolution::Ambiguous(cands) if cands.len() == 2
    ));
    assert!(matches!(
        ext_lex.resolve_local_name_at(outer_sc.id, "h", 20),
        NameResolution::Resolved(b) if b.defined_line == 19
    ));
}

#[test]
fn p1_sym_02_overload_sig_hash_reorder_stability_and_literal_whitespace() {
    let order_a = br#"
from typing import overload, Literal

@overload
def parse(x: int | str) -> bool: ...

@overload
def parse(x: Literal["a | b"]) -> bool: ...

@overload
def parse(x: Literal["   "]) -> bool: ...
"#;
    let order_b_ws_changed = br#"
from typing import overload, Literal

@overload
def parse(x: Literal["   "]) -> bool: ...

@overload
def parse(x: int|str) -> bool: ...

@overload
def parse(x: Literal["a | b"]) -> bool: ...
"#;
    let literal_ws_mutated = br#"
from typing import overload, Literal

@overload
def parse(x: int | str) -> bool: ...

@overload
def parse(x: Literal["a|b"]) -> bool: ...

@overload
def parse(x: Literal[" "]) -> bool: ...
"#;

    let ext_a = extract_python_file("ov.py", order_a);
    let ext_b = extract_python_file("ov.py", order_b_ws_changed);
    let ext_m = extract_python_file("ov.py", literal_ws_mutated);

    let sig_map = |ext: &priornoesis_graph::python::PythonFileExtraction| -> BTreeMap<String, String> {
        ext.symbols
            .iter()
            .map(|s| {
                (
                    s.param_specs[0].annotation.clone().unwrap(),
                    s.key.sig_hash.clone().unwrap(),
                )
            })
            .collect()
    };

    let map_a = sig_map(&ext_a);
    let map_b = sig_map(&ext_b);
    let map_m = sig_map(&ext_m);

    // Distinct sig_hashes for all 3 overloads
    assert_eq!(map_a.values().collect::<BTreeSet<_>>().len(), 3);
    // Outer formatting whitespace (`int | str` vs `int|str`) and reordering preserve sig_hashes
    assert_eq!(map_a["int | str"], map_b["int|str"]);
    assert_eq!(map_a["Literal[\"a | b\"]"], map_b["Literal[\"a | b\"]"]);
    assert_eq!(map_a["Literal[\"   \"]"], map_b["Literal[\"   \"]"]);
    // Interior whitespace inside string literals MUST change sig_hash
    assert_ne!(map_a["Literal[\"a | b\"]"], map_m["Literal[\"a|b\"]"]);
    assert_ne!(map_a["Literal[\"   \"]"], map_m["Literal[\" \"]"]);

    // Parameter kinds (/, *, *args, **kwargs, default) produce distinct sig_hashes
    let kinds_src = br#"
def k(a: int, /, b: int = 1, *, c: int, *args: str, **kwargs: bytes): ...
def k(a: int, b: int = 1, *, c: int, *args: str, **kwargs: bytes): ...
"#;
    let ext_k = extract_python_file("kinds.py", kinds_src);
    assert_eq!(ext_k.symbols[0].param_specs[0].kind, PythonParamKind::PositionalOnly);
    assert_eq!(ext_k.symbols[0].param_specs[1].kind, PythonParamKind::PositionalOrKeyword);
    assert!(ext_k.symbols[0].param_specs[1].has_default);
    assert_eq!(ext_k.symbols[0].param_specs[2].kind, PythonParamKind::KeywordOnly);
    assert_eq!(ext_k.symbols[0].param_specs[3].kind, PythonParamKind::VarPositional);
    assert_eq!(ext_k.symbols[0].param_specs[4].kind, PythonParamKind::VarKeyword);
    assert_ne!(ext_k.symbols[0].key.sig_hash, ext_k.symbols[1].key.sig_hash);
}

#[test]
fn p1_ir_01_conservative_resolution_metadata_marker() {
    let a = b"def make():\n    obj = JsonHandler()\n    return obj\n";
    let b = b"def make():\n    obj = XmlHandler()\n    return obj\n";
    let ext_a = extract_python_file("ir.py", a);
    let ext_b = extract_python_file("ir.py", b);
    assert_eq!(
        ext_a.symbols[0].resolution_metadata,
        ResolutionMetadataCompleteness::ConservativeApproximate
    );
    assert_eq!(
        ext_b.symbols[0].resolution_metadata,
        ResolutionMetadataCompleteness::ConservativeApproximate
    );
    assert_ne!(ext_a.symbols[0].fingerprint, ext_b.symbols[0].fingerprint);
}

#[test]
fn vg_2a1_01_differential_symbol_parity_python_auth_ground_truth_and_graphify() {
    let root = repo_root();
    let repo_dir = root.join("tests/golden_fixtures/sample_repos/python_auth");

    // 1. Compare directly against ground_truth.json (all 7 symbols including tests/test_auth.py)
    let gt: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_dir.join("ground_truth.json")).unwrap(),
    )
    .unwrap();

    let mut expected_gt = BTreeSet::new();
    let mut files = BTreeSet::new();
    for item in gt["symbols"].as_array().unwrap() {
        let f = item["file"].as_str().unwrap().to_string();
        let n = item["name"].as_str().unwrap().to_string();
        files.insert(f.clone());
        expected_gt.insert((f, n));
    }
    assert_eq!(expected_gt.len(), 7);

    let mut actual_by_file = BTreeMap::new();
    let mut actual_gt = BTreeSet::new();
    for rel in &files {
        let bytes = std::fs::read(repo_dir.join(rel)).unwrap();
        let ext = extract_python_file(rel, &bytes);
        assert_eq!(ext.parse_status, ParseStatus::Ok);
        for sym in &ext.symbols {
            actual_gt.insert((rel.clone(), sym.qualified_name.clone()));
        }
        actual_by_file.insert(rel.clone(), ext);
    }
    assert_eq!(
        actual_gt, expected_gt,
        "100% symbol parity required against python_auth/ground_truth.json"
    );

    // 2. Compare directly against Graphify 0.9.112 python_auth.graph.json
    let graph: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("tests/golden_fixtures/historical_reference_v1/python_auth.graph.json"),
        )
        .unwrap(),
    )
    .unwrap();

    let mut matched_callable = 0usize;
    for node in graph["nodes"].as_array().unwrap() {
        if node.get("_callable").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        let sfile = node["source_file"].as_str().unwrap();
        let loc_line: u32 = node["source_location"]
            .as_str()
            .unwrap()
            .trim_start_matches('L')
            .parse()
            .unwrap();
        let label = node["label"].as_str().unwrap();
        let clean_name = label.trim_start_matches('.').trim_end_matches("()");
        let ext = &actual_by_file[sfile];
        let hit = ext
            .symbols
            .iter()
            .find(|s| s.name == clean_name && s.def_line == loc_line)
            .unwrap_or_else(|| {
                panic!("missed Graphify node {sfile}:{clean_name}@L{loc_line}")
            });
        if let Some(ret) = node.get("_py_return_type").and_then(|v| v.as_str()) {
            assert_eq!(hit.return_annotation.as_deref(), Some(ret));
        }
        matched_callable += 1;
    }
    assert_eq!(matched_callable, 7);
}

#[test]
fn real_world_v133_python_scripts_parse_cleanly_and_deterministically() {
    let scripts_dir = repo_root()
        .parent()
        .unwrap()
        .join("jev-suite-installer/scripts");
    if !scripts_dir.is_dir() {
        if require_external_fixtures() {
            panic!(
                "JEV_REQUIRE_EXTERNAL_FIXTURES=1 but missing {}",
                scripts_dir.display()
            );
        }
        eprintln!(
            "SKIPPED_EXTERNAL_FIXTURE: missing {}",
            scripts_dir.display()
        );
        return;
    }
    let mut checked = 0usize;
    for ent in std::fs::read_dir(&scripts_dir).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) != Some("py") {
            continue;
        }
        let fname = p.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = std::fs::read(&p).unwrap();
        let run1 = extract_python_file(&fname, &bytes);
        let run2 = extract_python_file(&fname, &bytes);
        assert_eq!(
            run1.parse_status,
            ParseStatus::Ok,
            "v1.3.3 script {fname} had parse errors"
        );
        assert!(!run1.symbols.is_empty(), "{fname} should yield symbols");
        assert_eq!(run1, run2, "{fname} extraction must be deterministic");
        checked += 1;
    }
    assert!(checked >= 4);
}

#[test]
fn vg_2a1_01_differential_symbol_parity_v133_scripts_against_graphify() {
    let scripts_dir = repo_root()
        .parent()
        .unwrap()
        .join("jev-suite-installer/scripts");
    if !scripts_dir.is_dir() {
        if require_external_fixtures() {
            panic!(
                "JEV_REQUIRE_EXTERNAL_FIXTURES=1 but missing {}",
                scripts_dir.display()
            );
        }
        eprintln!(
            "SKIPPED_EXTERNAL_FIXTURE: missing {}",
            scripts_dir.display()
        );
        return;
    }

    let graph: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            repo_root().join("tests/golden_fixtures/historical_reference_v1/jev_suite_v133_scripts.graph.json"),
        )
        .unwrap(),
    )
    .unwrap();

    let mut extracted = BTreeMap::new();
    for ent in std::fs::read_dir(&scripts_dir).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) != Some("py") {
            continue;
        }
        let fname = p.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = std::fs::read(&p).unwrap();
        extracted.insert(fname.clone(), extract_python_file(&fname, &bytes));
    }

    let mut expected_count = 0usize;
    let mut matched = 0usize;
    for node in graph["nodes"].as_array().unwrap() {
        let sfile = node
            .get("source_file")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !sfile.ends_with(".py") {
            continue;
        }
        if node.get("_callable").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        expected_count += 1;
        let loc_line: u32 = node["source_location"]
            .as_str()
            .unwrap()
            .trim_start_matches('L')
            .parse()
            .unwrap();
        let label = node["label"].as_str().unwrap();
        let clean_name = label.trim_start_matches('.').trim_end_matches("()");
        let ext = &extracted[sfile];
        if ext
            .symbols
            .iter()
            .any(|s| s.name == clean_name && s.def_line == loc_line)
        {
            matched += 1;
        } else {
            panic!("missed Graphify v1.3.3 callable node {sfile}:{clean_name}@L{loc_line}");
        }
    }
    assert_eq!(expected_count, 248);
    assert_eq!(matched, expected_count);
}

#[test]
fn p0_ast_01_r1_whitespace_only_literals_and_formatting_policy() {
    let fp = |src: &[u8]| -> String {
        extract_python_file("lit.py", src).symbols[0]
            .fingerprint
            .as_ref()
            .unwrap()
            .as_storage_string()
    };

    // 1. Plain string whitespace-only delimiter
    assert_ne!(
        fp(b"def delimiter():\n    return \" \"\n"),
        fp(b"def delimiter():\n    return \"  \"\n")
    );
    // 2. Bytes literal whitespace-only
    assert_ne!(
        fp(b"def delimiter():\n    return b\" \"\n"),
        fp(b"def delimiter():\n    return b\"  \"\n")
    );
    // 3. Raw string whitespace-only
    assert_ne!(
        fp(b"def delimiter():\n    return r\" \"\n"),
        fp(b"def delimiter():\n    return r\"  \"\n")
    );
    // 4. Multiline string whitespace-only
    assert_ne!(
        fp(b"def delimiter():\n    return \"\"\" \n \"\"\"\n"),
        fp(b"def delimiter():\n    return \"\"\"  \n  \"\"\"\n")
    );
    assert_ne!(
        fp(b"def delimiter():\n    return \"\"\"\n\"\"\"\n"),
        fp(b"def delimiter():\n    return \"\"\"\n\n\"\"\"\n")
    );
    // 5. F-string literal fragments vs formatting inside interpolation
    assert_ne!(
        fp(b"def fmt(x):\n    return f\" {x} \"\n"),
        fp(b"def fmt(x):\n    return f\"  {x}  \"\n")
    );
    assert_eq!(
        fp(b"def fmt(x):\n    return f\" { x } \"\n"),
        fp(b"def fmt(x):\n    return f\" {x} \"\n")
    );
    // 6. Strings with escape sequences / escape interpolations
    assert_ne!(
        fp(b"def esc():\n    return \" \\n \"\n"),
        fp(b"def esc():\n    return \"  \\n  \"\n")
    );
    assert_ne!(
        fp(b"def esc():\n    return \"abc\\ndef\"\n"),
        fp(b"def esc():\n    return \"xyz\\ndef\"\n")
    );
    assert_ne!(
        fp(b"def fesc():\n    return f\"{{a}} \"\n"),
        fp(b"def fesc():\n    return f\"{{a}}  \"\n")
    );
    // 7. F-string format_specifier whitespace vs nested expression formatting
    assert_ne!(
        fp(b"def spec(x):\n    return f\"{x: }\"\n"),
        fp(b"def spec(x):\n    return f\"{x:  }\"\n")
    );
    assert_ne!(
        fp(b"def spec(x):\n    return f\"{x:02d}\"\n"),
        fp(b"def spec(x):\n    return f\"{x:04d}\"\n")
    );
    assert_eq!(
        fp(b"def spec(x, width):\n    return f\"{x: >{ width }}\"\n"),
        fp(b"def spec(x, width):\n    return f\"{x: >{width}}\"\n")
    );
    // 8. line_continuation formatting remains invariant
    assert_eq!(
        fp(b"def add(x):\n    return x + 1\n"),
        fp(b"def add(x):\n    return x + \\\n        1\n")
    );
    // 9. Canonical sig_hash parity for whitespace-only Literal[...] annotations
    let sig_a = br#"
from typing import overload, Literal

@overload
def f(x: Literal[" "]) -> int: ...
@overload
def f(x: Literal["  "]) -> int: ...
@overload
def f(x: Literal[" \n "]) -> int: ...
@overload
def f(x: Literal["  \n  "]) -> int: ...
@overload
def f(x: Literal[b" "]) -> int: ...
@overload
def f(x: Literal[b"  "]) -> int: ...
"#;
    let ext_sig = extract_python_file("sig.py", sig_a);
    let hashes: BTreeSet<String> = ext_sig
        .symbols
        .iter()
        .map(|s| s.key.sig_hash.clone().unwrap())
        .collect();
    assert_eq!(
        hashes.len(),
        6,
        "all 6 whitespace-only Literal[...] overloads must produce distinct sig_hashes"
    );
}
