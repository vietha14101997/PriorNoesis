use jev_graph::python::{
    extract_python_file, verify_python_symbol_ast_v2, BindingKind, ParseStatus, PythonAstResolver,
    ScopeKind,
};
use jev_symbol::{AnchorState, ResolveError, SymbolKey, SymbolResolver};
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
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
        vec!["JsonHandler", "JsonHandler.process", "create_handler", "validate_token"]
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
    let handler_bind = h_ext.resolve_local_name(val_scope.id, "handler").unwrap();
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
    let a = std::fs::read(root.join("tests/golden_fixtures/mutations/py_indent_shift_a.py")).unwrap();
    let b = std::fs::read(root.join("tests/golden_fixtures/mutations/py_indent_shift_b.py")).unwrap();

    let ext_a = extract_python_file("py_indent_shift.py", &a);
    let ext_b = extract_python_file("py_indent_shift.py", &b);
    let fp_a = ext_a.symbols[0].fingerprint.as_ref().unwrap().as_storage_string();
    let fp_b = ext_b.symbols[0].fingerprint.as_ref().unwrap().as_storage_string();

    assert!(fp_a.starts_with("ast-v2:python:1:1:"));
    assert_ne!(fp_a, fp_b, "indentation shift alters control flow and MUST change ast-v2");
}

#[test]
fn mutation_py_return_type_swap_changes_ast_v2_and_resolution_fp() {
    let root = repo_root();
    let a = std::fs::read(root.join("tests/golden_fixtures/mutations/py_return_type_swap_a.py")).unwrap();
    let b = std::fs::read(root.join("tests/golden_fixtures/mutations/py_return_type_swap_b.py")).unwrap();

    let ext_a = extract_python_file("ret.py", &a);
    let ext_b = extract_python_file("ret.py", &b);

    assert_ne!(ext_a.symbols[0].fingerprint, ext_b.symbols[0].fingerprint);
    assert_ne!(ext_a.symbols[0].resolution_fp, ext_b.symbols[0].resolution_fp);
}

#[test]
fn mutation_syntax_error_mid_edit_is_verification_unavailable() {
    let root = repo_root();
    let broken =
        std::fs::read(root.join("tests/golden_fixtures/mutations/syntax_error_mid_edit.py")).unwrap();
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

    // True Python LEGB: inside Outer.Inner.method, `GLOBAL_VAL` resolves to module scope,
    // while `CLASS_ATTR` inside enclosing `Outer` class scope is NOT visible lexically!
    let method_scope = ext
        .scopes
        .iter()
        .find(|sc| sc.kind == ScopeKind::Function && sc.name == "method")
        .unwrap();
    assert!(ext.resolve_local_name(method_scope.id, "x").is_some());
    assert!(ext.resolve_local_name(method_scope.id, "GLOBAL_VAL").is_some());
    assert!(ext.resolve_local_name(method_scope.id, "CLASS_ATTR").is_none());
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

    // Verify LEGB skips Class scope when outer function defines `outer_var` and class defines `class_var`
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
    assert!(legb_ext.resolve_local_name(inner_m_scope.id, "outer_var").is_some());
    assert!(legb_ext.resolve_local_name(inner_m_scope.id, "class_var").is_none());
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
    let fp = ext.symbols[0].fingerprint.as_ref().unwrap().as_storage_string();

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
fn real_world_v133_python_scripts_parse_cleanly_and_deterministically() {
    let scripts_dir = repo_root()
        .parent()
        .unwrap()
        .join("jev-suite-installer/scripts");
    if !scripts_dir.is_dir() {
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
