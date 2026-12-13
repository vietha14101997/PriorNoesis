use crate::partition_driver::{count_extraction_rows, count_extraction_sites, reserve_extraction_rows};
use crate::ast_v2::{
    assign_sig_hashes_admitted, compute_go_ast_v2_reusing, is_allowlisted_go_directive, GoAstContext,
    SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use crate::FileCapability;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tree_sitter::{Node, Parser, Tree};

static GO_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static GO_FILE_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoParseStats {
    pub parser_inits: u64,
    pub file_parse_calls: u64,
}

pub fn reset_go_parse_stats() {
    GO_PARSER_INITS.store(0, Ordering::SeqCst);
    GO_FILE_PARSE_CALLS.store(0, Ordering::SeqCst);
}

pub fn go_parse_stats() -> GoParseStats {
    GoParseStats {
        parser_inits: GO_PARSER_INITS.load(Ordering::SeqCst),
        file_parse_calls: GO_FILE_PARSE_CALLS.load(Ordering::SeqCst),
    }
}

pub fn new_go_parser() -> Option<Parser> {
    GO_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
    let mut parser = Parser::new();
    let lang_obj = tree_sitter_go::LANGUAGE.into();
    parser.set_language(&lang_obj).ok()?;
    Some(parser)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl GoParseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

/// Go exported identifier classification per Go Language Specification (Unicode category `Lu`).
///
/// Rust's `char::is_uppercase()` follows Unicode `Uppercase`, which includes 120 `Other_Uppercase`
/// characters (`Nl` Roman numerals `U+2160..=U+216F` and `So` circled/squared Latin letters
/// `U+24B6..=U+24CF`, `U+1F130..=U+1F189`) that are NOT in Unicode category `Lu`.
/// Titlecase (`Lt`) characters like `ǅ` (`U+01C5`) have `is_uppercase() == false` and are
/// likewise excluded from `Lu`.
pub fn is_go_exported(name: &str) -> bool {
    let Some(ch) = name.chars().next() else {
        return false;
    };
    if ch.is_ascii() {
        return ch.is_ascii_uppercase();
    }
    if !ch.is_uppercase() {
        return false;
    }
    !matches!(
        ch as u32,
        0x2160..=0x216F | 0x24B6..=0x24CF | 0x1F130..=0x1F189
    )
}

pub fn normalize_go_rel_path(rel_path: &str) -> String {
    let norm = rel_path.trim().replace('\\', "/");
    norm.strip_prefix("./").unwrap_or(&norm).to_string()
}

pub fn go_dir_of(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GoFileBuildMeta {
    pub is_test_file: bool,
    pub is_external_test_pkg: bool,
    pub build_constraints: Vec<String>,
    pub filename_tags: Vec<String>,
    pub has_build_constraint: bool,
}

const KNOWN_GOOS: &[&str] = &[
    "aix", "android", "darwin", "dragonfly", "freebsd", "illumos", "ios", "js", "linux", "netbsd",
    "openbsd", "plan9", "solaris", "wasip1", "windows",
];

const KNOWN_GOARCH: &[&str] = &[
    "386", "amd64", "arm", "arm64", "loong64", "mips", "mips64", "mips64le", "mipsle", "ppc64",
    "ppc64le", "riscv64", "s390x", "wasm",
];

fn extract_filename_tags(rel_path: &str) -> (bool, Vec<String>) {
    let fname = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let stem = fname.strip_suffix(".go").unwrap_or(fname);
    let is_test_file = stem.ends_with("_test");
    let base = stem.strip_suffix("_test").unwrap_or(stem);
    let mut tags = Vec::new();
    let parts: Vec<&str> = base.split('_').collect();
    if parts.len() >= 2 {
        let last = parts[parts.len() - 1];
        if parts.len() >= 3 {
            let prev = parts[parts.len() - 2];
            if KNOWN_GOOS.contains(&prev) && KNOWN_GOARCH.contains(&last) {
                tags.push(format!("os:{prev}"));
                tags.push(format!("arch:{last}"));
                return (is_test_file, tags);
            }
        }
        if KNOWN_GOOS.contains(&last) || last == "unix" {
            tags.push(format!("os:{last}"));
        } else if KNOWN_GOARCH.contains(&last) {
            tags.push(format!("arch:{last}"));
        }
    }
    (is_test_file, tags)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoImportSpec {
    pub path: String,
    pub alias: Option<String>,
    pub is_dot: bool,
    pub is_blank: bool,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoSymbol {
    pub key: SymbolKey,
    pub name: String,
    pub container: Option<String>,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub header_start_byte: usize,
    pub decl_start_byte: usize,
    pub decl_end_byte: usize,
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
    pub docstring: Option<String>,
    pub exported: bool,
    pub receiver_base_type: Option<String>,
    pub receiver_is_pointer: bool,
    pub return_type: Option<String>,
    pub has_build_constraint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoStructFieldType {
    pub struct_name: String,
    pub field_name: String,
    pub type_expr: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoEmbedEdgeSpec {
    pub owner_name: String,
    pub owner_kind: String,
    pub embedded_type_expr: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoExplicitIfaceAssertion {
    pub iface_expr: String,
    pub impl_expr: String,
    pub impl_from_new_builtin: bool,
    pub impl_type_refs: Vec<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoTypeRefSite {
    pub enclosing_symbol: Option<String>,
    pub type_expr: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoBodyEvent {
    ScopeEnter,
    ScopeExit,
    LocalBind {
        name: String,
        explicit_type: Option<String>,
        inferred_type: Option<String>,
        is_func_literal: bool,
    },
    LocalTypeBind {
        name: String,
    },
    CallSite {
        callee_expr: String,
        line: u32,
    },
    ValueRef {
        ident_expr: String,
        line: u32,
    },
    TypeRef {
        type_expr: String,
        line: u32,
    },
    BuiltinArgTypeBranchBegin {
        builtin: String,
    },
    BuiltinArgExprBranchBegin,
    BuiltinArgBranchEnd,
    CallTypeArgsTypeBranchBegin {
        callee_expr: String,
    },
    CallTypeArgsExprBranchBegin,
    CallTypeArgsBranchEnd,
    DirectReturnMethodCall {
        callee_fn_expr: String,
        method_name: String,
        raw_target: String,
        line: u32,
    },
    BranchExpansionBoundHit {
        raw_target: String,
        line: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoFunctionBodyEvents {
    pub enclosing_key: String,
    pub receiver_var: Option<String>,
    pub receiver_base_type: Option<String>,
    pub params: Vec<(String, String)>,
    pub type_params: Vec<String>,
    pub events: Vec<GoBodyEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoFileExtraction {
    pub rel_path: String,
    pub package_name: String,
    pub package_line_span: Option<(u32, u32)>,
    pub module_name: String,
    pub build_meta: GoFileBuildMeta,
    pub parse_status: GoParseStatus,
    pub parse_error_count: u32,
    pub imports: Vec<GoImportSpec>,
    pub symbols: Vec<GoSymbol>,
    pub embeds: Vec<GoEmbedEdgeSpec>,
    pub struct_fields: Vec<GoStructFieldType>,
    pub interface_assertions: Vec<GoExplicitIfaceAssertion>,
    pub type_refs: Vec<GoTypeRefSite>,
    pub body_events: Vec<GoFunctionBodyEvents>,
    pub decl_type_params: BTreeMap<String, Vec<String>>,
    pub capability: FileCapability,
}

fn make_symbol_key(rel_path: &str, container: Option<&str>, name: &str, kind: &str) -> SymbolKey {
    SymbolKey {
        rel_path: rel_path.to_string(),
        container: container.map(ToString::to_string),
        name: name.to_string(),
        kind: kind.to_string(),
        sig_hash: None,
    }
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn clean_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn unquote_go_str(raw: &str) -> String {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner.to_string()
    } else if let Some(inner) = t.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        inner.to_string()
    } else {
        t.to_string()
    }
}

fn strip_receiver_base_type(type_node: Node<'_>, source: &[u8]) -> (Option<String>, bool) {
    let mut cur = type_node;
    let mut is_ptr = false;
    loop {
        match cur.kind() {
            "pointer_type" => {
                is_ptr = true;
                if let Some(inner) = cur.named_child(0) {
                    cur = inner;
                } else {
                    break;
                }
            }
            "parenthesized_type" => {
                if let Some(inner) = cur.named_child(0) {
                    cur = inner;
                } else {
                    break;
                }
            }
            "generic_type" => {
                if let Some(t) = cur.child_by_field_name("type") {
                    cur = t;
                } else if let Some(inner) = cur.named_child(0) {
                    cur = inner;
                } else {
                    break;
                }
            }
            "type_identifier" | "identifier" => {
                let name = node_text(cur, source).trim().to_string();
                return (if name.is_empty() { None } else { Some(name) }, is_ptr);
            }
            _ => {
                let raw = clean_ws(node_text(cur, source));
                let stripped = raw
                    .trim_start_matches('*')
                    .split('[')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                return (
                    if stripped.is_empty() {
                        None
                    } else {
                        Some(stripped)
                    },
                    is_ptr,
                );
            }
        }
    }
    (None, is_ptr)
}

fn extract_type_expr_clean(node: Node<'_>, source: &[u8]) -> String {
    clean_ws(node_text(node, source))
}

/// Strip `*`, `[]`, and generic `[...]` from a Go type expression to extract the base named type
/// (possibly `pkg.Type` or `Type`), or `None` for anonymous composite types.
#[allow(dead_code)]
pub(crate) fn extract_named_type_ref(raw_type: &str) -> Option<String> {
    let s = extract_named_type_ref_allow_predeclared(raw_type)?;
    if is_go_builtin_type_name(&s) {
        return None;
    }
    Some(s)
}

/// Strip `*`, `[]`, and generic `[...]` from a Go type expression to extract the base named type
/// (possibly `pkg.Type` or `Type`), retaining predeclared spellings so semantic resolution can
/// check for user-declared shadowing before falling back to Go universe types.
pub(crate) fn extract_named_type_ref_allow_predeclared(raw_type: &str) -> Option<String> {
    borrowed_named_type_ref_allow_predeclared(raw_type).map(str::to_owned)
}

pub(crate) fn borrowed_named_type_ref_allow_predeclared(raw_type: &str) -> Option<&str> {
    let mut s = raw_type.trim();
    loop {
        if let Some(rest) = s.strip_prefix('*') {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix("[]") {
            s = rest.trim();
        } else {
            break;
        }
    }
    let s = s.split('[').next().unwrap_or(s).trim();
    if s.is_empty() || s.contains(' ') || s.contains('{') || s.contains('(') {
        return None;
    }
    Some(s)
}

pub(crate) fn is_go_builtin_type_name(s: &str) -> bool {
    matches!(
        s,
        "string"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "byte"
            | "rune"
            | "float32"
            | "float64"
            | "complex64"
            | "complex128"
            | "bool"
            | "error"
            | "any"
            | "comparable"
    )
}

fn extract_all_named_type_refs_inner(
    node: Node<'_>,
    source: &[u8],
    keep_predeclared: bool,
) -> Vec<String> {
    fn walk(n: Node<'_>, source: &[u8], keep_predeclared: bool, out: &mut Vec<String>) {
        match n.kind() {
            "qualified_type" => {
                let q = clean_ws(node_text(n, source));
                if !q.is_empty() {
                    out.push(q);
                }
            }
            "type_identifier" => {
                let name = node_text(n, source).trim();
                if !name.is_empty() && (keep_predeclared || !is_go_builtin_type_name(name)) {
                    out.push(name.to_string());
                }
            }
            "parameter_declaration" | "variadic_parameter_declaration" => {
                if let Some(t) = n.child_by_field_name("type") {
                    walk(t, source, keep_predeclared, out);
                }
            }
            "array_type" => {
                if let Some(el) = n.child_by_field_name("element") {
                    walk(el, source, keep_predeclared, out);
                }
            }
            "generic_type" => {
                if let Some(t) = n.child_by_field_name("type") {
                    walk(t, source, keep_predeclared, out);
                }
                if let Some(ta) = n.child_by_field_name("type_arguments") {
                    walk(ta, source, keep_predeclared, out);
                }
            }
            "struct_type" | "interface_type" => {
                // Inline anonymous composite bodies are not named type references
            }
            _ => {
                let mut c = n.walk();
                for ch in n.named_children(&mut c) {
                    walk(ch, source, keep_predeclared, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(node, source, keep_predeclared, &mut out);
    out
}

/// Bounded syntactic extraction of all written named types (`Type` or `pkg.Type`) inside
/// composite and generic type expressions (`[]*T`, `map[K]V`, `chan T`, `func(A) B`, `Box[Item]`).
#[allow(dead_code)]
pub(crate) fn extract_all_named_type_refs_from_node(node: Node<'_>, source: &[u8]) -> Vec<String> {
    extract_all_named_type_refs_inner(node, source, false)
}

pub(crate) fn extract_all_named_type_refs_keeping_predeclared(
    node: Node<'_>,
    source: &[u8],
) -> Vec<String> {
    extract_all_named_type_refs_inner(node, source, true)
}

fn collect_type_param_names(tpl: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut c = tpl.walk();
    for ch in tpl.named_children(&mut c) {
        if matches!(ch.kind(), "type_parameter_declaration" | "parameter_declaration") {
            let mut nc = ch.walk();
            for nm in ch.children_by_field_name("name", &mut nc) {
                let s = node_text(nm, source).trim();
                if !s.is_empty() && s != "_" {
                    out.push(s.to_string());
                }
            }
        } else if ch.kind() == "type_elem" {
            // In `func (b *Box[T, U]) ...`, tree-sitter-go wraps each receiver type argument in `type_elem`.
            // Extract ONLY genuine bare binder identifiers, never qualified/composite/negated terms.
            if ch.named_child_count() == 1 {
                if let Some(inner) = ch.named_child(0) {
                    if matches!(inner.kind(), "type_identifier" | "identifier") {
                        let s = node_text(inner, source).trim();
                        if !s.is_empty() && s != "_" {
                            out.push(s.to_string());
                        }
                    }
                }
            }
        } else if ch.kind() == "type_identifier" || ch.kind() == "identifier" {
            let s = node_text(ch, source).trim();
            if !s.is_empty() && s != "_" {
                out.push(s.to_string());
            }
        }
    }
    out
}

fn collect_attached_go_directives(parent: Node<'_>, target: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut siblings = Vec::new();
    let mut c = parent.walk();
    for ch in parent.children(&mut c) {
        if ch.id() == target.id() {
            break;
        }
        siblings.push(ch);
    }
    let mut dirs = Vec::new();
    let mut next_start_row = target.start_position().row;
    for ch in siblings.into_iter().rev() {
        if ch.kind() == "comment" {
            if ch.end_position().row + 1 < next_start_row {
                break;
            }
            next_start_row = ch.start_position().row;
            if let Ok(txt) = std::str::from_utf8(&source[ch.start_byte()..ch.end_byte()]) {
                if let Some(d) = is_allowlisted_go_directive(txt) {
                    dirs.push(d);
                }
            }
        } else if ch.is_extra() {
            continue;
        } else {
            break;
        }
    }
    dirs.reverse();
    dirs
}

fn infer_rhs_expr_type(node: Node<'_>, source: &[u8]) -> (Option<String>, bool) {
    match node.kind() {
        "func_literal" => (None, true),
        "composite_literal" => {
            if let Some(tn) = node.child_by_field_name("type") {
                return (Some(extract_type_expr_clean(tn, source)), false);
            }
            (None, false)
        }
        "unary_expression" => {
            if let Some(op) = node.child_by_field_name("operator") {
                if node_text(op, source) == "&" {
                    if let Some(operand) = node.child_by_field_name("operand") {
                        return infer_rhs_expr_type(operand, source);
                    }
                }
            }
            (None, false)
        }
        "call_expression" => {
            if let Some(fn_node) = node.child_by_field_name("function") {
                let callee = clean_ws(node_text(fn_node, source));
                if let Some(inner) = callee.strip_prefix("new(").and_then(|s| s.strip_suffix(')')) {
                    return (Some(inner.trim().to_string()), false);
                }
                return (Some(format!("__call_ret__:{callee}")), false);
            }
            (None, false)
        }
        "parenthesized_expression" => {
            if let Some(inner) = node.named_child(0) {
                return infer_rhs_expr_type(inner, source);
            }
            (None, false)
        }
        _ => (None, false),
    }
}

fn collect_params(param_list: Node<'_>, source: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut c = param_list.walk();
    for ch in param_list.named_children(&mut c) {
        if matches!(
            ch.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        ) {
            let Some(t_node) = ch.child_by_field_name("type") else {
                continue;
            };
            let t_str = extract_type_expr_clean(t_node, source);
            let mut pc = ch.walk();
            for name_node in ch.children_by_field_name("name", &mut pc) {
                let pname = node_text(name_node, source).trim();
                if !pname.is_empty() && pname != "_" {
                    out.push((pname.to_string(), t_str.clone()));
                }
            }
        }
    }
    out
}

const MAX_BRANCH_EXPANSION_DEPTH: usize = 4;

fn is_unambiguous_go_composite_type_node(kind: &str) -> bool {
    matches!(
        kind,
        "map_type"
            | "slice_type"
            | "channel_type"
            | "array_type"
            | "function_type"
            | "negated_type"
    )
}

fn is_go_type_node_kind(kind: &str) -> bool {
    is_unambiguous_go_composite_type_node(kind)
        || matches!(
            kind,
            "pointer_type"
                | "generic_type"
                | "qualified_type"
                | "type_identifier"
                | "parenthesized_type"
        )
}

fn is_type_shaped_special_arg(node: Node<'_>, source: &[u8]) -> bool {
    match node.kind() {
        "type_identifier" | "qualified_type" | "pointer_type" | "generic_type"
        | "parenthesized_type" | "identifier" | "index_expression" | "index_list_expression" => {
            true
        }
        "selector_expression" => node
            .child_by_field_name("operand")
            .is_some_and(|op| op.kind() == "identifier"),
        "unary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|op| node_text(op, source).trim() == "*")
                && node
                    .child_by_field_name("operand")
                    .is_some_and(|op| is_type_shaped_special_arg(op, source))
        }
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|inner| is_type_shaped_special_arg(inner, source)),
        _ => false,
    }
}

fn is_unambiguous_call_type_args(ta: Node<'_>) -> bool {
    if ta.named_child_count() > 1 {
        return true;
    }
    let Some(te) = ta.named_child(0) else {
        return true;
    };
    if te.kind() != "type_elem" || te.named_child_count() > 1 {
        return true;
    }
    let Some(inner) = te.named_child(0) else {
        return true;
    };
    !matches!(
        inner.kind(),
        "type_identifier" | "qualified_type" | "pointer_type" | "generic_type" | "parenthesized_type"
    )
}

fn walk_go_type_in_expr(
    node: Node<'_>,
    source: &[u8],
    events: &mut Vec<GoBodyEvent>,
    branch_depth: usize,
) {
    match node.kind() {
        "qualified_type" => {
            let q = clean_ws(node_text(node, source));
            if !q.is_empty() {
                events.push(GoBodyEvent::TypeRef {
                    type_expr: q,
                    line: (node.start_position().row + 1) as u32,
                });
            }
        }
        "type_identifier" => {
            let name = node_text(node, source).trim();
            if !name.is_empty() && name != "_" {
                events.push(GoBodyEvent::TypeRef {
                    type_expr: name.to_string(),
                    line: (node.start_position().row + 1) as u32,
                });
            }
        }
        "array_type" => {
            if let Some(len_n) = node.child_by_field_name("length") {
                walk_go_expr_inner(len_n, source, events, branch_depth);
            }
            if let Some(el) = node.child_by_field_name("element") {
                walk_go_type_in_expr(el, source, events, branch_depth);
            }
        }
        "map_type" => {
            if let Some(k) = node.child_by_field_name("key") {
                walk_go_type_in_expr(k, source, events, branch_depth);
            }
            if let Some(v) = node.child_by_field_name("value") {
                walk_go_type_in_expr(v, source, events, branch_depth);
            }
        }
        "slice_type" => {
            if let Some(el) = node.child_by_field_name("element") {
                walk_go_type_in_expr(el, source, events, branch_depth);
            }
        }
        "channel_type" => {
            if let Some(v) = node.child_by_field_name("value") {
                walk_go_type_in_expr(v, source, events, branch_depth);
            }
        }
        "generic_type" => {
            if let Some(t) = node.child_by_field_name("type") {
                walk_go_type_in_expr(t, source, events, branch_depth);
            }
            if let Some(ta) = node.child_by_field_name("type_arguments") {
                walk_go_type_in_expr(ta, source, events, branch_depth);
            }
        }
        "function_type" => {
            if let Some(plist) = node.child_by_field_name("parameters") {
                walk_go_type_in_expr(plist, source, events, branch_depth);
            }
            if let Some(res) = node.child_by_field_name("result") {
                walk_go_type_in_expr(res, source, events, branch_depth);
            }
        }
        "parameter_declaration" | "variadic_parameter_declaration" | "type_parameter_declaration" => {
            if let Some(t) = node.child_by_field_name("type") {
                walk_go_type_in_expr(t, source, events, branch_depth);
            }
        }
        "struct_type" | "interface_type" => {
            // Inline anonymous composite bodies are not named type references
        }
        _ => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                walk_go_type_in_expr(ch, source, events, branch_depth);
            }
        }
    }
}

fn walk_go_type_arg_expr(
    node: Node<'_>,
    source: &[u8],
    events: &mut Vec<GoBodyEvent>,
    branch_depth: usize,
) {
    if is_go_type_node_kind(node.kind()) {
        walk_go_type_in_expr(node, source, events, branch_depth);
        return;
    }
    match node.kind() {
        "identifier" => {
            let name = node_text(node, source).trim();
            if !name.is_empty() && name != "_" {
                events.push(GoBodyEvent::TypeRef {
                    type_expr: name.to_string(),
                    line: (node.start_position().row + 1) as u32,
                });
            }
        }
        "selector_expression" => {
            if node
                .child_by_field_name("operand")
                .is_some_and(|op| op.kind() == "identifier")
            {
                let q = clean_ws(node_text(node, source));
                if !q.is_empty() {
                    events.push(GoBodyEvent::TypeRef {
                        type_expr: q,
                        line: (node.start_position().row + 1) as u32,
                    });
                }
            } else {
                walk_go_expr_inner(node, source, events, branch_depth);
            }
        }
        "unary_expression" => {
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| node_text(op, source).trim() == "*")
            {
                if let Some(opnd) = node.child_by_field_name("operand") {
                    walk_go_type_arg_expr(opnd, source, events, branch_depth);
                    return;
                }
            }
            walk_go_expr_inner(node, source, events, branch_depth);
        }
        "parenthesized_expression" => {
            if let Some(inner) = node.named_child(0) {
                walk_go_type_arg_expr(inner, source, events, branch_depth);
            }
        }
        "index_expression" => {
            if let Some(opnd) = node.child_by_field_name("operand") {
                walk_go_type_arg_expr(opnd, source, events, branch_depth);
            }
            if let Some(idx) = node.child_by_field_name("index") {
                walk_go_type_arg_expr(idx, source, events, branch_depth);
            }
        }
        "index_list_expression" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                walk_go_type_arg_expr(ch, source, events, branch_depth);
            }
        }
        _ => {
            walk_go_expr_inner(node, source, events, branch_depth);
        }
    }
}

fn walk_go_expr_in_special_arg(
    node: Node<'_>,
    source: &[u8],
    events: &mut Vec<GoBodyEvent>,
    branch_depth: usize,
) {
    match node.kind() {
        "type_identifier" => {
            let name = node_text(node, source).trim();
            if !name.is_empty() && name != "_" {
                events.push(GoBodyEvent::ValueRef {
                    ident_expr: name.to_string(),
                    line: (node.start_position().row + 1) as u32,
                });
            }
        }
        "qualified_type" => {
            let expr = clean_ws(node_text(node, source));
            if !expr.is_empty() {
                events.push(GoBodyEvent::ValueRef {
                    ident_expr: expr,
                    line: (node.start_position().row + 1) as u32,
                });
            }
        }
        "pointer_type" | "parenthesized_type" | "type_elem" | "type_arguments" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                walk_go_expr_in_special_arg(ch, source, events, branch_depth);
            }
        }
        "generic_type" => {
            if let Some(t) = node.child_by_field_name("type") {
                walk_go_expr_in_special_arg(t, source, events, branch_depth);
            }
            if let Some(ta) = node.child_by_field_name("type_arguments") {
                walk_go_expr_in_special_arg(ta, source, events, branch_depth);
            }
        }
        "array_type" => {
            if let Some(len_n) = node.child_by_field_name("length") {
                walk_go_expr_inner(len_n, source, events, branch_depth);
            }
        }
        _ => {
            walk_go_expr_inner(node, source, events, branch_depth);
        }
    }
}

#[allow(dead_code)]
fn walk_go_expr(node: Node<'_>, source: &[u8], events: &mut Vec<GoBodyEvent>) {
    walk_go_expr_inner(node, source, events, 0);
}

fn walk_go_expr_inner(
    node: Node<'_>,
    source: &[u8],
    events: &mut Vec<GoBodyEvent>,
    branch_depth: usize,
) {
    match node.kind() {
        "func_literal" => {
            events.push(GoBodyEvent::ScopeEnter);
            if let Some(plist) = node.child_by_field_name("parameters") {
                walk_go_type_in_expr(plist, source, events, branch_depth);
                for (pname, ptype) in collect_params(plist, source) {
                    events.push(GoBodyEvent::LocalBind {
                        name: pname,
                        explicit_type: Some(ptype),
                        inferred_type: None,
                        is_func_literal: false,
                    });
                }
            }
            if let Some(res) = node.child_by_field_name("result") {
                walk_go_type_in_expr(res, source, events, branch_depth);
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_go_block_inner(body, source, events, branch_depth);
            }
            events.push(GoBodyEvent::ScopeExit);
        }
        "call_expression" => {
            let mut is_make_or_new = false;
            let mut builtin_name = String::new();
            let mut callee_for_type_args = String::new();
            if let Some(fn_node) = node.child_by_field_name("function") {
                let mut handled_direct_ret_call = false;
                if fn_node.kind() == "selector_expression" {
                    if let (Some(op), Some(field)) = (
                        fn_node.child_by_field_name("operand"),
                        fn_node.child_by_field_name("field"),
                    ) {
                        if op.kind() == "call_expression" {
                            if let Some(inner_fn) = op.child_by_field_name("function") {
                                let inner_eligible = inner_fn.kind() == "identifier"
                                    || (inner_fn.kind() == "selector_expression"
                                        && inner_fn
                                            .child_by_field_name("operand")
                                            .is_some_and(|iop| iop.kind() == "identifier"));
                                if inner_eligible {
                                    let callee_fn_expr = clean_ws(node_text(inner_fn, source));
                                    let method_name = node_text(field, source).trim().to_string();
                                    if !callee_fn_expr.is_empty() && !method_name.is_empty() {
                                        handled_direct_ret_call = true;
                                        walk_go_expr_inner(op, source, events, branch_depth);
                                        events.push(GoBodyEvent::DirectReturnMethodCall {
                                            raw_target: format!("{callee_fn_expr}().{method_name}"),
                                            callee_fn_expr,
                                            method_name,
                                            line: (field.start_position().row + 1) as u32,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                if !handled_direct_ret_call {
                    let callee = clean_ws(node_text(fn_node, source));
                    if fn_node.kind() == "identifier"
                        && matches!(callee.as_str(), "make" | "new")
                        && node.child_by_field_name("type_arguments").is_none()
                    {
                        is_make_or_new = true;
                        builtin_name = callee.clone();
                    }
                    callee_for_type_args = callee.clone();
                    if !callee.is_empty() {
                        events.push(GoBodyEvent::CallSite {
                            callee_expr: callee,
                            line: (fn_node.start_position().row + 1) as u32,
                        });
                    }
                    if fn_node.kind() == "selector_expression" {
                        if let Some(op) = fn_node.child_by_field_name("operand") {
                            walk_go_expr_inner(op, source, events, branch_depth);
                        }
                    } else if fn_node.kind() == "func_literal" {
                        walk_go_expr_inner(fn_node, source, events, branch_depth);
                    }
                }
            }
            if let Some(ta) = node.child_by_field_name("type_arguments") {
                if is_unambiguous_call_type_args(ta) {
                    walk_go_type_in_expr(ta, source, events, branch_depth);
                } else if branch_depth < MAX_BRANCH_EXPANSION_DEPTH {
                    events.push(GoBodyEvent::CallTypeArgsTypeBranchBegin {
                        callee_expr: callee_for_type_args,
                    });
                    walk_go_type_in_expr(ta, source, events, branch_depth + 1);
                    events.push(GoBodyEvent::CallTypeArgsExprBranchBegin);
                    walk_go_expr_in_special_arg(ta, source, events, branch_depth + 1);
                    events.push(GoBodyEvent::CallTypeArgsBranchEnd);
                } else {
                    events.push(GoBodyEvent::BranchExpansionBoundHit {
                        raw_target: clean_ws(node_text(ta, source)),
                        line: (ta.start_position().row + 1) as u32,
                    });
                }
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                let mut ac = args.walk();
                for (arg_idx, arg) in args.named_children(&mut ac).enumerate() {
                    if is_make_or_new && arg_idx == 0 {
                        if is_unambiguous_go_composite_type_node(arg.kind()) {
                            walk_go_type_in_expr(arg, source, events, branch_depth);
                        } else if is_type_shaped_special_arg(arg, source) {
                            if branch_depth < MAX_BRANCH_EXPANSION_DEPTH {
                                events.push(GoBodyEvent::BuiltinArgTypeBranchBegin {
                                    builtin: builtin_name.clone(),
                                });
                                walk_go_type_arg_expr(arg, source, events, branch_depth + 1);
                                events.push(GoBodyEvent::BuiltinArgExprBranchBegin);
                                walk_go_expr_in_special_arg(arg, source, events, branch_depth + 1);
                                events.push(GoBodyEvent::BuiltinArgBranchEnd);
                            } else {
                                events.push(GoBodyEvent::BranchExpansionBoundHit {
                                    raw_target: clean_ws(node_text(arg, source)),
                                    line: (arg.start_position().row + 1) as u32,
                                });
                            }
                        } else {
                            walk_go_expr_inner(arg, source, events, branch_depth);
                        }
                    } else {
                        walk_go_expr_inner(arg, source, events, branch_depth);
                    }
                }
            }
        }
        "composite_literal" => {
            if let Some(tn) = node.child_by_field_name("type") {
                walk_go_type_in_expr(tn, source, events, branch_depth);
            }
            if let Some(body) = node.child_by_field_name("body") {
                let mut bc = body.walk();
                for ch in body.named_children(&mut bc) {
                    walk_go_expr_inner(ch, source, events, branch_depth);
                }
            }
        }
        "keyed_element" => {
            // Only value side is an expression reference; key may be a field name
            let mut kc = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut kc).collect();
            if let Some(last) = children.last() {
                walk_go_expr_inner(*last, source, events, branch_depth);
            }
        }
        "selector_expression" => {
            let expr = clean_ws(node_text(node, source));
            if !expr.is_empty() {
                events.push(GoBodyEvent::ValueRef {
                    ident_expr: expr,
                    line: (node.start_position().row + 1) as u32,
                });
            }
            if let Some(op) = node.child_by_field_name("operand") {
                walk_go_expr_inner(op, source, events, branch_depth);
            }
        }
        "identifier" => {
            let name = node_text(node, source).trim();
            if !name.is_empty() && name != "_" {
                events.push(GoBodyEvent::ValueRef {
                    ident_expr: name.to_string(),
                    line: (node.start_position().row + 1) as u32,
                });
            }
        }
        "type_assertion_expression" => {
            if let Some(tn) = node.child_by_field_name("type") {
                walk_go_type_in_expr(tn, source, events, branch_depth);
            }
            let mut tc = node.walk();
            for ch in node.named_children(&mut tc) {
                if Some(ch) != node.child_by_field_name("type") {
                    walk_go_expr_inner(ch, source, events, branch_depth);
                }
            }
        }
        "type_conversion_expression" => {
            if let Some(tn) = node.child_by_field_name("type") {
                if tn.kind() == "generic_type" {
                    let base_n = tn.child_by_field_name("type").unwrap_or(tn);
                    let callee = clean_ws(node_text(base_n, source));
                    if !callee.is_empty() {
                        events.push(GoBodyEvent::CallSite {
                            callee_expr: callee.clone(),
                            line: (base_n.start_position().row + 1) as u32,
                        });
                    }
                    if let Some(ta) = tn.child_by_field_name("type_arguments") {
                        if is_unambiguous_call_type_args(ta) {
                            walk_go_type_in_expr(ta, source, events, branch_depth);
                        } else if branch_depth < MAX_BRANCH_EXPANSION_DEPTH {
                            events.push(GoBodyEvent::CallTypeArgsTypeBranchBegin {
                                callee_expr: callee,
                            });
                            walk_go_type_in_expr(ta, source, events, branch_depth + 1);
                            events.push(GoBodyEvent::CallTypeArgsExprBranchBegin);
                            walk_go_expr_in_special_arg(ta, source, events, branch_depth + 1);
                            events.push(GoBodyEvent::CallTypeArgsBranchEnd);
                        } else {
                            events.push(GoBodyEvent::BranchExpansionBoundHit {
                                raw_target: clean_ws(node_text(ta, source)),
                                line: (ta.start_position().row + 1) as u32,
                            });
                        }
                    }
                } else {
                    walk_go_type_in_expr(tn, source, events, branch_depth);
                }
            }
            let mut tc = node.walk();
            for ch in node.named_children(&mut tc) {
                if Some(ch) != node.child_by_field_name("type") {
                    walk_go_expr_inner(ch, source, events, branch_depth);
                }
            }
        }
        "type_instantiation_expression" => {
            if let Some(tn) = node.child_by_field_name("type") {
                walk_go_expr_in_special_arg(tn, source, events, branch_depth);
            }
            let mut tc = node.walk();
            for ch in node.named_children(&mut tc) {
                if Some(ch) != node.child_by_field_name("type") {
                    walk_go_type_in_expr(ch, source, events, branch_depth);
                }
            }
        }
        "map_type"
        | "slice_type"
        | "channel_type"
        | "pointer_type"
        | "array_type"
        | "function_type"
        | "generic_type"
        | "qualified_type"
        | "type_identifier"
        | "parenthesized_type"
        | "negated_type" => {
            walk_go_type_in_expr(node, source, events, branch_depth);
        }
        _ => {
            let mut cc = node.walk();
            for ch in node.named_children(&mut cc) {
                walk_go_expr_inner(ch, source, events, branch_depth);
            }
        }
    }
}

#[allow(dead_code)]
fn walk_go_stmt(node: Node<'_>, source: &[u8], events: &mut Vec<GoBodyEvent>) {
    walk_go_stmt_inner(node, source, events, 0);
}

fn walk_go_stmt_inner(
    node: Node<'_>,
    source: &[u8],
    events: &mut Vec<GoBodyEvent>,
    branch_depth: usize,
) {
    match node.kind() {
        "block" => {
            events.push(GoBodyEvent::ScopeEnter);
            walk_go_block_inner(node, source, events, branch_depth);
            events.push(GoBodyEvent::ScopeExit);
        }
        "short_var_declaration" => {
            // Evaluate RHS BEFORE binding LHS so `x := x()` sees outer `x` on RHS!
            let mut rhs_inferred: Vec<(Option<String>, bool)> = Vec::new();
            if let Some(right) = node.child_by_field_name("right") {
                let mut rc = right.walk();
                for expr in right.named_children(&mut rc) {
                    walk_go_expr_inner(expr, source, events, branch_depth);
                    rhs_inferred.push(infer_rhs_expr_type(expr, source));
                }
            }
            if let Some(left) = node.child_by_field_name("left") {
                let mut lc = left.walk();
                for (idx, lhs) in left.named_children(&mut lc).enumerate() {
                    if lhs.kind() == "identifier" {
                        let name = node_text(lhs, source).trim();
                        if !name.is_empty() && name != "_" {
                            let (inf, is_fn) = rhs_inferred.get(idx).cloned().unwrap_or((None, false));
                            events.push(GoBodyEvent::LocalBind {
                                name: name.to_string(),
                                explicit_type: None,
                                inferred_type: inf,
                                is_func_literal: is_fn,
                            });
                        }
                    }
                }
            }
        }
        "var_declaration" => {
            let mut vc = node.walk();
            for ch in node.named_children(&mut vc) {
                if ch.kind() == "var_spec" {
                    if let Some(t_node) = ch.child_by_field_name("type") {
                        walk_go_type_in_expr(t_node, source, events, branch_depth);
                    }
                    let explicit_t = ch
                        .child_by_field_name("type")
                        .map(|t| extract_type_expr_clean(t, source));
                    let mut rhs_inferred: Vec<(Option<String>, bool)> = Vec::new();
                    if let Some(val) = ch.child_by_field_name("value") {
                        let mut rc = val.walk();
                        for expr in val.named_children(&mut rc) {
                            walk_go_expr_inner(expr, source, events, branch_depth);
                            rhs_inferred.push(infer_rhs_expr_type(expr, source));
                        }
                    }
                    let mut nc = ch.walk();
                    for (idx, nm) in ch.children_by_field_name("name", &mut nc).enumerate() {
                        let name = node_text(nm, source).trim();
                        if !name.is_empty() && name != "_" {
                            let (inf, is_fn) = rhs_inferred.get(idx).cloned().unwrap_or((None, false));
                            events.push(GoBodyEvent::LocalBind {
                                name: name.to_string(),
                                explicit_type: explicit_t.clone(),
                                inferred_type: inf,
                                is_func_literal: is_fn,
                            });
                        }
                    }
                }
            }
        }
        "const_declaration" => {
            let mut vc = node.walk();
            for ch in node.named_children(&mut vc) {
                if ch.kind() == "const_spec" {
                    if let Some(t_node) = ch.child_by_field_name("type") {
                        walk_go_type_in_expr(t_node, source, events, branch_depth);
                    }
                    if let Some(val) = ch.child_by_field_name("value") {
                        let mut rc = val.walk();
                        for expr in val.named_children(&mut rc) {
                            walk_go_expr_inner(expr, source, events, branch_depth);
                        }
                    }
                    let mut nc = ch.walk();
                    for nm in ch.children_by_field_name("name", &mut nc) {
                        let name = node_text(nm, source).trim();
                        if !name.is_empty() && name != "_" {
                            events.push(GoBodyEvent::LocalBind {
                                name: name.to_string(),
                                explicit_type: None,
                                inferred_type: None,
                                is_func_literal: false,
                            });
                        }
                    }
                }
            }
        }
        "type_declaration" => {
            let mut tc = node.walk();
            for spec in node.named_children(&mut tc) {
                if spec.kind() == "type_spec" {
                    if let Some(nm) = spec.child_by_field_name("name") {
                        let name = node_text(nm, source).trim();
                        if !name.is_empty() && name != "_" {
                            events.push(GoBodyEvent::LocalTypeBind {
                                name: name.to_string(),
                            });
                        }
                    }
                    if let Some(t_node) = spec.child_by_field_name("type") {
                        walk_go_type_in_expr(t_node, source, events, branch_depth);
                    }
                } else if spec.kind() == "type_alias" {
                    if let Some(t_node) = spec.child_by_field_name("type") {
                        walk_go_type_in_expr(t_node, source, events, branch_depth);
                    }
                    if let Some(nm) = spec.child_by_field_name("name") {
                        let name = node_text(nm, source).trim();
                        if !name.is_empty() && name != "_" {
                            events.push(GoBodyEvent::LocalTypeBind {
                                name: name.to_string(),
                            });
                        }
                    }
                }
            }
        }
        "range_clause" => {
            if let Some(right) = node.child_by_field_name("right") {
                walk_go_expr_inner(right, source, events, branch_depth);
            }
            if let Some(left) = node.child_by_field_name("left") {
                let mut lc = left.walk();
                for lhs in left.named_children(&mut lc) {
                    if lhs.kind() == "identifier" {
                        let name = node_text(lhs, source).trim();
                        if !name.is_empty() && name != "_" {
                            events.push(GoBodyEvent::LocalBind {
                                name: name.to_string(),
                                explicit_type: None,
                                inferred_type: None,
                                is_func_literal: false,
                            });
                        }
                    }
                }
            }
        }
        "type_switch_statement" => {
            events.push(GoBodyEvent::ScopeEnter);
            if let Some(init) = node.child_by_field_name("initializer") {
                walk_go_stmt_inner(init, source, events, branch_depth);
            }
            if let Some(val) = node.child_by_field_name("value") {
                walk_go_expr_inner(val, source, events, branch_depth);
            }
            if let Some(alias) = node.child_by_field_name("alias") {
                let name = node_text(alias, source).trim();
                if !name.is_empty() && name != "_" {
                    events.push(GoBodyEvent::LocalBind {
                        name: name.to_string(),
                        explicit_type: None,
                        inferred_type: None,
                        is_func_literal: false,
                    });
                }
            }
            let mut sc = node.walk();
            for ch in node.named_children(&mut sc) {
                if matches!(ch.kind(), "type_case" | "default_case") {
                    events.push(GoBodyEvent::ScopeEnter);
                    let mut cc = ch.walk();
                    if cc.goto_first_child() {
                        loop {
                            let sub = cc.node();
                            if sub.is_named() {
                                if ch.kind() == "type_case"
                                    && cc.field_name().is_none()
                                    && !sub.kind().ends_with("statement")
                                    && !sub.kind().ends_with("declaration")
                                    && sub.kind() != "expression_statement"
                                {
                                    let line = (sub.start_position().row + 1) as u32;
                                    for tr in extract_all_named_type_refs_keeping_predeclared(sub, source) {
                                        events.push(GoBodyEvent::TypeRef {
                                            type_expr: tr,
                                            line,
                                        });
                                    }
                                }
                                walk_go_stmt_inner(sub, source, events, branch_depth);
                            }
                            if !cc.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    events.push(GoBodyEvent::ScopeExit);
                }
            }
            events.push(GoBodyEvent::ScopeExit);
        }
        "communication_case" => {
            events.push(GoBodyEvent::ScopeEnter);
            if let Some(comm) = node.child_by_field_name("communication") {
                walk_go_stmt_inner(comm, source, events, branch_depth);
            }
            let mut cc = node.walk();
            for ch in node.named_children(&mut cc) {
                if Some(ch) != node.child_by_field_name("communication") {
                    walk_go_stmt_inner(ch, source, events, branch_depth);
                }
            }
            events.push(GoBodyEvent::ScopeExit);
        }
        "receive_statement" => {
            if let Some(right) = node.child_by_field_name("right") {
                walk_go_expr_inner(right, source, events, branch_depth);
            }
            if let Some(left) = node.child_by_field_name("left") {
                let mut lc = left.walk();
                for lhs in left.named_children(&mut lc) {
                    if lhs.kind() == "identifier" {
                        let name = node_text(lhs, source).trim();
                        if !name.is_empty() && name != "_" {
                            events.push(GoBodyEvent::LocalBind {
                                name: name.to_string(),
                                explicit_type: None,
                                inferred_type: None,
                                is_func_literal: false,
                            });
                        }
                    }
                }
            }
        }
        "if_statement" | "for_statement" | "expression_switch_statement" | "select_statement" => {
            events.push(GoBodyEvent::ScopeEnter);
            let mut sc = node.walk();
            for ch in node.named_children(&mut sc) {
                walk_go_stmt_inner(ch, source, events, branch_depth);
            }
            events.push(GoBodyEvent::ScopeExit);
        }
        "statement_list" => {
            let mut sc = node.walk();
            for ch in node.named_children(&mut sc) {
                walk_go_stmt_inner(ch, source, events, branch_depth);
            }
        }
        _ => {
            walk_go_expr_inner(node, source, events, branch_depth);
        }
    }
}

fn walk_go_block(block: Node<'_>, source: &[u8], events: &mut Vec<GoBodyEvent>) {
    walk_go_block_inner(block, source, events, 0);
}

fn walk_go_block_inner(
    block: Node<'_>,
    source: &[u8],
    events: &mut Vec<GoBodyEvent>,
    branch_depth: usize,
) {
    let mut c = block.walk();
    for ch in block.named_children(&mut c) {
        if ch.kind() == "statement_list" {
            let mut sc = ch.walk();
            for st in ch.named_children(&mut sc) {
                walk_go_stmt_inner(st, source, events, branch_depth);
            }
        } else {
            walk_go_stmt_inner(ch, source, events, branch_depth);
        }
    }
}

fn count_syntax_errors(root: Node<'_>) -> u32 {
    let mut count = 0u32;
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.is_error() || n.is_missing() {
            count = count.saturating_add(1);
        }
        cursor.reset(n);
        for ch in n.children(&mut cursor) {
            stack.push(ch);
        }
    }
    count
}

fn extract_leading_docstring(
    root: Node<'_>,
    decl_start_byte: usize,
    source: &[u8],
    scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<Option<String>, crate::resource::ResourceBudgetError> {
    const RESOURCE: &str = "go-extraction-doc-comment";
    let comment = |node: Node<'_>| {
        if node.kind() != "comment" {
            return None;
        }
        let text = node_text(node, source).trim();
        (!text.starts_with("//go:build")
            && !text.starts_with("// +build")
            && crate::ast_v2::allowlisted_go_directive(text).is_none()).then_some(text)
    };
    let mut start = 0;
    let mut bytes = 0;
    let mut has_lines = false;
    let mut cursor = root.walk();
    for child in root.children(&mut cursor).take_while(|child| child.end_byte() <= decl_start_byte) {
        if let Some(text) = comment(child) {
            bytes = crate::partition_driver::add_work(bytes, text.len(), RESOURCE)?;
            bytes = crate::partition_driver::add_work(bytes, usize::from(has_lines), RESOURCE)?;
            has_lines = true;
        } else if child.kind() != "comment" && !child.is_extra() {
            start = child.end_byte();
            bytes = 0;
            has_lines = false;
        }
    }
    if !has_lines {
        return Ok(None);
    }
    if let Some(scratch) = scratch {
        scratch.admit_extraction_payload(RESOURCE, &[(1, bytes)])?;
    }
    let mut result = String::with_capacity(bytes);
    let mut separate = false;
    for text in root.children(&mut cursor)
        .take_while(|child| child.end_byte() <= decl_start_byte)
        .filter(|child| child.start_byte() >= start)
        .filter_map(comment)
    {
        if separate {
            result.push('\n');
        }
        result.push_str(text);
        separate = true;
    }
    Ok(Some(result))
}

pub fn extract_go_file(rel_path: &str, source_bytes: &[u8]) -> GoFileExtraction {
    let mut parser = new_go_parser();
    extract_go_file_with_parser(rel_path, source_bytes, parser.as_mut())
}

pub fn extract_go_file_with_parser(
    rel_path: &str,
    source_bytes: &[u8],
    parser: Option<&mut Parser>,
) -> GoFileExtraction {
    extract_go_file_impl(rel_path, source_bytes, parser, None).expect("unmetered Go extraction")
}

pub(crate) fn extract_go_file_with_scratch(
    rel_path: &str,
    source_bytes: &[u8],
    parser: Option<&mut Parser>,
    scratch: &mut crate::partition_driver::RustBatchScratch,
) -> Result<GoFileExtraction, crate::resource::ResourceBudgetError> {
    extract_go_file_impl(rel_path, source_bytes, parser, Some(scratch))
}

fn extract_go_file_impl(
    rel_path: &str,
    source_bytes: &[u8],
    parser: Option<&mut Parser>,
    mut scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<GoFileExtraction, crate::resource::ResourceBudgetError> {
    GO_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
    let norm_rel = normalize_go_rel_path(rel_path);
    let (is_test_file, filename_tags) = extract_filename_tags(&norm_rel);

    let parsed_tree: Option<Tree> = parser.and_then(|p| p.parse(source_bytes, None));
    let Some(tree) = parsed_tree else {
        return Ok(GoFileExtraction {
            rel_path: norm_rel,
            package_name: String::new(),
            package_line_span: None,
            module_name: "unknown".to_string(),
            build_meta: GoFileBuildMeta {
                is_test_file,
                is_external_test_pkg: false,
                build_constraints: Vec::new(),
                filename_tags: filename_tags.clone(),
                has_build_constraint: !filename_tags.is_empty(),
            },
            parse_status: GoParseStatus::Failed,
            parse_error_count: 1,
            imports: Vec::new(),
            symbols: Vec::new(),
            embeds: Vec::new(),
            struct_fields: Vec::new(),
            interface_assertions: Vec::new(),
            type_refs: Vec::new(),
            body_events: Vec::new(),
            decl_type_params: BTreeMap::new(),
            capability: FileCapability {
                language: "go".to_string(),
                analysis_tier: 1,
                parse_status: "failed".to_string(),
                symbol_resolution: "unavailable".to_string(),
                call_graph: "unavailable".to_string(),
                unresolved_references: 0,
            },
        });
    };

    let root = tree.root_node();
    if let Some(scratch) = scratch.as_deref_mut() {
        use std::mem::size_of;
        let symbol = size_of::<GoSymbol>() + size_of::<SigCandidate>()
            + size_of::<crate::compact_ir::CompactNodeFields<'_>>();
        let event = size_of::<GoBodyEvent>();
        scratch.admit_syntax(root, |node| match node.kind() {
            "function_declaration" | "method_declaration" =>
                symbol + size_of::<GoFunctionBodyEvents>(),
            "type_spec" | "type_alias" | "method_elem" => symbol,
            "var_spec" | "const_spec" => {
                let mut cursor = node.walk();
                let names = node.children_by_field_name("name", &mut cursor).count();
                names * symbol + size_of::<GoExplicitIfaceAssertion>()
            }
            "field_declaration" => size_of::<GoStructFieldType>() + size_of::<GoEmbedEdgeSpec>(),
            "parameter_declaration" | "variadic_parameter_declaration" =>
                size_of::<(String, String)>() + event,
            "import_spec" => size_of::<GoImportSpec>(),
            "type_identifier" | "qualified_type" => size_of::<GoTypeRefSite>() + event,
            "block" | "short_var_declaration" | "assignment_statement" | "range_clause"
            | "if_statement" | "for_statement" | "expression_switch_statement"
            | "type_switch_statement" | "communication_case" => 2 * event,
            "call_expression" | "index_expression" | "type_instantiation_expression" => 4 * event,
            // Expression identifiers and selectors emit one body event
            // (ValueRef/TypeRef); selector field text is part of selector
            // or call-site copied text, never a declaration record.
            "identifier" | "selector_expression" => event,
            "field_identifier" => 0,
            _ => 0,
        }, |kind| {
            kind.ends_with("_type") || matches!(kind, "selector_expression" | "type_arguments"
                | "index_expression" | "type_instantiation_expression" | "call_expression")
        })?;
    }
    let parse_error_count = count_syntax_errors(root);

    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let (declarations, callable_sites, import_sites) = if exact {
        (
            count_extraction_rows(root, |node| match node.kind() {
                "function_declaration" | "method_declaration" | "type_spec"
                | "type_alias" | "method_elem" => 1,
                // A grouped variable or constant specification can declare
                // several names, all among its direct named children.
                "var_spec" | "const_spec" => {
                    let mut cursor = node.walk();
                    node.children_by_field_name("name", &mut cursor).count()
                }
                _ => 0,
            }, "go-extraction-census")?,
            count_extraction_sites(root, |kind| matches!(kind, "function_declaration" | "method_declaration"), "go-extraction-census")?,
            count_extraction_sites(root, |kind| kind == "import_spec", "go-extraction-census")?,
        )
    } else { (0, 0, 0) };
    let mut package_name = String::new();
    let mut package_line_span: Option<(u32, u32)> = None;
    let mut build_constraints = Vec::new();
    let mut seen_pkg = false;
    let mut imports = reserve_extraction_rows(scratch.as_deref_mut(), import_sites, "go-extraction-imports")?;
    let mut raw_symbols = reserve_extraction_rows(scratch.as_deref_mut(), declarations, "go-extraction-symbols")?;
    let mut sig_candidates = reserve_extraction_rows(scratch.as_deref_mut(), declarations, "go-extraction-signatures")?;
    let mut embeds = Vec::new();
    let mut struct_fields = Vec::new();
    let mut interface_assertions = Vec::new();
    let mut type_refs = Vec::new();
    let mut body_events = reserve_extraction_rows(scratch.as_deref_mut(), callable_sites, "go-extraction-bodies")?;
    let mut body_sym_indices = reserve_extraction_rows(scratch.as_deref_mut(), callable_sites, "go-extraction-body-symbols")?;
    let mut decl_type_params_by_idx: Vec<(usize, Vec<String>)> = Vec::new();

    let mut cursor = root.walk();
    let mut ast_cursor = root.walk();
    let mut ast_buf = reserve_extraction_rows(scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "go-extraction-hash")?;

    for ch in root.children(&mut cursor) {
        match ch.kind() {
            "comment" if !seen_pkg => {
                let txt = node_text(ch, source_bytes).trim();
                if let Some(expr) = txt.strip_prefix("//go:build") {
                    build_constraints.push(expr.trim().to_string());
                } else if let Some(expr) = txt.strip_prefix("// +build") {
                    build_constraints.push(expr.trim().to_string());
                }
            }
            "package_clause" => {
                seen_pkg = true;
                let mut valid_ident = false;
                let mut pc = ch.walk();
                for pchild in ch.named_children(&mut pc) {
                    if pchild.kind() == "package_identifier" {
                        let ident = node_text(pchild, source_bytes).trim();
                        if package_name.is_empty() && !ident.is_empty() {
                            package_name = ident.to_string();
                        }
                        if !pchild.is_missing() && !pchild.has_error() && !ident.is_empty() {
                            valid_ident = true;
                        }
                    }
                }
                if package_line_span.is_none() && valid_ident && !ch.has_error() && !ch.is_missing() {
                    let s = (ch.start_position().row + 1) as u32;
                    let e = ((ch.end_position().row + 1) as u32).max(s);
                    package_line_span = Some((s, e));
                }
            }
            "import_declaration" => {
                seen_pkg = true;
                let mut stack = vec![ch];
                while let Some(n) = stack.pop() {
                    if n.kind() == "import_spec" {
                        let path = n
                            .child_by_field_name("path")
                            .map(|p| unquote_go_str(node_text(p, source_bytes)))
                            .unwrap_or_default();
                        if path.is_empty() {
                            continue;
                        }
                        let mut alias = None;
                        let mut is_dot = false;
                        let mut is_blank = false;
                        if let Some(name_n) = n.child_by_field_name("name") {
                            match name_n.kind() {
                                "dot" => is_dot = true,
                                "blank_identifier" => is_blank = true,
                                _ => {
                                    let a = node_text(name_n, source_bytes).trim().to_string();
                                    if !a.is_empty() {
                                        alias = Some(a);
                                    }
                                }
                            }
                        }
                        imports.push(GoImportSpec {
                            path,
                            alias,
                            is_dot,
                            is_blank,
                            line: (n.start_position().row + 1) as u32,
                        });
                    } else {
                        let mut ic = n.walk();
                        for sub in n.named_children(&mut ic) {
                            stack.push(sub);
                        }
                    }
                }
            }
            "function_declaration" => {
                seen_pkg = true;
                let Some(name_n) = ch.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_n, source_bytes).trim().to_string();
                if name.is_empty() || name == "_" {
                    continue;
                }
                let has_err = ch.has_error() || ch.is_missing();
                let dirs = collect_attached_go_directives(root, ch, source_bytes);
                let go_ctx = GoAstContext {
                    directives: &dirs,
                    extra_context_nodes: &[],
                };
                let fp = compute_go_ast_v2_reusing(
                    ch,
                    source_bytes,
                    &go_ctx,
                    &mut ast_cursor,
                    &mut ast_buf,
                )
                .ok();
                let mut params = ch
                    .child_by_field_name("parameters")
                    .map(|p| collect_params(p, source_bytes))
                    .unwrap_or_default();
                let ret_node = ch.child_by_field_name("result");
                let ret = ret_node.map(|r| extract_type_expr_clean(r, source_bytes));
                if let Some(rn) = ret_node {
                    if rn.kind() == "parameter_list" {
                        params.extend(collect_params(rn, source_bytes));
                    }
                }
                let type_params = ch
                    .child_by_field_name("type_parameters")
                    .map(|tp| collect_type_param_names(tp, source_bytes))
                    .unwrap_or_default();
                let full_sig = format!(
                    "func {}({}){}",
                    name,
                    params
                        .iter()
                        .map(|(_, t)| t.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                    ret.as_deref().unwrap_or("")
                );
                let idx = raw_symbols.len();
                sig_candidates.push(SigCandidate {
                    group_key: (None, name.clone(), "function".to_string()),
                    always_hash: false,
                    full_sig,
                });
                raw_symbols.push(GoSymbol {
                    key: make_symbol_key(&norm_rel, None, &name, "function"),
                    name: name.clone(),
                    container: None,
                    qualified_name: name,
                    kind: "function".to_string(),
                    start_line: (ch.start_position().row + 1) as u32,
                    end_line: (ch.end_position().row + 1) as u32,
                    header_start_byte: ch.start_byte(),
                    decl_start_byte: ch.start_byte(),
                    decl_end_byte: ch.end_byte(),
                    name_start_byte: name_n.start_byte(),
                    name_end_byte: name_n.end_byte(),
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: has_err,
                    fingerprint: fp,
                    docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes, scratch.as_deref_mut())?,
                    exported: false,
                    receiver_base_type: None,
                    receiver_is_pointer: false,
                    return_type: ret.clone(),
                    has_build_constraint: !build_constraints.is_empty() || !filename_tags.is_empty(),
                });
                raw_symbols[idx].exported = is_go_exported(&raw_symbols[idx].name);
                if !type_params.is_empty() {
                    decl_type_params_by_idx.push((idx, type_params.clone()));
                }

                let mut events = Vec::new();
                if let Some(tp) = ch.child_by_field_name("type_parameters") {
                    walk_go_type_in_expr(tp, source_bytes, &mut events, 0);
                }
                if let Some(pl) = ch.child_by_field_name("parameters") {
                    walk_go_type_in_expr(pl, source_bytes, &mut events, 0);
                }
                if let Some(rn) = ret_node {
                    walk_go_type_in_expr(rn, source_bytes, &mut events, 0);
                }
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_go_block(body, source_bytes, &mut events);
                }
                body_sym_indices.push(idx);
                body_events.push(GoFunctionBodyEvents {
                    enclosing_key: String::new(),
                    receiver_var: None,
                    receiver_base_type: None,
                    params,
                    type_params,
                    events,
                });
            }
            "method_declaration" => {
                seen_pkg = true;
                let Some(name_n) = ch.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_n, source_bytes).trim().to_string();
                let Some(recv_list) = ch.child_by_field_name("receiver") else {
                    continue;
                };
                let mut rc = recv_list.walk();
                let mut recv_var = None;
                let mut recv_base = None;
                let mut recv_ptr = false;
                let mut type_params = Vec::new();
                for rdecl in recv_list.named_children(&mut rc) {
                    if rdecl.kind() == "parameter_declaration" {
                        if let Some(rn) = rdecl.child_by_field_name("name") {
                            let rv = node_text(rn, source_bytes).trim();
                            if !rv.is_empty() && rv != "_" {
                                recv_var = Some(rv.to_string());
                            }
                        }
                        if let Some(rt) = rdecl.child_by_field_name("type") {
                            let mut inner = rt;
                            while inner.kind() == "pointer_type" || inner.kind() == "parenthesized_type" {
                                if let Some(ch_n) = inner.named_child(0) {
                                    inner = ch_n;
                                } else {
                                    break;
                                }
                            }
                            if inner.kind() == "generic_type" {
                                if let Some(ta) = inner.child_by_field_name("type_arguments") {
                                    type_params.extend(collect_type_param_names(ta, source_bytes));
                                }
                            }
                            (recv_base, recv_ptr) = strip_receiver_base_type(rt, source_bytes);
                        }
                    }
                }
                let Some(container) = recv_base.clone() else {
                    continue;
                };
                let has_err = ch.has_error() || ch.is_missing();
                let dirs = collect_attached_go_directives(root, ch, source_bytes);
                let go_ctx = GoAstContext {
                    directives: &dirs,
                    extra_context_nodes: &[],
                };
                let fp = compute_go_ast_v2_reusing(
                    ch,
                    source_bytes,
                    &go_ctx,
                    &mut ast_cursor,
                    &mut ast_buf,
                )
                .ok();
                let mut params = ch
                    .child_by_field_name("parameters")
                    .map(|p| collect_params(p, source_bytes))
                    .unwrap_or_default();
                let ret_node = ch.child_by_field_name("result");
                let ret = ret_node.map(|r| extract_type_expr_clean(r, source_bytes));
                if let Some(rn) = ret_node {
                    if rn.kind() == "parameter_list" {
                        params.extend(collect_params(rn, source_bytes));
                    }
                }
                let full_sig = format!(
                    "func ({}{}){name}({}){}",
                    if recv_ptr { "*" } else { "" },
                    container,
                    params
                        .iter()
                        .map(|(_, t)| t.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                    ret.as_deref().unwrap_or("")
                );
                let idx = raw_symbols.len();
                sig_candidates.push(SigCandidate {
                    group_key: (Some(container.clone()), name.clone(), "method".to_string()),
                    always_hash: false,
                    full_sig,
                });
                raw_symbols.push(GoSymbol {
                    key: make_symbol_key(&norm_rel, Some(&container), &name, "method"),
                    name: name.clone(),
                    container: Some(container.clone()),
                    qualified_name: format!("{container}.{name}"),
                    kind: "method".to_string(),
                    start_line: (ch.start_position().row + 1) as u32,
                    end_line: (ch.end_position().row + 1) as u32,
                    header_start_byte: ch.start_byte(),
                    decl_start_byte: ch.start_byte(),
                    decl_end_byte: ch.end_byte(),
                    name_start_byte: name_n.start_byte(),
                    name_end_byte: name_n.end_byte(),
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: has_err,
                    fingerprint: fp,
                    docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes, scratch.as_deref_mut())?,
                    exported: is_go_exported(&name),
                    receiver_base_type: Some(container.clone()),
                    receiver_is_pointer: recv_ptr,
                    return_type: ret.clone(),
                    has_build_constraint: !build_constraints.is_empty() || !filename_tags.is_empty(),
                });
                if !type_params.is_empty() {
                    decl_type_params_by_idx.push((idx, type_params.clone()));
                }

                let mut events = Vec::new();
                if let Some(pl) = ch.child_by_field_name("parameters") {
                    walk_go_type_in_expr(pl, source_bytes, &mut events, 0);
                }
                if let Some(rn) = ret_node {
                    walk_go_type_in_expr(rn, source_bytes, &mut events, 0);
                }
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_go_block(body, source_bytes, &mut events);
                }
                body_sym_indices.push(idx);
                body_events.push(GoFunctionBodyEvents {
                    enclosing_key: String::new(),
                    receiver_var: recv_var,
                    receiver_base_type: recv_base,
                    params,
                    type_params,
                    events,
                });
            }
            "type_declaration" => {
                seen_pkg = true;
                let outer_dirs = collect_attached_go_directives(root, ch, source_bytes);
                let mut spec_nodes = Vec::new();
                let mut tc = ch.walk();
                for spec in ch.named_children(&mut tc) {
                    if matches!(spec.kind(), "type_spec" | "type_alias") {
                        spec_nodes.push(spec);
                    }
                }
                let spec_count = spec_nodes.len();
                for spec in spec_nodes {
                    let mut dirs = collect_attached_go_directives(ch, spec, source_bytes);
                    if spec_count == 1 && !outer_dirs.is_empty() {
                        let mut combined = outer_dirs.clone();
                        combined.extend(dirs);
                        dirs = combined;
                    }
                    let go_ctx = GoAstContext {
                        directives: &dirs,
                        extra_context_nodes: &[],
                    };
                    if spec.kind() == "type_spec" {
                        let Some(name_n) = spec.child_by_field_name("name") else {
                            continue;
                        };
                        let name = node_text(name_n, source_bytes).trim().to_string();
                        if name.is_empty() || name == "_" {
                            continue;
                        }
                        let Some(t_node) = spec.child_by_field_name("type") else {
                            continue;
                        };
                        let kind = match t_node.kind() {
                            "struct_type" => "struct",
                            "interface_type" => "interface",
                            _ => "type",
                        };
                        let fp = compute_go_ast_v2_reusing(
                            spec,
                            source_bytes,
                            &go_ctx,
                            &mut ast_cursor,
                            &mut ast_buf,
                        )
                        .ok();
                        let sym_key = make_symbol_key(&norm_rel, None, &name, kind);
                        let sym_key_str = sym_key.to_canonical_string();
                        let sym_idx = raw_symbols.len();
                        sig_candidates.push(SigCandidate {
                            group_key: (None, name.clone(), kind.to_string()),
                            always_hash: false,
                            full_sig: format!("type {name} {kind}"),
                        });
                        raw_symbols.push(GoSymbol {
                            key: sym_key,
                            name: name.clone(),
                            container: None,
                            qualified_name: name.clone(),
                            kind: kind.to_string(),
                            start_line: (spec.start_position().row + 1) as u32,
                            end_line: (spec.end_position().row + 1) as u32,
                            header_start_byte: ch.start_byte(),
                            decl_start_byte: spec.start_byte(),
                            decl_end_byte: spec.end_byte(),
                            name_start_byte: name_n.start_byte(),
                            name_end_byte: name_n.end_byte(),
                            identity_stability: IrIdentityStability::DurableCanonical,
                            has_parse_error: spec.has_error() || spec.is_missing(),
                            fingerprint: fp,
                            docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes, scratch.as_deref_mut())?,
                            exported: is_go_exported(&name),
                            receiver_base_type: None,
                            receiver_is_pointer: false,
                            return_type: None,
                            has_build_constraint: !build_constraints.is_empty()
                                || !filename_tags.is_empty(),
                        });
                        if let Some(tp) = spec.child_by_field_name("type_parameters") {
                            let tps = collect_type_param_names(tp, source_bytes);
                            if !tps.is_empty() {
                                decl_type_params_by_idx.push((sym_idx, tps));
                            }
                            let line = (spec.start_position().row + 1) as u32;
                            for tr in extract_all_named_type_refs_keeping_predeclared(tp, source_bytes) {
                                type_refs.push(GoTypeRefSite {
                                    enclosing_symbol: Some(sym_key_str.clone()),
                                    type_expr: tr,
                                    line,
                                });
                            }
                        }

                        if t_node.kind() == "struct_type" {
                            if let Some(flist) = t_node.named_child(0) {
                                let mut fc = flist.walk();
                                for fdecl in flist.named_children(&mut fc) {
                                    if fdecl.kind() == "field_declaration" {
                                        let Some(ft) = fdecl.child_by_field_name("type") else {
                                            continue;
                                        };
                                        let ft_str = extract_type_expr_clean(ft, source_bytes);
                                        let line = (fdecl.start_position().row + 1) as u32;
                                        let mut nc = fdecl.walk();
                                        let fnames: Vec<_> = fdecl
                                            .children_by_field_name("name", &mut nc)
                                            .collect();
                                        if fnames.is_empty() {
                                            embeds.push(GoEmbedEdgeSpec {
                                                owner_name: name.clone(),
                                                owner_kind: "struct".to_string(),
                                                embedded_type_expr: ft_str.clone(),
                                                line,
                                            });
                                            let mut inner_ft = ft;
                                            while matches!(
                                                inner_ft.kind(),
                                                "pointer_type" | "parenthesized_type"
                                            ) {
                                                if let Some(sub) = inner_ft.named_child(0) {
                                                    inner_ft = sub;
                                                } else {
                                                    break;
                                                }
                                            }
                                            if inner_ft.kind() == "generic_type" {
                                                if let Some(ta) =
                                                    inner_ft.child_by_field_name("type_arguments")
                                                {
                                                    for tr in
                                                        extract_all_named_type_refs_keeping_predeclared(
                                                            ta,
                                                            source_bytes,
                                                        )
                                                    {
                                                        type_refs.push(GoTypeRefSite {
                                                            enclosing_symbol: Some(
                                                                sym_key_str.clone(),
                                                            ),
                                                            type_expr: tr,
                                                            line,
                                                        });
                                                    }
                                                }
                                            }
                                        } else {
                                            for fn_node in fnames {
                                                let fname = node_text(fn_node, source_bytes).trim();
                                                if !fname.is_empty() && fname != "_" {
                                                    struct_fields.push(GoStructFieldType {
                                                        struct_name: name.clone(),
                                                        field_name: fname.to_string(),
                                                        type_expr: ft_str.clone(),
                                                        line,
                                                    });
                                                }
                                            }
                                            for tr in extract_all_named_type_refs_keeping_predeclared(ft, source_bytes) {
                                                type_refs.push(GoTypeRefSite {
                                                    enclosing_symbol: Some(sym_key_str.clone()),
                                                    type_expr: tr,
                                                    line,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        } else if t_node.kind() == "interface_type" {
                            let mut ic = t_node.walk();
                            for ich in t_node.named_children(&mut ic) {
                                match ich.kind() {
                                    "type_elem" => {
                                        let line = (ich.start_position().row + 1) as u32;
                                        let mut tc = ich.walk();
                                        let terms: Vec<Node<'_>> =
                                            ich.named_children(&mut tc).collect();
                                        if terms.len() == 1
                                            && matches!(
                                                terms[0].kind(),
                                                "type_identifier"
                                                    | "qualified_type"
                                                    | "generic_type"
                                            )
                                        {
                                            let emb = clean_ws(node_text(terms[0], source_bytes));
                                            if !emb.is_empty() {
                                                embeds.push(GoEmbedEdgeSpec {
                                                    owner_name: name.clone(),
                                                    owner_kind: "interface".to_string(),
                                                    embedded_type_expr: emb,
                                                    line,
                                                });
                                            }
                                            if terms[0].kind() == "generic_type" {
                                                if let Some(ta) =
                                                    terms[0].child_by_field_name("type_arguments")
                                                {
                                                    for tr in
                                                        extract_all_named_type_refs_keeping_predeclared(
                                                            ta,
                                                            source_bytes,
                                                        )
                                                    {
                                                        type_refs.push(GoTypeRefSite {
                                                            enclosing_symbol: Some(
                                                                sym_key_str.clone(),
                                                            ),
                                                            type_expr: tr,
                                                            line,
                                                        });
                                                    }
                                                }
                                            }
                                        } else {
                                            for tr in
                                                extract_all_named_type_refs_keeping_predeclared(
                                                    ich,
                                                    source_bytes,
                                                )
                                            {
                                                type_refs.push(GoTypeRefSite {
                                                    enclosing_symbol: Some(sym_key_str.clone()),
                                                    type_expr: tr,
                                                    line,
                                                });
                                            }
                                        }
                                    }
                                    "method_elem" => {
                                        if let Some(mn) = ich.child_by_field_name("name") {
                                            let mname = node_text(mn, source_bytes).trim().to_string();
                                            if !mname.is_empty() && mname != "_" {
                                                let m_dirs = collect_attached_go_directives(
                                                    t_node,
                                                    ich,
                                                    source_bytes,
                                                );
                                                let m_ctx = GoAstContext {
                                                    directives: &m_dirs,
                                                    extra_context_nodes: &[],
                                                };
                                                let m_fp = compute_go_ast_v2_reusing(
                                                    ich,
                                                    source_bytes,
                                                    &m_ctx,
                                                    &mut ast_cursor,
                                                    &mut ast_buf,
                                                )
                                                .ok();
                                                let ret = ich
                                                    .child_by_field_name("result")
                                                    .map(|r| extract_type_expr_clean(r, source_bytes));
                                                let m_key = make_symbol_key(
                                                    &norm_rel,
                                                    Some(&name),
                                                    &mname,
                                                    "method",
                                                );
                                                let m_key_str = m_key.to_canonical_string();
                                                let m_line = (ich.start_position().row + 1) as u32;
                                                if let Some(pl) = ich.child_by_field_name("parameters") {
                                                    for tr in extract_all_named_type_refs_keeping_predeclared(pl, source_bytes) {
                                                        type_refs.push(GoTypeRefSite {
                                                            enclosing_symbol: Some(m_key_str.clone()),
                                                            type_expr: tr,
                                                            line: m_line,
                                                        });
                                                    }
                                                }
                                                if let Some(rn) = ich.child_by_field_name("result") {
                                                    for tr in extract_all_named_type_refs_keeping_predeclared(rn, source_bytes) {
                                                        type_refs.push(GoTypeRefSite {
                                                            enclosing_symbol: Some(m_key_str.clone()),
                                                            type_expr: tr,
                                                            line: m_line,
                                                        });
                                                    }
                                                }
                                                sig_candidates.push(SigCandidate {
                                                    group_key: (
                                                        Some(name.clone()),
                                                        mname.clone(),
                                                        "method".to_string(),
                                                    ),
                                                    always_hash: false,
                                                    full_sig: clean_ws(node_text(ich, source_bytes)),
                                                });
                                                raw_symbols.push(GoSymbol {
                                                    key: m_key,
                                                    name: mname.clone(),
                                                    container: Some(name.clone()),
                                                    qualified_name: format!("{name}.{mname}"),
                                                    kind: "method".to_string(),
                                                    start_line: m_line,
                                                    end_line: (ich.end_position().row + 1) as u32,
                                                    header_start_byte: ich.start_byte(),
                                                    decl_start_byte: ich.start_byte(),
                                                    decl_end_byte: ich.end_byte(),
                                                    name_start_byte: mn.start_byte(),
                                                    name_end_byte: mn.end_byte(),
                                                    identity_stability:
                                                        IrIdentityStability::DurableCanonical,
                                                    has_parse_error: ich.has_error()
                                                        || ich.is_missing(),
                                                    fingerprint: m_fp,
                                                    docstring: None,
                                                    exported: is_go_exported(&mname),
                                                    receiver_base_type: Some(name.clone()),
                                                    receiver_is_pointer: false,
                                                    return_type: ret,
                                                    has_build_constraint: !build_constraints
                                                        .is_empty()
                                                        || !filename_tags.is_empty(),
                                                });
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        } else {
                            let line = (t_node.start_position().row + 1) as u32;
                            for tr in extract_all_named_type_refs_keeping_predeclared(t_node, source_bytes) {
                                type_refs.push(GoTypeRefSite {
                                    enclosing_symbol: Some(sym_key_str.clone()),
                                    type_expr: tr,
                                    line,
                                });
                            }
                        }
                    } else if spec.kind() == "type_alias" {
                        let Some(name_n) = spec.child_by_field_name("name") else {
                            continue;
                        };
                        let name = node_text(name_n, source_bytes).trim().to_string();
                        if name.is_empty() || name == "_" {
                            continue;
                        }
                        let fp = compute_go_ast_v2_reusing(
                            spec,
                            source_bytes,
                            &go_ctx,
                            &mut ast_cursor,
                            &mut ast_buf,
                        )
                        .ok();
                        let sym_key = make_symbol_key(&norm_rel, None, &name, "type_alias");
                        let sym_key_str = sym_key.to_canonical_string();
                        sig_candidates.push(SigCandidate {
                            group_key: (None, name.clone(), "type_alias".to_string()),
                            always_hash: false,
                            full_sig: clean_ws(node_text(spec, source_bytes)),
                        });
                        raw_symbols.push(GoSymbol {
                            key: sym_key,
                            name: name.clone(),
                            container: None,
                            qualified_name: name.clone(),
                            kind: "type_alias".to_string(),
                            start_line: (spec.start_position().row + 1) as u32,
                            end_line: (spec.end_position().row + 1) as u32,
                            header_start_byte: ch.start_byte(),
                            decl_start_byte: spec.start_byte(),
                            decl_end_byte: spec.end_byte(),
                            name_start_byte: name_n.start_byte(),
                            name_end_byte: name_n.end_byte(),
                            identity_stability: IrIdentityStability::DurableCanonical,
                            has_parse_error: spec.has_error() || spec.is_missing(),
                            fingerprint: fp,
                            docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes, scratch.as_deref_mut())?,
                            exported: is_go_exported(&name),
                            receiver_base_type: None,
                            receiver_is_pointer: false,
                            return_type: spec
                                .child_by_field_name("type")
                                .map(|t| extract_type_expr_clean(t, source_bytes)),
                            has_build_constraint: !build_constraints.is_empty()
                                || !filename_tags.is_empty(),
                        });
                        if let Some(t_node) = spec.child_by_field_name("type") {
                            let line = (t_node.start_position().row + 1) as u32;
                            for tr in extract_all_named_type_refs_keeping_predeclared(t_node, source_bytes) {
                                type_refs.push(GoTypeRefSite {
                                    enclosing_symbol: Some(sym_key_str.clone()),
                                    type_expr: tr,
                                    line,
                                });
                            }
                        }
                    }
                }
            }
            "const_declaration" | "var_declaration" => {
                seen_pkg = true;
                let decl_kind = if ch.kind() == "const_declaration" {
                    "const"
                } else {
                    "var"
                };
                let spec_kind = if decl_kind == "const" {
                    "const_spec"
                } else {
                    "var_spec"
                };
                let outer_dirs = collect_attached_go_directives(root, ch, source_bytes);
                let mut specs = Vec::new();
                let mut dc = ch.walk();
                for spec in ch.named_children(&mut dc) {
                    if spec.kind() == spec_kind {
                        specs.push(spec);
                    }
                }
                let spec_count = specs.len();
                for spec in specs {
                    let mut dirs = collect_attached_go_directives(ch, spec, source_bytes);
                    if spec_count == 1 && !outer_dirs.is_empty() {
                        let mut combined = outer_dirs.clone();
                        combined.extend(dirs);
                        dirs = combined;
                    }
                    let go_ctx = GoAstContext {
                        directives: &dirs,
                        extra_context_nodes: &[],
                    };
                    let t_node_opt = spec.child_by_field_name("type");
                    let explicit_t = t_node_opt.map(|t| extract_type_expr_clean(t, source_bytes));
                    let mut nc = spec.walk();
                    let names: Vec<Node<'_>> =
                        spec.children_by_field_name("name", &mut nc).collect();

                    // Capture explicit interface assertions `var _ Store = (*MemStore)(nil)` / `var _ Store = new(MemStore)`
                    // and independent written named-type references (`enclosing_symbol: None` -> `<module>`).
                    if decl_kind == "var"
                        && names.len() == 1
                        && node_text(names[0], source_bytes).trim() == "_"
                    {
                        let line = (spec.start_position().row + 1) as u32;
                        if let Some(t_node) = t_node_opt {
                            for tr in
                                extract_all_named_type_refs_keeping_predeclared(t_node, source_bytes)
                            {
                                type_refs.push(GoTypeRefSite {
                                    enclosing_symbol: None,
                                    type_expr: tr,
                                    line,
                                });
                            }
                        }
                        if let (Some(iface_t), Some(val_list)) =
                            (explicit_t.as_ref(), spec.child_by_field_name("value"))
                        {
                            let first_val_opt = {
                                let mut vc = val_list.walk();
                                let first = val_list.named_children(&mut vc).next();
                                first
                            };
                            if let Some(first_val) = first_val_opt {
                                if let Some((impl_expr, impl_from_new_builtin, impl_type_refs)) =
                                    extract_impl_from_assertion(first_val, source_bytes)
                                {
                                    interface_assertions.push(GoExplicitIfaceAssertion {
                                        iface_expr: iface_t.clone(),
                                        impl_expr,
                                        impl_from_new_builtin,
                                        impl_type_refs,
                                        line,
                                    });
                                }
                            }
                        }
                        continue;
                    }

                    let fp = compute_go_ast_v2_reusing(
                        spec,
                        source_bytes,
                        &go_ctx,
                        &mut ast_cursor,
                        &mut ast_buf,
                    )
                    .ok();
                    for name_n in names {
                        let name = node_text(name_n, source_bytes).trim().to_string();
                        if name.is_empty() || name == "_" {
                            continue;
                        }
                        let sym_key = make_symbol_key(&norm_rel, None, &name, decl_kind);
                        let sym_key_str = sym_key.to_canonical_string();
                        sig_candidates.push(SigCandidate {
                            group_key: (None, name.clone(), decl_kind.to_string()),
                            always_hash: false,
                            full_sig: format!("{decl_kind} {name}"),
                        });
                        raw_symbols.push(GoSymbol {
                            key: sym_key,
                            name: name.clone(),
                            container: None,
                            qualified_name: name.clone(),
                            kind: decl_kind.to_string(),
                            start_line: (spec.start_position().row + 1) as u32,
                            end_line: (spec.end_position().row + 1) as u32,
                            header_start_byte: ch.start_byte(),
                            decl_start_byte: spec.start_byte(),
                            decl_end_byte: spec.end_byte(),
                            name_start_byte: name_n.start_byte(),
                            name_end_byte: name_n.end_byte(),
                            identity_stability: IrIdentityStability::DurableCanonical,
                            has_parse_error: spec.has_error() || spec.is_missing(),
                            fingerprint: fp.clone(),
                            docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes, scratch.as_deref_mut())?,
                            exported: is_go_exported(&name),
                            receiver_base_type: None,
                            receiver_is_pointer: false,
                            return_type: explicit_t.clone(),
                            has_build_constraint: !build_constraints.is_empty()
                                || !filename_tags.is_empty(),
                        });
                        if let Some(t_node) = t_node_opt {
                            let line = (spec.start_position().row + 1) as u32;
                            for tr in extract_all_named_type_refs_keeping_predeclared(t_node, source_bytes) {
                                type_refs.push(GoTypeRefSite {
                                    enclosing_symbol: Some(sym_key_str.clone()),
                                    type_expr: tr,
                                    line,
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let sig_res = assign_sig_hashes_admitted(&sig_candidates, scratch.as_deref_mut())?;
    for (idx, (sh, is_ord)) in sig_res.into_iter().enumerate() {
        raw_symbols[idx].key.sig_hash = sh;
        if is_ord {
            raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
        }
        // Section 4: Every top-level `init` declaration is SnapshotOrdinalOnly, including a lone init().
        if raw_symbols[idx].container.is_none()
            && raw_symbols[idx].kind == "function"
            && raw_symbols[idx].name == "init"
        {
            raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            if raw_symbols[idx].key.sig_hash.is_none() {
                let d = blake3::hash(sig_candidates[idx].full_sig.as_bytes());
                let p64 = hex::encode(&d.as_bytes()[..8]);
                raw_symbols[idx].key.sig_hash = Some(format!("{p64}_1"));
            }
        }
    }

    // Backfill enclosing_key for function/method body events and decl_type_params
    for (b_idx, &sym_idx) in body_sym_indices.iter().enumerate() {
        if let (Some(sym), Some(be)) = (raw_symbols.get(sym_idx), body_events.get_mut(b_idx)) {
            be.enclosing_key = sym.key.to_canonical_string();
        }
    }
    let mut decl_type_params = BTreeMap::new();
    for (sym_idx, tps) in decl_type_params_by_idx {
        if let Some(sym) = raw_symbols.get(sym_idx) {
            decl_type_params.insert(sym.key.to_canonical_string(), tps);
        }
    }

    let parse_status = if parse_error_count == 0 {
        GoParseStatus::Ok
    } else if raw_symbols.is_empty() && imports.is_empty() && package_name.is_empty() {
        GoParseStatus::Failed
    } else {
        GoParseStatus::PartialError
    };
    let (sym_res_cap, cg_cap) = if parse_status == GoParseStatus::Failed {
        ("unavailable".to_string(), "unavailable".to_string())
    } else {
        ("ast_v2_local".to_string(), "go_ast_v2_cross_file".to_string())
    };

    let is_external_test_pkg = is_test_file && package_name.ends_with("_test");
    let has_build_constraint = !build_constraints.is_empty() || !filename_tags.is_empty();
    let module_name = if package_name.is_empty() {
        Path::new(&norm_rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("main")
            .to_string()
    } else {
        package_name.clone()
    };

    Ok(GoFileExtraction {
        rel_path: norm_rel,
        package_name,
        package_line_span,
        module_name,
        build_meta: GoFileBuildMeta {
            is_test_file,
            is_external_test_pkg,
            build_constraints,
            filename_tags,
            has_build_constraint,
        },
        parse_status,
        parse_error_count,
        imports,
        symbols: raw_symbols,
        embeds,
        struct_fields,
        interface_assertions,
        type_refs,
        body_events,
        decl_type_params,
        capability: FileCapability {
            language: "go".to_string(),
            analysis_tier: 1,
            parse_status: parse_status.as_str().to_string(),
            symbol_resolution: sym_res_cap,
            call_graph: cg_cap,
            unresolved_references: 0,
        },
    })
}

fn extract_type_refs_from_type_shaped_node(node: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut dummy = Vec::new();
    walk_go_type_arg_expr(node, source, &mut dummy, MAX_BRANCH_EXPANSION_DEPTH);
    for ev in dummy {
        if let GoBodyEvent::TypeRef { type_expr, .. } = ev {
            out.push(type_expr);
        }
    }
    out
}

fn extract_impl_from_assertion(node: Node<'_>, source: &[u8]) -> Option<(String, bool, Vec<String>)> {
    match node.kind() {
        // (*MemStore)(nil) -> call_expression { function: parenthesized_expression(pointer_type(MemStore)) }
        // new(MemStore) -> call_expression { function: identifier("new"), arguments: [MemStore] }
        "call_expression" => {
            let fn_n = node.child_by_field_name("function")?;
            let fn_txt = clean_ws(node_text(fn_n, source));
            if fn_n.kind() == "identifier" && fn_txt == "new" {
                let args = node.child_by_field_name("arguments")?;
                let mut ac = args.walk();
                let arg0 = args.named_children(&mut ac).next()?;
                if !is_go_type_node_kind(arg0.kind()) && !is_type_shaped_special_arg(arg0, source) {
                    return None;
                }
                let raw = clean_ws(node_text(arg0, source));
                let impl_expr = extract_named_type_ref_allow_predeclared(&raw)?;
                let refs = extract_type_refs_from_type_shaped_node(arg0, source);
                return Some((impl_expr, true, refs));
            }
            let refs = extract_type_refs_from_type_shaped_node(fn_n, source);
            let impl_expr = extract_named_type_ref_allow_predeclared(&extract_type_expr_clean(fn_n, source))
                .or_else(|| {
                    let s = clean_ws(node_text(fn_n, source));
                    let inner = s.trim_start_matches('(').trim_end_matches(')').trim();
                    extract_named_type_ref_allow_predeclared(inner)
                })?;
            Some((impl_expr, false, refs))
        }
        "type_conversion_expression" => {
            let tn = node.child_by_field_name("type")?;
            let refs = extract_type_refs_from_type_shaped_node(tn, source);
            let s = extract_type_expr_clean(tn, source);
            let inner = s.trim_start_matches('(').trim_end_matches(')').trim();
            let impl_expr = extract_named_type_ref_allow_predeclared(inner)?;
            Some((impl_expr, false, refs))
        }
        "composite_literal" => {
            let tn = node.child_by_field_name("type")?;
            let refs = extract_type_refs_from_type_shaped_node(tn, source);
            let impl_expr = extract_named_type_ref_allow_predeclared(&extract_type_expr_clean(tn, source))?;
            Some((impl_expr, false, refs))
        }
        "unary_expression" => {
            let op = node.child_by_field_name("operand")?;
            extract_impl_from_assertion(op, source)
        }
        "parenthesized_expression" => {
            let inner = node.named_child(0)?;
            extract_impl_from_assertion(inner, source)
        }
        _ => {
            let refs = extract_type_refs_from_type_shaped_node(node, source);
            let impl_expr = extract_named_type_ref_allow_predeclared(&clean_ws(node_text(node, source)))?;
            Some((impl_expr, false, refs))
        }
    }
}
