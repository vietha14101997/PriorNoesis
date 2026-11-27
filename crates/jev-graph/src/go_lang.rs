use crate::ast_v2::{
    assign_sig_hashes, compute_go_ast_v2_reusing, SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use crate::FileCapability;
use jev_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoFunctionBodyEvents {
    pub enclosing_key: String,
    pub receiver_var: Option<String>,
    pub receiver_base_type: Option<String>,
    pub params: Vec<(String, String)>,
    pub events: Vec<GoBodyEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoFileExtraction {
    pub rel_path: String,
    pub package_name: String,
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
pub(crate) fn extract_named_type_ref(raw_type: &str) -> Option<String> {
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
    if s.is_empty()
        || s.contains(' ')
        || s.contains('{')
        || s.contains('(')
        || matches!(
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
        )
    {
        return None;
    }
    Some(s.to_string())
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

fn walk_go_expr(node: Node<'_>, source: &[u8], events: &mut Vec<GoBodyEvent>) {
    match node.kind() {
        "func_literal" => {
            events.push(GoBodyEvent::ScopeEnter);
            if let Some(plist) = node.child_by_field_name("parameters") {
                for (pname, ptype) in collect_params(plist, source) {
                    events.push(GoBodyEvent::TypeRef {
                        type_expr: ptype.clone(),
                        line: (plist.start_position().row + 1) as u32,
                    });
                    events.push(GoBodyEvent::LocalBind {
                        name: pname,
                        explicit_type: Some(ptype),
                        inferred_type: None,
                        is_func_literal: false,
                    });
                }
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_go_block(body, source, events);
            }
            events.push(GoBodyEvent::ScopeExit);
        }
        "call_expression" => {
            if let Some(fn_node) = node.child_by_field_name("function") {
                let callee = clean_ws(node_text(fn_node, source));
                if !callee.is_empty() {
                    events.push(GoBodyEvent::CallSite {
                        callee_expr: callee,
                        line: (fn_node.start_position().row + 1) as u32,
                    });
                }
                if fn_node.kind() == "selector_expression" {
                    if let Some(op) = fn_node.child_by_field_name("operand") {
                        walk_go_expr(op, source, events);
                    }
                } else if fn_node.kind() == "func_literal" {
                    walk_go_expr(fn_node, source, events);
                }
            }
            if let Some(args) = node.child_by_field_name("arguments") {
                let mut ac = args.walk();
                for arg in args.named_children(&mut ac) {
                    walk_go_expr(arg, source, events);
                }
            }
        }
        "composite_literal" => {
            if let Some(tn) = node.child_by_field_name("type") {
                events.push(GoBodyEvent::TypeRef {
                    type_expr: extract_type_expr_clean(tn, source),
                    line: (tn.start_position().row + 1) as u32,
                });
            }
            if let Some(body) = node.child_by_field_name("body") {
                let mut bc = body.walk();
                for ch in body.named_children(&mut bc) {
                    walk_go_expr(ch, source, events);
                }
            }
        }
        "keyed_element" => {
            // Only value side is an expression reference; key may be a field name
            let mut kc = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut kc).collect();
            if let Some(last) = children.last() {
                walk_go_expr(*last, source, events);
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
                walk_go_expr(op, source, events);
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
        "type_assertion_expression" | "type_conversion_expression" => {
            if let Some(tn) = node.child_by_field_name("type") {
                events.push(GoBodyEvent::TypeRef {
                    type_expr: extract_type_expr_clean(tn, source),
                    line: (tn.start_position().row + 1) as u32,
                });
            }
            let mut tc = node.walk();
            for ch in node.named_children(&mut tc) {
                if Some(ch) != node.child_by_field_name("type") {
                    walk_go_expr(ch, source, events);
                }
            }
        }
        _ => {
            let mut cc = node.walk();
            for ch in node.named_children(&mut cc) {
                walk_go_expr(ch, source, events);
            }
        }
    }
}

fn walk_go_stmt(node: Node<'_>, source: &[u8], events: &mut Vec<GoBodyEvent>) {
    match node.kind() {
        "block" => {
            events.push(GoBodyEvent::ScopeEnter);
            walk_go_block(node, source, events);
            events.push(GoBodyEvent::ScopeExit);
        }
        "short_var_declaration" => {
            // Evaluate RHS BEFORE binding LHS so `x := x()` sees outer `x` on RHS!
            let mut rhs_inferred: Vec<(Option<String>, bool)> = Vec::new();
            if let Some(right) = node.child_by_field_name("right") {
                let mut rc = right.walk();
                for expr in right.named_children(&mut rc) {
                    walk_go_expr(expr, source, events);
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
                    let explicit_t = ch
                        .child_by_field_name("type")
                        .map(|t| extract_type_expr_clean(t, source));
                    if let Some(ref et) = explicit_t {
                        events.push(GoBodyEvent::TypeRef {
                            type_expr: et.clone(),
                            line: (ch.start_position().row + 1) as u32,
                        });
                    }
                    let mut rhs_inferred: Vec<(Option<String>, bool)> = Vec::new();
                    if let Some(val) = ch.child_by_field_name("value") {
                        let mut rc = val.walk();
                        for expr in val.named_children(&mut rc) {
                            walk_go_expr(expr, source, events);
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
        "if_statement" | "for_statement" | "expression_switch_statement" | "type_switch_statement" => {
            events.push(GoBodyEvent::ScopeEnter);
            let mut sc = node.walk();
            for ch in node.named_children(&mut sc) {
                walk_go_stmt(ch, source, events);
            }
            events.push(GoBodyEvent::ScopeExit);
        }
        "statement_list" => {
            let mut sc = node.walk();
            for ch in node.named_children(&mut sc) {
                walk_go_stmt(ch, source, events);
            }
        }
        _ => {
            walk_go_expr(node, source, events);
        }
    }
}

fn walk_go_block(block: Node<'_>, source: &[u8], events: &mut Vec<GoBodyEvent>) {
    let mut c = block.walk();
    for ch in block.named_children(&mut c) {
        if ch.kind() == "statement_list" {
            let mut sc = ch.walk();
            for st in ch.named_children(&mut sc) {
                walk_go_stmt(st, source, events);
            }
        } else {
            walk_go_stmt(ch, source, events);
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

fn extract_leading_docstring(root: Node<'_>, decl_start_byte: usize, source: &[u8]) -> Option<String> {
    let mut lines = Vec::new();
    let mut c = root.walk();
    for ch in root.children(&mut c) {
        if ch.end_byte() > decl_start_byte {
            break;
        }
        if ch.kind() == "comment" {
            let txt = node_text(ch, source).trim();
            if !txt.starts_with("//go:build") && !txt.starts_with("// +build") {
                lines.push(txt.to_string());
            }
        } else if !ch.is_extra() {
            lines.clear();
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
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
    GO_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
    let norm_rel = normalize_go_rel_path(rel_path);
    let (is_test_file, filename_tags) = extract_filename_tags(&norm_rel);

    let parsed_tree: Option<Tree> = parser.and_then(|p| p.parse(source_bytes, None));
    let Some(tree) = parsed_tree else {
        return GoFileExtraction {
            rel_path: norm_rel,
            package_name: String::new(),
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
            capability: FileCapability {
                language: "go".to_string(),
                analysis_tier: 1,
                parse_status: "failed".to_string(),
                symbol_resolution: "ast_v2_local".to_string(),
                call_graph: "go_ast_v2_cross_file".to_string(),
                unresolved_references: 0,
            },
        };
    };

    let root = tree.root_node();
    let parse_error_count = count_syntax_errors(root);
    let parse_status = if parse_error_count == 0 {
        GoParseStatus::Ok
    } else {
        GoParseStatus::PartialError
    };

    let mut package_name = String::new();
    let mut build_constraints = Vec::new();
    let mut seen_pkg = false;
    let mut imports = Vec::new();
    let mut raw_symbols: Vec<GoSymbol> = Vec::new();
    let mut sig_candidates: Vec<SigCandidate> = Vec::new();
    let mut embeds = Vec::new();
    let mut struct_fields = Vec::new();
    let mut interface_assertions = Vec::new();
    let mut type_refs = Vec::new();
    let mut body_events = Vec::new();

    let mut cursor = root.walk();
    let mut ast_cursor = root.walk();
    let mut ast_buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);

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
                let mut pc = ch.walk();
                for pchild in ch.named_children(&mut pc) {
                    if pchild.kind() == "package_identifier" {
                        package_name = node_text(pchild, source_bytes).trim().to_string();
                    }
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
                let fp = compute_go_ast_v2_reusing(ch, source_bytes, &mut ast_cursor, &mut ast_buf)
                    .ok();
                let params = ch
                    .child_by_field_name("parameters")
                    .map(|p| collect_params(p, source_bytes))
                    .unwrap_or_default();
                let ret = ch
                    .child_by_field_name("result")
                    .map(|r| extract_type_expr_clean(r, source_bytes));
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
                    docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes),
                    exported: is_go_exported(
                        raw_symbols.get(idx).map_or("", |s| s.name.as_str()),
                    ),
                    receiver_base_type: None,
                    receiver_is_pointer: false,
                    return_type: ret.clone(),
                    has_build_constraint: !build_constraints.is_empty() || !filename_tags.is_empty(),
                });
                raw_symbols[idx].exported = is_go_exported(&raw_symbols[idx].name);

                let mut events = Vec::new();
                for (_, pt) in &params {
                    events.push(GoBodyEvent::TypeRef {
                        type_expr: pt.clone(),
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
                if let Some(ref rt) = ret {
                    events.push(GoBodyEvent::TypeRef {
                        type_expr: rt.clone(),
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_go_block(body, source_bytes, &mut events);
                }
                body_events.push(GoFunctionBodyEvents {
                    enclosing_key: String::new(), // populated after sig_hashes
                    receiver_var: None,
                    receiver_base_type: None,
                    params,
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
                for rdecl in recv_list.named_children(&mut rc) {
                    if rdecl.kind() == "parameter_declaration" {
                        if let Some(rn) = rdecl.child_by_field_name("name") {
                            let rv = node_text(rn, source_bytes).trim();
                            if !rv.is_empty() && rv != "_" {
                                recv_var = Some(rv.to_string());
                            }
                        }
                        if let Some(rt) = rdecl.child_by_field_name("type") {
                            (recv_base, recv_ptr) = strip_receiver_base_type(rt, source_bytes);
                        }
                    }
                }
                let Some(container) = recv_base.clone() else {
                    continue;
                };
                let has_err = ch.has_error() || ch.is_missing();
                let fp = compute_go_ast_v2_reusing(ch, source_bytes, &mut ast_cursor, &mut ast_buf)
                    .ok();
                let params = ch
                    .child_by_field_name("parameters")
                    .map(|p| collect_params(p, source_bytes))
                    .unwrap_or_default();
                let ret = ch
                    .child_by_field_name("result")
                    .map(|r| extract_type_expr_clean(r, source_bytes));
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
                    docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes),
                    exported: is_go_exported(&name),
                    receiver_base_type: Some(container.clone()),
                    receiver_is_pointer: recv_ptr,
                    return_type: ret.clone(),
                    has_build_constraint: !build_constraints.is_empty() || !filename_tags.is_empty(),
                });

                let mut events = Vec::new();
                for (_, pt) in &params {
                    events.push(GoBodyEvent::TypeRef {
                        type_expr: pt.clone(),
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
                if let Some(ref rt) = ret {
                    events.push(GoBodyEvent::TypeRef {
                        type_expr: rt.clone(),
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_go_block(body, source_bytes, &mut events);
                }
                body_events.push(GoFunctionBodyEvents {
                    enclosing_key: String::new(),
                    receiver_var: recv_var,
                    receiver_base_type: recv_base,
                    params,
                    events,
                });
            }
            "type_declaration" => {
                seen_pkg = true;
                let mut tc = ch.walk();
                for spec in ch.named_children(&mut tc) {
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
                            &mut ast_cursor,
                            &mut ast_buf,
                        )
                        .ok();
                        let sym_key = make_symbol_key(&norm_rel, None, &name, kind);
                        let sym_key_str = sym_key.to_canonical_string();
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
                            docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes),
                            exported: is_go_exported(&name),
                            receiver_base_type: None,
                            receiver_is_pointer: false,
                            return_type: None,
                            has_build_constraint: !build_constraints.is_empty()
                                || !filename_tags.is_empty(),
                        });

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
                                            type_refs.push(GoTypeRefSite {
                                                enclosing_symbol: Some(sym_key_str.clone()),
                                                type_expr: ft_str,
                                                line,
                                            });
                                        }
                                    }
                                }
                            }
                        } else if t_node.kind() == "interface_type" {
                            let mut ic = t_node.walk();
                            for ich in t_node.named_children(&mut ic) {
                                match ich.kind() {
                                    "type_elem" => {
                                        let emb = clean_ws(node_text(ich, source_bytes));
                                        if !emb.is_empty() {
                                            embeds.push(GoEmbedEdgeSpec {
                                                owner_name: name.clone(),
                                                owner_kind: "interface".to_string(),
                                                embedded_type_expr: emb,
                                                line: (ich.start_position().row + 1) as u32,
                                            });
                                        }
                                    }
                                    "method_elem" => {
                                        if let Some(mn) = ich.child_by_field_name("name") {
                                            let mname = node_text(mn, source_bytes).trim().to_string();
                                            if !mname.is_empty() && mname != "_" {
                                                let m_fp = compute_go_ast_v2_reusing(
                                                    ich,
                                                    source_bytes,
                                                    &mut ast_cursor,
                                                    &mut ast_buf,
                                                )
                                                .ok();
                                                let ret = ich
                                                    .child_by_field_name("result")
                                                    .map(|r| extract_type_expr_clean(r, source_bytes));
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
                                                    key: make_symbol_key(
                                                        &norm_rel,
                                                        Some(&name),
                                                        &mname,
                                                        "method",
                                                    ),
                                                    name: mname.clone(),
                                                    container: Some(name.clone()),
                                                    qualified_name: format!("{name}.{mname}"),
                                                    kind: "method".to_string(),
                                                    start_line: (ich.start_position().row + 1) as u32,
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
                            type_refs.push(GoTypeRefSite {
                                enclosing_symbol: Some(sym_key_str),
                                type_expr: extract_type_expr_clean(t_node, source_bytes),
                                line: (t_node.start_position().row + 1) as u32,
                            });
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
                            docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes),
                            exported: is_go_exported(&name),
                            receiver_base_type: None,
                            receiver_is_pointer: false,
                            return_type: None,
                            has_build_constraint: !build_constraints.is_empty()
                                || !filename_tags.is_empty(),
                        });
                        if let Some(t_node) = spec.child_by_field_name("type") {
                            type_refs.push(GoTypeRefSite {
                                enclosing_symbol: Some(sym_key_str),
                                type_expr: extract_type_expr_clean(t_node, source_bytes),
                                line: (t_node.start_position().row + 1) as u32,
                            });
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
                let mut dc = ch.walk();
                for spec in ch.named_children(&mut dc) {
                    if spec.kind() != spec_kind {
                        continue;
                    }
                    let explicit_t = spec
                        .child_by_field_name("type")
                        .map(|t| extract_type_expr_clean(t, source_bytes));
                    let mut nc = spec.walk();
                    let names: Vec<Node<'_>> =
                        spec.children_by_field_name("name", &mut nc).collect();

                    // Capture explicit interface assertions `var _ Store = (*MemStore)(nil)`
                    if decl_kind == "var"
                        && names.len() == 1
                        && node_text(names[0], source_bytes).trim() == "_"
                    {
                        if let (Some(iface_t), Some(val_list)) =
                            (explicit_t.as_ref(), spec.child_by_field_name("value"))
                        {
                            let first_val_opt = {
                                let mut vc = val_list.walk();
                                let first = val_list.named_children(&mut vc).next();
                                first
                            };
                            if let Some(first_val) = first_val_opt {
                                let impl_raw = extract_impl_from_assertion(first_val, source_bytes);
                                if let Some(impl_expr) = impl_raw {
                                    interface_assertions.push(GoExplicitIfaceAssertion {
                                        iface_expr: iface_t.clone(),
                                        impl_expr,
                                        line: (spec.start_position().row + 1) as u32,
                                    });
                                }
                            }
                        }
                        continue;
                    }

                    let fp = compute_go_ast_v2_reusing(
                        spec,
                        source_bytes,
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
                            docstring: extract_leading_docstring(root, ch.start_byte(), source_bytes),
                            exported: is_go_exported(&name),
                            receiver_base_type: None,
                            receiver_is_pointer: false,
                            return_type: explicit_t.clone(),
                            has_build_constraint: !build_constraints.is_empty()
                                || !filename_tags.is_empty(),
                        });
                        if let Some(ref et) = explicit_t {
                            type_refs.push(GoTypeRefSite {
                                enclosing_symbol: Some(sym_key_str),
                                type_expr: et.clone(),
                                line: (spec.start_position().row + 1) as u32,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let sig_res = assign_sig_hashes(&sig_candidates);
    for (idx, (sh, is_ord)) in sig_res.into_iter().enumerate() {
        raw_symbols[idx].key.sig_hash = sh;
        if is_ord {
            raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
        }
    }

    // Backfill enclosing_key for function/method body events
    let mut fn_idx = 0usize;
    for sym in &raw_symbols {
        if matches!(sym.kind.as_str(), "function" | "method") && sym.container.as_deref().is_none_or(|_| sym.kind == "function" || body_events.get(fn_idx).is_some_and(|b| b.receiver_base_type.is_some())) {
            if let Some(be) = body_events.get_mut(fn_idx) {
                if be.receiver_base_type == sym.receiver_base_type {
                    be.enclosing_key = sym.key.to_canonical_string();
                    fn_idx += 1;
                }
            }
        }
    }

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

    let _ = BTreeSet::<String>::new();
    GoFileExtraction {
        rel_path: norm_rel,
        package_name,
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
        capability: FileCapability {
            language: "go".to_string(),
            analysis_tier: 1,
            parse_status: parse_status.as_str().to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "go_ast_v2_cross_file".to_string(),
            unresolved_references: 0,
        },
    }
}

fn extract_impl_from_assertion(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        // (*MemStore)(nil) -> call_expression { function: parenthesized_expression(pointer_type(MemStore)) }
        "call_expression" => {
            let fn_n = node.child_by_field_name("function")?;
            extract_named_type_ref(&extract_type_expr_clean(fn_n, source))
                .or_else(|| {
                    let s = clean_ws(node_text(fn_n, source));
                    let inner = s.trim_start_matches('(').trim_end_matches(')').trim();
                    extract_named_type_ref(inner)
                })
        }
        "composite_literal" => {
            let tn = node.child_by_field_name("type")?;
            extract_named_type_ref(&extract_type_expr_clean(tn, source))
        }
        "unary_expression" => {
            let op = node.child_by_field_name("operand")?;
            extract_impl_from_assertion(op, source)
        }
        "parenthesized_expression" => {
            let inner = node.named_child(0)?;
            extract_impl_from_assertion(inner, source)
        }
        _ => extract_named_type_ref(&clean_ws(node_text(node, source))),
    }
}
