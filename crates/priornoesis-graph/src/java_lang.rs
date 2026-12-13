use crate::partition_driver::{count_extraction_rows, count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::ResourceBudgetError;
use crate::ast_v2::{
    assign_sig_hashes_admitted, compute_java_ast_v2_reusing, has_java_parse_error_in_subtree_or_scope,
    JavaAstContext, SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tree_sitter::{Node, Parser, Tree};

static JAVA_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static JAVA_FILE_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JavaParseStats {
    pub parser_inits: u64,
    pub file_parse_calls: u64,
}

pub fn reset_java_parse_stats() {
    JAVA_PARSER_INITS.store(0, Ordering::SeqCst);
    JAVA_FILE_PARSE_CALLS.store(0, Ordering::SeqCst);
}

pub fn java_parse_stats() -> JavaParseStats {
    JavaParseStats {
        parser_inits: JAVA_PARSER_INITS.load(Ordering::SeqCst),
        file_parse_calls: JAVA_FILE_PARSE_CALLS.load(Ordering::SeqCst),
    }
}

#[cfg(test)]
thread_local! {
    static JAVA_THREAD_PARSER_INITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static JAVA_THREAD_FILE_PARSE_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_java_thread_parse_stats() {
    JAVA_THREAD_PARSER_INITS.with(|c| c.set(0));
    JAVA_THREAD_FILE_PARSE_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
fn java_thread_parse_stats() -> JavaParseStats {
    JavaParseStats {
        parser_inits: JAVA_THREAD_PARSER_INITS.with(|c| c.get()),
        file_parse_calls: JAVA_THREAD_FILE_PARSE_CALLS.with(|c| c.get()),
    }
}

pub fn new_java_parser() -> Option<Parser> {
    JAVA_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    JAVA_THREAD_PARSER_INITS.with(|c| c.set(c.get() + 1));
    let mut parser = Parser::new();
    let lang_obj = tree_sitter_java::LANGUAGE.into();
    parser.set_language(&lang_obj).ok()?;
    Some(parser)
}

pub fn normalize_java_rel_path(rel_path: &str) -> String {
    let norm = rel_path.trim().replace('\\', "/");
    norm.strip_prefix("./").unwrap_or(&norm).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl JavaParseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaVisibility {
    Public,
    Protected,
    PackagePrivate,
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaModifiers {
    pub visibility: JavaVisibility,
    pub is_static: bool,
    pub is_final: bool,
    pub is_abstract: bool,
    pub is_default: bool,
    pub is_sealed: bool,
    pub is_non_sealed: bool,
    pub annotations: Vec<String>,
}

impl Default for JavaModifiers {
    fn default() -> Self {
        Self {
            visibility: JavaVisibility::PackagePrivate,
            is_static: false,
            is_final: false,
            is_abstract: false,
            is_default: false,
            is_sealed: false,
            is_non_sealed: false,
            annotations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaTypeParamSpec {
    pub name: String,
    pub bounds: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaTypeSpec {
    pub normalized_source: String,
    pub base_raw_type: String,
    pub is_primitive: bool,
    pub array_dims: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaParamSpec {
    pub name: Option<String>,
    pub ty: JavaTypeSpec,
    pub is_varargs: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaCallableMeta {
    pub params: Vec<JavaParamSpec>,
    pub is_varargs: bool,
    pub is_compact_record_constructor: bool,
    pub return_type: Option<JavaTypeSpec>,
    pub normalized_full_sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaImportSpec {
    pub raw_path: String,
    pub is_static: bool,
    pub is_wildcard: bool,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaJpmsRequires {
    pub module_name: String,
    pub is_transitive: bool,
    pub is_static: bool,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaJpmsExports {
    pub package_name: String,
    pub to_modules: Vec<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaJpmsModuleInfo {
    pub module_name: String,
    pub is_open: bool,
    pub requires: Vec<JavaJpmsRequires>,
    pub exports: Vec<JavaJpmsExports>,
    pub opens: Vec<JavaJpmsExports>,
    pub uses: Vec<String>,
    pub provides: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaHeritageKind {
    ExtendsClass,
    ImplementsInterface,
    ExtendsInterface,
    Permits,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaHeritageSpec {
    pub owner_qualified_name: String,
    pub kind: JavaHeritageKind,
    pub target_type: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct JavaTypeRefSite {
    pub enclosing_symbol: Option<String>,
    pub type_expr: String,
    pub is_annotation: bool,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JavaCallReceiver {
    Implicit,
    This,
    Super,
    ExprName(String),
    FieldAccess { base: String, field: String },
    ConstructorOf(String),
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JavaArgExpr {
    IntLit,
    LongLit,
    FloatLit,
    DoubleLit,
    BoolLit,
    CharLit,
    StringLit,
    NullLit,
    ArrayCreation { elem_type: String, dims: u8 },
    Ident(String),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JavaBodyEvent {
    ScopeEnter,
    ScopeExit,
    LocalBind {
        name: String,
        type_expr: String,
    },
    MethodCall {
        receiver: JavaCallReceiver,
        method_name: String,
        args: Vec<JavaArgExpr>,
        line: u32,
    },
    ConstructorCall {
        target_type: String,
        is_anonymous: bool,
        args: Vec<JavaArgExpr>,
        line: u32,
    },
    MethodRef {
        target: String,
        method_name: String,
        line: u32,
    },
    FieldRef {
        receiver: JavaCallReceiver,
        field_name: String,
        line: u32,
    },
    TypeRef {
        type_expr: String,
        line: u32,
    },
    UnsupportedScopeBarrier {
        kind: String,
        line: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JavaCallableBodyEvents {
    pub enclosing_key: String,
    pub owner_type_qname: String,
    pub is_static: bool,
    pub events: Vec<JavaBodyEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JavaSymbol {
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
    pub stmt_end_byte: usize,
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
    pub docstring: Option<String>,
    pub modifiers: JavaModifiers,
    pub type_params: Vec<JavaTypeParamSpec>,
    pub callable: Option<JavaCallableMeta>,
    pub field_type: Option<JavaTypeSpec>,
    pub record_components: Vec<JavaParamSpec>,
    pub erased_collision_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JavaFileExtraction {
    pub rel_path: String,
    pub package_name: Option<String>,
    pub is_module_info: bool,
    pub is_package_info: bool,
    pub jpms_module: Option<JavaJpmsModuleInfo>,
    pub imports: Vec<JavaImportSpec>,
    pub symbols: Vec<JavaSymbol>,
    pub heritage: Vec<JavaHeritageSpec>,
    pub type_refs: Vec<JavaTypeRefSite>,
    pub body_events: Vec<JavaCallableBodyEvents>,
    pub parse_status: JavaParseStatus,
    pub parse_error_count: u32,
    pub has_wildcard_import: bool,
    pub body_fp: String,
    pub resolution_fp: String,
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    source
        .get(node.start_byte()..node.end_byte())
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("")
}

fn count_parse_errors(root: Node<'_>) -> u32 {
    let mut count = 0u32;
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.is_error() || node.is_missing() {
            count += 1;
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return count;
            }
        }
    }
}

fn extract_leading_javadoc(parent: Node<'_>, target_start_byte: usize, source: &[u8]) -> Option<String> {
    let mut cursor = parent.walk();
    let mut last_comment: Option<Node<'_>> = None;
    for ch in parent.children(&mut cursor) {
        if ch.start_byte() >= target_start_byte {
            break;
        }
        if matches!(ch.kind(), "block_comment" | "line_comment") {
            last_comment = Some(ch);
        } else {
            last_comment = None;
        }
    }
    let c = last_comment?;
    if c.kind() != "block_comment" {
        return None;
    }
    let txt = node_text(c, source).trim();
    if !txt.starts_with("/**") {
        return None;
    }
    Some(txt.to_string())
}

fn count_dimensions_node(dim_node: Node<'_>) -> u8 {
    let mut count = 0usize;
    let mut cur = dim_node.walk();
    for ch in dim_node.children(&mut cur) {
        if !ch.is_named() && ch.kind() == "[" {
            count += 1;
        }
    }
    count.min(u8::MAX as usize) as u8
}

fn normalize_type_inner(node: Node<'_>, source: &[u8]) -> (String, String, bool, u8) {
    match node.kind() {
        "integral_type" | "floating_point_type" | "boolean_type" | "void_type" => {
            let kw = node_text(node, source).trim().to_string();
            (kw.clone(), kw, true, 0)
        }
        "type_identifier" => {
            let id = node_text(node, source).trim().to_string();
            (id.clone(), id, false, 0)
        }
        "annotated_type" => {
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if !matches!(
                    ch.kind(),
                    "annotation" | "marker_annotation" | "line_comment" | "block_comment"
                ) {
                    return normalize_type_inner(ch, source, );
                }
            }
            (String::new(), String::new(), false, 0)
        }
        "array_type" => {
            let dims = node
                .child_by_field_name("dimensions")
                .map(count_dimensions_node)
                .unwrap_or(1);
            if let Some(elem) = node.child_by_field_name("element") {
                let (ns, raw, prim, edims) = normalize_type_inner(elem, source);
                (ns, raw, prim, edims.saturating_add(dims))
            } else {
                (String::new(), String::new(), false, dims)
            }
        }
        "generic_type" => {
            let mut base_ns = String::new();
            let mut base_raw = String::new();
            let mut args = Vec::new();
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "type_arguments" {
                    let mut acur = ch.walk();
                    for arg in ch.named_children(&mut acur) {
                        if !matches!(arg.kind(), "line_comment" | "block_comment") {
                            let sp = normalize_java_type_node(arg, source, 0);
                            if !sp.normalized_source.is_empty() {
                                args.push(sp.normalized_source);
                            }
                        }
                    }
                } else if !matches!(ch.kind(), "line_comment" | "block_comment") {
                    let (ns, raw, _, _) = normalize_type_inner(ch, source);
                    base_ns = ns;
                    base_raw = raw;
                }
            }
            let full = if args.is_empty() {
                base_ns
            } else {
                format!("{base_ns}<{}>", args.join(","))
            };
            (full, base_raw, false, 0)
        }
        "scoped_type_identifier" => {
            let mut ns_parts = Vec::new();
            let mut raw_parts = Vec::new();
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if matches!(
                    ch.kind(),
                    "annotation" | "marker_annotation" | "line_comment" | "block_comment"
                ) {
                    continue;
                }
                let (ns, raw, _, _) = normalize_type_inner(ch, source);
                if !ns.is_empty() {
                    ns_parts.push(ns);
                }
                if !raw.is_empty() {
                    raw_parts.push(raw);
                }
            }
            (ns_parts.join("."), raw_parts.join("."), false, 0)
        }
        "wildcard" => {
            let mut bound_kind: Option<&str> = None;
            let mut bound_type: Option<String> = None;
            let mut cursor = node.walk();
            for ch in node.children(&mut cursor) {
                match ch.kind() {
                    "extends" => bound_kind = Some("extends"),
                    "super" => bound_kind = Some("super"),
                    "annotation" | "marker_annotation" | "line_comment" | "block_comment" | "?" => {}
                    _ if ch.is_named() => {
                        let sp = normalize_java_type_node(ch, source, 0);
                        if !sp.normalized_source.is_empty() {
                            bound_type = Some(sp.normalized_source);
                        }
                    }
                    _ => {}
                }
            }
            let ns = match (bound_kind, bound_type) {
                (Some(bk), Some(bt)) => format!("? {bk} {bt}"),
                _ => "?".to_string(),
            };
            (ns, "?".to_string(), false, 0)
        }
        _ => {
            let txt = node_text(node, source)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            (txt.clone(), txt, false, 0)
        }
    }
}

pub fn normalize_java_type_node(node: Node<'_>, source: &[u8], extra_dims: u8) -> JavaTypeSpec {
    let (base_ns, base_raw, is_primitive, base_dims) = normalize_type_inner(node, source);
    let total_dims = base_dims.saturating_add(extra_dims);
    let normalized_source = if total_dims > 0 && !base_ns.is_empty() {
        format!("{base_ns}{}", "[]".repeat(total_dims as usize))
    } else {
        base_ns
    };
    JavaTypeSpec {
        normalized_source,
        base_raw_type: base_raw,
        is_primitive,
        array_dims: total_dims,
    }
}

fn extract_modifiers(decl_node: Node<'_>, source: &[u8], inside_interface: bool) -> JavaModifiers {
    let mut out = JavaModifiers::default();
    if inside_interface {
        out.visibility = JavaVisibility::Public;
    }
    let mut cursor = decl_node.walk();
    for ch in decl_node.children(&mut cursor) {
        match ch.kind() {
            "modifiers" => {
                let mut mcur = ch.walk();
                for m in ch.children(&mut mcur) {
                    match m.kind() {
                        "public" => out.visibility = JavaVisibility::Public,
                        "protected" => out.visibility = JavaVisibility::Protected,
                        "private" => out.visibility = JavaVisibility::Private,
                        "static" => out.is_static = true,
                        "final" => out.is_final = true,
                        "abstract" => out.is_abstract = true,
                        "default" => out.is_default = true,
                        "sealed" => out.is_sealed = true,
                        "non-sealed" => out.is_non_sealed = true,
                        "annotation" | "marker_annotation" => {
                            out.annotations.push(node_text(m, source).trim().to_string());
                        }
                        _ => {}
                    }
                }
            }
            "annotation" | "marker_annotation" => {
                out.annotations.push(node_text(ch, source).trim().to_string());
            }
            _ => {}
        }
    }
    out
}

fn extract_type_parameters(decl_node: Node<'_>, source: &[u8]) -> Vec<JavaTypeParamSpec> {
    let Some(tps) = decl_node.child_by_field_name("type_parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = tps.walk();
    for tp in tps.named_children(&mut cursor) {
        if tp.kind() != "type_parameter" {
            continue;
        }
        let mut name = String::new();
        let mut bounds = Vec::new();
        let mut tcur = tp.walk();
        for ch in tp.named_children(&mut tcur) {
            match ch.kind() {
                "type_identifier" => {
                    name = node_text(ch, source).trim().to_string();
                }
                "type_bound" => {
                    let mut bcur = ch.walk();
                    for b in ch.named_children(&mut bcur) {
                        if !matches!(b.kind(), "line_comment" | "block_comment") {
                            let sp = normalize_java_type_node(b, source, 0);
                            if !sp.base_raw_type.is_empty() {
                                bounds.push(sp.base_raw_type);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !name.is_empty() {
            out.push(JavaTypeParamSpec { name, bounds });
        }
    }
    out
}

fn extract_formal_parameters(params_node: Node<'_>, source: &[u8]) -> (Vec<JavaParamSpec>, bool) {
    let mut params = Vec::new();
    let mut has_varargs = false;
    let mut cursor = params_node.walk();
    for ch in params_node.named_children(&mut cursor) {
        match ch.kind() {
            "receiver_parameter" => {
                // JLS §8.4.1: receiver parameter is not part of method signature.
            }
            "formal_parameter" => {
                let extra_dims = ch
                    .child_by_field_name("dimensions")
                    .map(count_dimensions_node)
                    .unwrap_or(0);
                let ty = ch
                    .child_by_field_name("type")
                    .map(|t| normalize_java_type_node(t, source, extra_dims))
                    .unwrap_or(JavaTypeSpec {
                        normalized_source: String::new(),
                        base_raw_type: String::new(),
                        is_primitive: false,
                        array_dims: extra_dims,
                    });
                let name = ch
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source).trim().to_string())
                    .filter(|s| !s.is_empty());
                params.push(JavaParamSpec {
                    name,
                    ty,
                    is_varargs: false,
                });
            }
            "spread_parameter" => {
                has_varargs = true;
                let mut type_node: Option<Node<'_>> = None;
                let mut decl_node: Option<Node<'_>> = None;
                let mut scur = ch.walk();
                for sub in ch.named_children(&mut scur) {
                    match sub.kind() {
                        "modifiers" | "annotation" | "marker_annotation" | "line_comment"
                        | "block_comment" => {}
                        "variable_declarator" => decl_node = Some(sub),
                        _ if type_node.is_none() => type_node = Some(sub),
                        _ => {}
                    }
                }
                let decl_dims = decl_node
                    .and_then(|d| d.child_by_field_name("dimensions"))
                    .map(count_dimensions_node)
                    .unwrap_or(0);
                let ty = type_node
                    .map(|t| normalize_java_type_node(t, source, decl_dims.saturating_add(1)))
                    .unwrap_or(JavaTypeSpec {
                        normalized_source: String::new(),
                        base_raw_type: String::new(),
                        is_primitive: false,
                        array_dims: decl_dims.saturating_add(1),
                    });
                let name = decl_node
                    .and_then(|d| d.child_by_field_name("name"))
                    .map(|n| node_text(n, source).trim().to_string())
                    .filter(|s| !s.is_empty());
                params.push(JavaParamSpec {
                    name,
                    ty,
                    is_varargs: true,
                });
            }
            _ => {}
        }
    }
    (params, has_varargs)
}

fn format_full_sig(params: &[JavaParamSpec]) -> String {
    let joined = params
        .iter()
        .map(|p| p.ty.normalized_source.as_str())
        .collect::<Vec<_>>()
        .join(",");
    format!("params:({joined})")
}

fn extract_heritage_for_type(
    decl_node: Node<'_>,
    owner_qname: &str,
    source: &[u8],
    out: &mut Vec<JavaHeritageSpec>,
) {
    if let Some(sc) = decl_node.child_by_field_name("superclass") {
        let mut cur = sc.walk();
        for ch in sc.named_children(&mut cur) {
            if !matches!(ch.kind(), "line_comment" | "block_comment") {
                let sp = normalize_java_type_node(ch, source, 0);
                if !sp.normalized_source.is_empty() {
                    out.push(JavaHeritageSpec {
                        owner_qualified_name: owner_qname.to_string(),
                        kind: JavaHeritageKind::ExtendsClass,
                        target_type: sp.normalized_source,
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
            }
        }
    }
    if let Some(si) = decl_node.child_by_field_name("interfaces") {
        let mut cur = si.walk();
        for tl in si.named_children(&mut cur) {
            if tl.kind() == "type_list" {
                let mut tcur = tl.walk();
                for ch in tl.named_children(&mut tcur) {
                    if !matches!(ch.kind(), "line_comment" | "block_comment") {
                        let sp = normalize_java_type_node(ch, source, 0);
                        if !sp.normalized_source.is_empty() {
                            out.push(JavaHeritageSpec {
                                owner_qualified_name: owner_qname.to_string(),
                                kind: JavaHeritageKind::ImplementsInterface,
                                target_type: sp.normalized_source,
                                line: (ch.start_position().row + 1) as u32,
                            });
                        }
                    }
                }
            }
        }
    }
    if decl_node.kind() == "interface_declaration" {
        let mut cur = decl_node.walk();
        for ch in decl_node.named_children(&mut cur) {
            if ch.kind() == "extends_interfaces" {
                let mut ecur = ch.walk();
                for tl in ch.named_children(&mut ecur) {
                    if tl.kind() == "type_list" {
                        let mut tcur = tl.walk();
                        for t in tl.named_children(&mut tcur) {
                            if !matches!(t.kind(), "line_comment" | "block_comment") {
                                let sp = normalize_java_type_node(t, source, 0);
                                if !sp.normalized_source.is_empty() {
                                    out.push(JavaHeritageSpec {
                                        owner_qualified_name: owner_qname.to_string(),
                                        kind: JavaHeritageKind::ExtendsInterface,
                                        target_type: sp.normalized_source,
                                        line: (t.start_position().row + 1) as u32,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(pm) = decl_node.child_by_field_name("permits") {
        let mut cur = pm.walk();
        for ch in pm.named_children(&mut cur) {
            if ch.kind() == "type_list" {
                let mut tcur = ch.walk();
                for t in tl_children_safe(ch) {
                    let _ = t;
                }
                for t in ch.named_children(&mut tcur) {
                    if !matches!(t.kind(), "line_comment" | "block_comment") {
                        let sp = normalize_java_type_node(t, source, 0);
                        if !sp.normalized_source.is_empty() {
                            out.push(JavaHeritageSpec {
                                owner_qualified_name: owner_qname.to_string(),
                                kind: JavaHeritageKind::Permits,
                                target_type: sp.normalized_source,
                                line: (t.start_position().row + 1) as u32,
                            });
                        }
                    }
                }
            } else if !matches!(ch.kind(), "line_comment" | "block_comment" | "permits") {
                let sp = normalize_java_type_node(ch, source, 0);
                if !sp.normalized_source.is_empty() {
                    out.push(JavaHeritageSpec {
                        owner_qualified_name: owner_qname.to_string(),
                        kind: JavaHeritageKind::Permits,
                        target_type: sp.normalized_source,
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
            }
        }
    }
}

fn tl_children_safe(_: Node<'_>) -> std::iter::Empty<Node<'_>> {
    std::iter::empty()
}

fn extract_jpms_module(mod_node: Node<'_>, source: &[u8]) -> Option<JavaJpmsModuleInfo> {
    let name_node = mod_node.child_by_field_name("name")?;
    let module_name = node_text(name_node, source).trim().to_string();
    if module_name.is_empty() {
        return None;
    }
    let mut is_open = false;
    let mut cur = mod_node.walk();
    for ch in mod_node.children(&mut cur) {
        if ch.kind() == "open" {
            is_open = true;
        }
    }
    let mut info = JavaJpmsModuleInfo {
        module_name,
        is_open,
        requires: Vec::new(),
        exports: Vec::new(),
        opens: Vec::new(),
        uses: Vec::new(),
        provides: Vec::new(),
    };
    let Some(body) = mod_node.child_by_field_name("body") else {
        return Some(info);
    };
    let mut bcur = body.walk();
    for dir in body.named_children(&mut bcur) {
        let line = (dir.start_position().row + 1) as u32;
        match dir.kind() {
            "requires_module_directive" => {
                let Some(m) = dir.child_by_field_name("module") else {
                    continue;
                };
                let mut is_transitive = false;
                let mut is_static = false;
                let mut mcur = dir.walk();
                for mc in dir.children_by_field_name("modifiers", &mut mcur) {
                    let txt = node_text(mc, source).trim();
                    if txt == "transitive" {
                        is_transitive = true;
                    } else if txt == "static" {
                        is_static = true;
                    }
                }
                info.requires.push(JavaJpmsRequires {
                    module_name: node_text(m, source).trim().to_string(),
                    is_transitive,
                    is_static,
                    line,
                });
            }
            "exports_module_directive" | "opens_module_directive" => {
                let Some(pkg) = dir.child_by_field_name("package") else {
                    continue;
                };
                let mut to_modules = Vec::new();
                let mut mcur = dir.walk();
                for mc in dir.children_by_field_name("modules", &mut mcur) {
                    let txt = node_text(mc, source).trim().to_string();
                    if !txt.is_empty() {
                        to_modules.push(txt);
                    }
                }
                let spec = JavaJpmsExports {
                    package_name: node_text(pkg, source).trim().to_string(),
                    to_modules,
                    line,
                };
                if dir.kind() == "exports_module_directive" {
                    info.exports.push(spec);
                } else {
                    info.opens.push(spec);
                }
            }
            "uses_module_directive" => {
                if let Some(t) = dir.child_by_field_name("type") {
                    let txt = node_text(t, source).trim().to_string();
                    if !txt.is_empty() {
                        info.uses.push(txt);
                    }
                }
            }
            "provides_module_directive" => {
                if let Some(prov) = dir.child_by_field_name("provided") {
                    let provided = node_text(prov, source).trim().to_string();
                    let mut providers = Vec::new();
                    let mut pcur = dir.walk();
                    for pr in dir.children_by_field_name("provider", &mut pcur) {
                        let txt = node_text(pr, source).trim().to_string();
                        if !txt.is_empty() {
                            providers.push(txt);
                        }
                    }
                    info.provides.push((provided, providers));
                }
            }
            _ => {}
        }
    }
    Some(info)
}

#[derive(Debug, Clone)]
enum ErasedParam {
    Primitive { name: String, dims: u8 },
    Ref { raw_name: String, dims: u8 },
    Indeterminate,
}

fn compute_erased_params(
    callable: &JavaCallableMeta,
    in_scope_type_params: &BTreeMap<String, Vec<String>>,
    has_param_error: bool,
) -> Vec<ErasedParam> {
    if has_param_error {
        return vec![ErasedParam::Indeterminate];
    }
    callable
        .params
        .iter()
        .map(|p| {
            if p.ty.is_primitive {
                return ErasedParam::Primitive {
                    name: p.ty.base_raw_type.clone(),
                    dims: p.ty.array_dims,
                };
            }
            let mut cur = p.ty.base_raw_type.as_str();
            if cur.is_empty() || cur == "?" {
                return ErasedParam::Indeterminate;
            }
            let mut seen = BTreeSet::new();
            let mut steps = 0usize;
            while let Some(bounds) = in_scope_type_params.get(cur) {
                if !seen.insert(cur) || steps > in_scope_type_params.len() {
                    return ErasedParam::Indeterminate;
                }
                steps += 1;
                if let Some(first) = bounds.first() {
                    if first.is_empty() {
                        return ErasedParam::Indeterminate;
                    }
                    cur = first.as_str();
                } else {
                    return ErasedParam::Ref {
                        raw_name: "Object".to_string(),
                        dims: p.ty.array_dims,
                    };
                }
            }
            ErasedParam::Ref {
                raw_name: cur.to_string(),
                dims: p.ty.array_dims,
            }
        })
        .collect()
}

fn raw_ref_names_may_alias(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

fn erased_params_may_collide(a: &[ErasedParam], b: &[ErasedParam]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (pa, pb) in a.iter().zip(b.iter()) {
        match (pa, pb) {
            (ErasedParam::Indeterminate, _) | (_, ErasedParam::Indeterminate) => return true,
            (
                ErasedParam::Primitive { name: n1, dims: d1 },
                ErasedParam::Primitive { name: n2, dims: d2 },
            ) => {
                if n1 != n2 || d1 != d2 {
                    return false;
                }
            }
            (
                ErasedParam::Ref {
                    raw_name: r1,
                    dims: d1,
                },
                ErasedParam::Ref {
                    raw_name: r2,
                    dims: d2,
                },
            ) => {
                if d1 != d2 || !raw_ref_names_may_alias(r1, r2) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

struct ExtractCtx<'a, 's> {
    rel_path: &'a str,
    source: &'a [u8],
    cursor: tree_sitter::TreeCursor<'a>,
    hash_buf: Vec<u8>,
    raw_symbols: Vec<JavaSymbol>,
    sig_candidates: Vec<SigCandidate>,
    in_scope_tparams_per_sym: Vec<BTreeMap<String, Vec<String>>>,
    heritage: Vec<JavaHeritageSpec>,
    raw_type_refs: Vec<(Option<usize>, JavaTypeRefSite)>,
    raw_body_events: Vec<(usize, JavaCallableBodyEvents)>,
    scratch: Option<&'s mut RustBatchScratch>,
}

fn collect_named_type_refs_from_node(
    node: Node<'_>,
    source: &[u8],
    sym_idx: Option<usize>,
    is_annotation: bool,
    out: &mut Vec<(Option<usize>, JavaTypeRefSite)>,
) {
    let mut cur = node.walk();
    loop {
        let n = cur.node();
        let descend = match n.kind() {
            "type_identifier" => {
                let txt = node_text(n, source).trim();
                if !txt.is_empty() {
                    out.push((
                        sym_idx,
                        JavaTypeRefSite {
                            enclosing_symbol: None,
                            type_expr: txt.to_string(),
                            is_annotation,
                            line: (n.start_position().row + 1) as u32,
                        },
                    ));
                }
                false
            }
            "scoped_type_identifier" => {
                let sp = normalize_java_type_node(n, source, 0);
                if !sp.base_raw_type.is_empty() {
                    out.push((
                        sym_idx,
                        JavaTypeRefSite {
                            enclosing_symbol: None,
                            type_expr: sp.base_raw_type,
                            is_annotation,
                            line: (n.start_position().row + 1) as u32,
                        },
                    ));
                }
                // Still descend into any generic type arguments inside scoped_type_identifier
                true
            }
            "generic_type" => {
                let mut gcur = n.walk();
                for ch in n.named_children(&mut gcur) {
                    if ch.kind() == "type_arguments" {
                        collect_named_type_refs_from_node(ch, source, sym_idx, false, out);
                    } else if !matches!(ch.kind(), "line_comment" | "block_comment") {
                        let sp = normalize_java_type_node(ch, source, 0);
                        if !sp.base_raw_type.is_empty() {
                            out.push((
                                sym_idx,
                                JavaTypeRefSite {
                                    enclosing_symbol: None,
                                    type_expr: sp.base_raw_type,
                                    is_annotation,
                                    line: (ch.start_position().row + 1) as u32,
                                },
                            ));
                        }
                    }
                }
                false
            }
            "annotation" | "marker_annotation" => {
                if let Some(name_n) = n.child_by_field_name("name") {
                    let txt = node_text(name_n, source).trim();
                    if !txt.is_empty() {
                        out.push((
                            sym_idx,
                            JavaTypeRefSite {
                                enclosing_symbol: None,
                                type_expr: txt.to_string(),
                                is_annotation: true,
                                line: (name_n.start_position().row + 1) as u32,
                            },
                        ));
                    }
                }
                false
            }
            _ => true,
        };
        if descend && cur.goto_first_child() {
            continue;
        }
        loop {
            if cur.node().id() == node.id() {
                return;
            }
            if cur.goto_next_sibling() {
                break;
            }
            if !cur.goto_parent() {
                return;
            }
        }
    }
}

fn classify_receiver_node(obj_opt: Option<Node<'_>>, source: &[u8]) -> JavaCallReceiver {
    let Some(obj) = obj_opt else {
        return JavaCallReceiver::Implicit;
    };
    match obj.kind() {
        "this" => JavaCallReceiver::This,
        "super" => JavaCallReceiver::Super,
        "identifier" => JavaCallReceiver::ExprName(node_text(obj, source).trim().to_string()),
        "field_access" => {
            let base = obj
                .child_by_field_name("object")
                .map(|o| node_text(o, source).trim().to_string())
                .unwrap_or_default();
            let field = obj
                .child_by_field_name("field")
                .map(|f| node_text(f, source).trim().to_string())
                .unwrap_or_default();
            if base.is_empty() || field.is_empty() {
                JavaCallReceiver::Dynamic
            } else {
                JavaCallReceiver::FieldAccess { base, field }
            }
        }
        "object_creation_expression" => {
            if let Some(ty) = obj.child_by_field_name("type") {
                let sp = normalize_java_type_node(ty, source, 0);
                if !sp.base_raw_type.is_empty() {
                    return JavaCallReceiver::ConstructorOf(sp.base_raw_type);
                }
            }
            JavaCallReceiver::Dynamic
        }
        _ => JavaCallReceiver::Dynamic,
    }
}

fn java_body_text(
    text: &str, scratch: Option<&mut RustBatchScratch>,
) -> Result<String, ResourceBudgetError> {
    let mut bytes = reserve_extraction_rows(scratch, text.len(), "java-extraction-body-text")?;
    bytes.extend_from_slice(text.as_bytes());
    Ok(String::from_utf8(bytes).expect("copied UTF-8 Java body text"))
}

fn classify_arg_expr(
    arg: Node<'_>, source: &[u8], scratch: Option<&mut RustBatchScratch>,
) -> Result<JavaArgExpr, ResourceBudgetError> {
    Ok(match arg.kind() {
        "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal" => {
            let txt = node_text(arg, source).trim();
            if txt.ends_with('l') || txt.ends_with('L') {
                JavaArgExpr::LongLit
            } else {
                JavaArgExpr::IntLit
            }
        }
        "decimal_floating_point_literal" | "hex_floating_point_literal" => {
            let txt = node_text(arg, source).trim();
            if txt.ends_with('f') || txt.ends_with('F') {
                JavaArgExpr::FloatLit
            } else {
                JavaArgExpr::DoubleLit
            }
        }
        "true" | "false" => JavaArgExpr::BoolLit,
        "character_literal" => JavaArgExpr::CharLit,
        "string_literal" => JavaArgExpr::StringLit,
        "null_literal" => JavaArgExpr::NullLit,
        "identifier" => JavaArgExpr::Ident(java_body_text(node_text(arg, source).trim(), scratch)?),
        "array_creation_expression" => {
            let elem_type = arg
                .child_by_field_name("type")
                .map(|t| normalize_java_type_node(t, source, 0).base_raw_type)
                .unwrap_or_default();
            let mut dims = 0u8;
            let mut cur = arg.walk();
            for ch in arg.named_children(&mut cur) {
                match ch.kind() {
                    "dimensions" => dims = dims.saturating_add(count_dimensions_node(ch)),
                    "dimensions_expr" => dims = dims.saturating_add(1),
                    _ => {}
                }
            }
            if elem_type.is_empty() || dims == 0 {
                JavaArgExpr::Unknown
            } else {
                JavaArgExpr::ArrayCreation { elem_type, dims }
            }
        }
        _ => JavaArgExpr::Unknown,
    })
}

fn extract_arg_list(
    args_node_opt: Option<Node<'_>>, source: &[u8], mut scratch: Option<&mut RustBatchScratch>,
) -> Result<Vec<JavaArgExpr>, ResourceBudgetError> {
    let Some(args_node) = args_node_opt else { return Ok(Vec::new()) };
    let is_argument = |node: &Node<'_>| !matches!(node.kind(), "line_comment" | "block_comment");
    let count = args_node.named_children(&mut args_node.walk()).filter(is_argument).count();
    let mut out = reserve_extraction_rows(scratch.as_deref_mut(), count, "java-extraction-argument-rows")?;
    let mut cursor = args_node.walk();
    for argument in args_node.named_children(&mut cursor).filter(is_argument) {
        out.push(classify_arg_expr(argument, source, scratch.as_deref_mut())?);
    }
    Ok(out)
}

fn body_event_buffer(
    body: Node<'_>, parameter_count: usize, scratch: Option<&mut RustBatchScratch>,
) -> Result<Vec<JavaBodyEvent>, ResourceBudgetError> {
    const RESOURCE: &str = "java-extraction-body-event-rows";
    let body_events = if scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts()) {
        count_extraction_rows(body, |node| match node.kind() {
            "block" => 2, // Entry and exit.
            "local_variable_declaration" => {
                1 + node.children_by_field_name("declarator", &mut node.walk()).count()
            }
            "enhanced_for_statement" => 4, // Entry, type, binding and exit.
            "object_creation_expression" => 3, // Type, call and possible anonymous class.
            "class_literal" => node.named_child_count(),
            "lambda_expression" | "class_declaration" | "interface_declaration"
            | "enum_declaration" | "record_declaration" | "annotation_type_declaration"
            | "method_invocation" | "method_reference" | "field_access"
            | "cast_expression" | "instanceof_expression" => 1,
            _ => 0,
        }, RESOURCE)?
    } else {
        0
    };
    let count = crate::partition_driver::add_work(body_events, parameter_count, RESOURCE)?;
    reserve_extraction_rows(scratch, count, RESOURCE)
}

fn walk_body_node(
    node: Node<'_>, source: &[u8], events: &mut Vec<JavaBodyEvent>, mut scratch: Option<&mut RustBatchScratch>,
) -> Result<(), ResourceBudgetError> {
    let line = (node.start_position().row + 1) as u32;
    match node.kind() {
        "line_comment" | "block_comment" => {}
        // Scope barriers: never attribute lambda or local type bodies to outer enclosing callable.
        "lambda_expression"
        | "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration"
        | "annotation_type_declaration" => {
            events.push(JavaBodyEvent::UnsupportedScopeBarrier {
                kind: java_body_text(node.kind(), scratch.as_deref_mut())?,
                line,
            });
        }
        "block" => {
            events.push(JavaBodyEvent::ScopeEnter);
            let mut cur = node.walk();
            for ch in node.named_children(&mut cur) {
                walk_body_node(ch, source, events, scratch.as_deref_mut())?;
            }
            events.push(JavaBodyEvent::ScopeExit);
        }
        "local_variable_declaration" => {
            let mut type_expr = String::new();
            if let Some(ty) = node.child_by_field_name("type") {
                let sp = normalize_java_type_node(ty, source, 0);
                type_expr = sp.normalized_source;
                if !sp.base_raw_type.is_empty() && sp.base_raw_type != "var" && !sp.is_primitive {
                    events.push(JavaBodyEvent::TypeRef {
                        type_expr: sp.base_raw_type,
                        line,
                    });
                }
            }
            let mut dcur = node.walk();
            for decl in node.children_by_field_name("declarator", &mut dcur) {
                if let Some(val) = decl.child_by_field_name("value") {
                    walk_body_node(val, source, events, scratch.as_deref_mut())?;
                }
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = node_text(name_n, source).trim();
                    if !name.is_empty() && !type_expr.is_empty() {
                        events.push(JavaBodyEvent::LocalBind {
                            name: java_body_text(name, scratch.as_deref_mut())?,
                            type_expr: java_body_text(&type_expr, scratch.as_deref_mut())?,
                        });
                    }
                }
            }
        }
        "enhanced_for_statement" => {
            events.push(JavaBodyEvent::ScopeEnter);
            if let Some(val) = node.child_by_field_name("value") {
                walk_body_node(val, source, events, scratch.as_deref_mut())?;
            }
            if let (Some(ty), Some(name_n)) = (
                node.child_by_field_name("type"),
                node.child_by_field_name("name"),
            ) {
                let sp = normalize_java_type_node(ty, source, 0);
                if !sp.base_raw_type.is_empty() && !sp.is_primitive {
                    events.push(JavaBodyEvent::TypeRef {
                        type_expr: sp.base_raw_type,
                        line,
                    });
                }
                let name = node_text(name_n, source).trim();
                if !name.is_empty() && !sp.normalized_source.is_empty() {
                    events.push(JavaBodyEvent::LocalBind {
                        name: java_body_text(name, scratch.as_deref_mut())?,
                        type_expr: sp.normalized_source,
                    });
                }
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_body_node(body, source, events, scratch.as_deref_mut())?;
            }
            events.push(JavaBodyEvent::ScopeExit);
        }
        "method_invocation" => {
            let obj = node.child_by_field_name("object");
            if let Some(o) = obj {
                walk_body_node(o, source, events, scratch.as_deref_mut())?;
            }
            let args_n = node.child_by_field_name("arguments");
            if let Some(an) = args_n {
                let mut acur = an.walk();
                for a in an.named_children(&mut acur) {
                    walk_body_node(a, source, events, scratch.as_deref_mut())?;
                }
            }
            let receiver = classify_receiver_node(obj, source);
            let method_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, source).trim())
                .unwrap_or_default();
            if !method_name.is_empty() {
                events.push(JavaBodyEvent::MethodCall {
                    receiver,
                    method_name: java_body_text(method_name, scratch.as_deref_mut())?,
                    args: extract_arg_list(args_n, source, scratch.as_deref_mut())?,
                    line,
                });
            }
        }
        "object_creation_expression" => {
            let args_n = node.child_by_field_name("arguments");
            if let Some(an) = args_n {
                let mut acur = an.walk();
                for a in an.named_children(&mut acur) {
                    walk_body_node(a, source, events, scratch.as_deref_mut())?;
                }
            }
            let mut has_anon_body = false;
            let mut ccur = node.walk();
            for ch in node.named_children(&mut ccur) {
                if ch.kind() == "class_body" {
                    has_anon_body = true;
                }
            }
            if let Some(ty) = node.child_by_field_name("type") {
                let sp = normalize_java_type_node(ty, source, 0);
                if !sp.base_raw_type.is_empty() {
                    events.push(JavaBodyEvent::TypeRef {
                        type_expr: java_body_text(&sp.base_raw_type, scratch.as_deref_mut())?,
                        line,
                    });
                    events.push(JavaBodyEvent::ConstructorCall {
                        target_type: sp.base_raw_type,
                        is_anonymous: has_anon_body,
                        args: extract_arg_list(args_n, source, scratch.as_deref_mut())?,
                        line,
                    });
                }
            }
            if has_anon_body {
                events.push(JavaBodyEvent::UnsupportedScopeBarrier {
                    kind: java_body_text("anonymous_class_body", scratch.as_deref_mut())?,
                    line,
                });
            }
        }
        "method_reference" => {
            // Never emit MethodCall from method_reference.
            let mut cursor = node.walk();
            let mut previous = None;
            let mut separator_seen = false;
            let mut target = None;
            for child in node.children(&mut cursor).filter(|child| {
                !matches!(child.kind(), "line_comment" | "block_comment")
            }) {
                if !separator_seen && child.kind() == "::" {
                    target = previous;
                    separator_seen = true;
                }
                previous = Some(child);
            }
            if let (Some(target), Some(last)) = (target, previous) {
                if matches!(last.kind(), "identifier" | "new") {
                    let target = node_text(target, source).trim();
                    let method_name = node_text(last, source).trim();
                    if !target.is_empty() && !method_name.is_empty() {
                        events.push(JavaBodyEvent::MethodRef {
                            target: java_body_text(target, scratch.as_deref_mut())?,
                            method_name: java_body_text(method_name, scratch.as_deref_mut())?,
                            line,
                        });
                    }
                }
            }
        }

        "field_access" => {
            if let Some(o) = node.child_by_field_name("object") {
                walk_body_node(o, source, events, scratch.as_deref_mut())?;
            }
            let receiver = classify_receiver_node(node.child_by_field_name("object"), source);
            if let Some(f) = node.child_by_field_name("field") {
                let fname = node_text(f, source).trim();
                if !fname.is_empty() && fname != "this" {
                    events.push(JavaBodyEvent::FieldRef {
                        receiver,
                        field_name: java_body_text(fname, scratch.as_deref_mut())?,
                        line,
                    });
                }
            }
        }
        "class_literal" => {
            let mut cur = node.walk();
            for ch in node.named_children(&mut cur) {
                if !matches!(ch.kind(), "line_comment" | "block_comment") {
                    let sp = normalize_java_type_node(ch, source, 0);
                    if !sp.base_raw_type.is_empty() && !sp.is_primitive {
                        events.push(JavaBodyEvent::TypeRef {
                            type_expr: sp.base_raw_type,
                            line,
                        });
                    }
                }
            }
        }
        "cast_expression" => {
            if let Some(ty) = node.child_by_field_name("type") {
                let sp = normalize_java_type_node(ty, source, 0);
                if !sp.base_raw_type.is_empty() && !sp.is_primitive {
                    events.push(JavaBodyEvent::TypeRef {
                        type_expr: sp.base_raw_type,
                        line,
                    });
                }
            }
            if let Some(val) = node.child_by_field_name("value") {
                walk_body_node(val, source, events, scratch.as_deref_mut())?;
            }
        }
        "instanceof_expression" => {
            if let Some(left) = node.child_by_field_name("left") {
                walk_body_node(left, source, events, scratch.as_deref_mut())?;
            }
            if let Some(right) = node.child_by_field_name("right") {
                let sp = normalize_java_type_node(right, source, 0);
                if !sp.base_raw_type.is_empty() && !sp.is_primitive {
                    events.push(JavaBodyEvent::TypeRef {
                        type_expr: sp.base_raw_type,
                        line,
                    });
                }
            }
        }
        _ => {
            let mut cur = node.walk();
            for ch in node.named_children(&mut cur) {
                walk_body_node(ch, source, events, scratch.as_deref_mut())?;
            }
        }
    }
    Ok(())
}

fn walk_type_decl<'a>(
    ctx: &mut ExtractCtx<'a, '_>,
    decl_node: Node<'a>,
    parent_node: Node<'a>,
    container_stack: &[String],
    inherited_tparams: &BTreeMap<String, Vec<String>>,
    inside_interface: bool,
) -> Result<(), ResourceBudgetError> {
    let kind_str = match decl_node.kind() {
        "class_declaration" => "class",
        "interface_declaration" => "interface",
        "enum_declaration" => "enum",
        "record_declaration" => "record",
        "annotation_type_declaration" => "annotation",
        _ => return Ok(()),
    };
    let Some(name_node) = decl_node.child_by_field_name("name") else {
        return Ok(());
    };
    let name = node_text(name_node, ctx.source).trim().to_string();
    if name.is_empty() {
        return Ok(());
    }

    let mut modifiers = extract_modifiers(decl_node, ctx.source, inside_interface);
    if !container_stack.is_empty()
        && (inside_interface || !matches!(decl_node.kind(), "class_declaration"))
    {
        modifiers.is_static = true;
    }

    let type_params = extract_type_parameters(decl_node, ctx.source);
    let mut own_tparams = if modifiers.is_static || container_stack.is_empty() {
        BTreeMap::new()
    } else {
        inherited_tparams.clone()
    };
    for tp in &type_params {
        own_tparams.insert(tp.name.clone(), tp.bounds.clone());
    }

    let container = if container_stack.is_empty() {
        None
    } else {
        Some(container_stack.join("."))
    };
    let qualified_name = match &container {
        Some(c) => format!("{c}.{name}"),
        None => name.clone(),
    };

    extract_heritage_for_type(decl_node, &qualified_name, ctx.source, &mut ctx.heritage);

    let record_components = if decl_node.kind() == "record_declaration" {
        decl_node
            .child_by_field_name("parameters")
            .map(|p| extract_formal_parameters(p, ctx.source).0)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let has_err = has_java_parse_error_in_subtree_or_scope(decl_node, &[]);
    let fp = if has_err {
        None
    } else {
        compute_java_ast_v2_reusing(
            decl_node,
            ctx.source,
            &JavaAstContext::default(),
            &mut ctx.cursor,
            &mut ctx.hash_buf,
        )
        .ok()
    };

    let sym_idx = ctx.raw_symbols.len();
    ctx.raw_symbols.push(JavaSymbol {
        key: SymbolKey {
            rel_path: ctx.rel_path.to_string(),
            container: container.clone(),
            name: name.clone(),
            kind: kind_str.to_string(),
            sig_hash: None,
        },
        name: name.clone(),
        container: container.clone(),
        qualified_name: qualified_name.clone(),
        kind: kind_str.to_string(),
        start_line: (decl_node.start_position().row + 1) as u32,
        end_line: (decl_node.end_position().row + 1) as u32,
        header_start_byte: decl_node.start_byte(),
        decl_start_byte: decl_node.start_byte(),
        decl_end_byte: decl_node.end_byte(),
        stmt_end_byte: decl_node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: has_err,
        fingerprint: fp,
        docstring: extract_leading_javadoc(parent_node, decl_node.start_byte(), ctx.source),
        modifiers,
        type_params,
        callable: None,
        field_type: None,
        record_components: record_components.clone(),
        erased_collision_detected: false,
    });
    ctx.sig_candidates.push(SigCandidate {
        group_key: (container, name.clone(), kind_str.to_string()),
        always_hash: false,
        full_sig: format!("{kind_str}:{qualified_name}"),
    });
    ctx.in_scope_tparams_per_sym.push(own_tparams.clone());

    if let Some(tps) = decl_node.child_by_field_name("type_parameters") {
        collect_named_type_refs_from_node(tps, ctx.source, Some(sym_idx), false, &mut ctx.raw_type_refs);
    }
    if let Some(rparams) = decl_node.child_by_field_name("parameters") {
        collect_named_type_refs_from_node(rparams, ctx.source, Some(sym_idx), false, &mut ctx.raw_type_refs);
    }
    for ann_node_kind in ["modifiers"] {
        let mut acur = decl_node.walk();
        for ch in decl_node.children(&mut acur) {
            if ch.kind() == ann_node_kind {
                collect_named_type_refs_from_node(ch, ctx.source, Some(sym_idx), true, &mut ctx.raw_type_refs);
            }
        }
    }

    let Some(body_node) = decl_node.child_by_field_name("body") else {
        return Ok(());
    };
    let mut next_stack = container_stack.to_vec();
    next_stack.push(name);
    let body_is_iface = matches!(
        decl_node.kind(),
        "interface_declaration" | "annotation_type_declaration"
    );
    let record_params_node = if decl_node.kind() == "record_declaration" {
        decl_node.child_by_field_name("parameters")
    } else {
        None
    };

    walk_type_body(
        ctx,
        body_node,
        &next_stack,
        &own_tparams,
        body_is_iface,
        record_params_node,
        ctx.raw_symbols[sym_idx].record_components.clone(),
    )?;
    Ok(())
}

fn walk_type_body<'a>(
    ctx: &mut ExtractCtx<'a, '_>,
    body_node: Node<'a>,
    container_stack: &[String],
    enclosing_tparams: &BTreeMap<String, Vec<String>>,
    inside_interface: bool,
    record_params_node: Option<Node<'a>>,
    record_components: Vec<JavaParamSpec>,
) -> Result<(), ResourceBudgetError> {
    let container_str = container_stack.join(".");
    let mut bcur = body_node.walk();
    for member in body_node.named_children(&mut bcur) {
        match member.kind() {
            "enum_body_declarations" => {
                walk_type_body(
                    ctx,
                    member,
                    container_stack,
                    enclosing_tparams,
                    false,
                    None,
                    Vec::new(),
                )?;
            }
            "enum_constant" => {
                let Some(name_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, ctx.source).trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let qname = format!("{container_str}.{name}");
                let has_err = has_java_parse_error_in_subtree_or_scope(member, &[]);
                let fp = if has_err {
                    None
                } else {
                    compute_java_ast_v2_reusing(
                        member,
                        ctx.source,
                        &JavaAstContext::default(),
                        &mut ctx.cursor,
                        &mut ctx.hash_buf,
                    )
                    .ok()
                };
                let modifiers = extract_modifiers(member, ctx.source, false);
                ctx.raw_symbols.push(JavaSymbol {
                    key: SymbolKey {
                        rel_path: ctx.rel_path.to_string(),
                        container: Some(container_str.clone()),
                        name: name.clone(),
                        kind: "enum_constant".to_string(),
                        sig_hash: None,
                    },
                    name: name.clone(),
                    container: Some(container_str.clone()),
                    qualified_name: qname.clone(),
                    kind: "enum_constant".to_string(),
                    start_line: (member.start_position().row + 1) as u32,
                    end_line: (member.end_position().row + 1) as u32,
                    header_start_byte: member.start_byte(),
                    decl_start_byte: member.start_byte(),
                    decl_end_byte: member.end_byte(),
                    stmt_end_byte: member.end_byte(),
                    name_start_byte: name_node.start_byte(),
                    name_end_byte: name_node.end_byte(),
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: has_err,
                    fingerprint: fp,
                    docstring: extract_leading_javadoc(body_node, member.start_byte(), ctx.source),
                    modifiers,
                    type_params: Vec::new(),
                    callable: None,
                    field_type: None,
                    record_components: Vec::new(),
                    erased_collision_detected: false,
                });
                ctx.sig_candidates.push(SigCandidate {
                    group_key: (
                        Some(container_str.clone()),
                        name,
                        "enum_constant".to_string(),
                    ),
                    always_hash: false,
                    full_sig: format!("enum_constant:{qname}"),
                });
                ctx.in_scope_tparams_per_sym.push(BTreeMap::new());
                // Scope barrier: do NOT descend into enum_constant anonymous class_body.
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                walk_type_decl(
                    ctx,
                    member,
                    body_node,
                    container_stack,
                    enclosing_tparams,
                    inside_interface,
                )?;
            }
            "field_declaration" | "constant_declaration" => {
                let modifiers = extract_modifiers(member, ctx.source, inside_interface);
                let mods_node = {
                    let mut mcur = member.walk();
                    let mut found = None;
                    if mcur.goto_first_child() {
                        loop {
                            if mcur.node().kind() == "modifiers" {
                                found = Some(mcur.node());
                                break;
                            }
                            if !mcur.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    found
                };
                let ftype_node = member.child_by_field_name("type");
                let docstring = extract_leading_javadoc(body_node, member.start_byte(), ctx.source);
                let mut dcur = member.walk();
                for decl in member.children_by_field_name("declarator", &mut dcur) {
                    let Some(name_node) = decl.child_by_field_name("name") else {
                        continue;
                    };
                    let name = node_text(name_node, ctx.source).trim().to_string();
                    if name.is_empty() {
                        continue;
                    }
                    let extra_dims = decl
                        .child_by_field_name("dimensions")
                        .map(count_dimensions_node)
                        .unwrap_or(0);
                    let ftype = ftype_node.map(|ft| normalize_java_type_node(ft, ctx.source, extra_dims));
                    let ast_ctx = JavaAstContext {
                        modifiers: mods_node,
                        field_type: ftype_node,
                        record_parameters: None,
                        extra_context_nodes: &[],
                    };
                    let extra_nodes: Vec<Node<'_>> =
                        [mods_node, ftype_node].into_iter().flatten().collect();
                    let has_err = has_java_parse_error_in_subtree_or_scope(decl, &extra_nodes);
                    let fp = if has_err {
                        None
                    } else {
                        compute_java_ast_v2_reusing(
                            decl,
                            ctx.source,
                            &ast_ctx,
                            &mut ctx.cursor,
                            &mut ctx.hash_buf,
                        )
                        .ok()
                    };
                    let qname = format!("{container_str}.{name}");
                    let fsym_idx = ctx.raw_symbols.len();
                    ctx.raw_symbols.push(JavaSymbol {
                        key: SymbolKey {
                            rel_path: ctx.rel_path.to_string(),
                            container: Some(container_str.clone()),
                            name: name.clone(),
                            kind: "field".to_string(),
                            sig_hash: None,
                        },
                        name: name.clone(),
                        container: Some(container_str.clone()),
                        qualified_name: qname.clone(),
                        kind: "field".to_string(),
                        start_line: (decl.start_position().row + 1) as u32,
                        end_line: (decl.end_position().row + 1) as u32,
                        header_start_byte: member.start_byte(),
                        decl_start_byte: decl.start_byte(),
                        decl_end_byte: decl.end_byte(),
                        stmt_end_byte: member.end_byte(),
                        name_start_byte: name_node.start_byte(),
                        name_end_byte: name_node.end_byte(),
                        identity_stability: IrIdentityStability::DurableCanonical,
                        has_parse_error: has_err,
                        fingerprint: fp,
                        docstring: docstring.clone(),
                        modifiers: modifiers.clone(),
                        type_params: Vec::new(),
                        callable: None,
                        field_type: ftype,
                        record_components: Vec::new(),
                        erased_collision_detected: false,
                    });
                    ctx.sig_candidates.push(SigCandidate {
                        group_key: (Some(container_str.clone()), name, "field".to_string()),
                        always_hash: false,
                        full_sig: format!("field:{qname}"),
                    });
                    ctx.in_scope_tparams_per_sym.push(BTreeMap::new());
                    if let Some(ftn) = ftype_node {
                        collect_named_type_refs_from_node(
                            ftn,
                            ctx.source,
                            Some(fsym_idx),
                            false,
                            &mut ctx.raw_type_refs,
                        );
                    }
                    if let Some(mn) = mods_node {
                        collect_named_type_refs_from_node(
                            mn,
                            ctx.source,
                            Some(fsym_idx),
                            true,
                            &mut ctx.raw_type_refs,
                        );
                    }
                    if let Some(val_n) = decl.child_by_field_name("value") {
                        let mut fevents = body_event_buffer(val_n, 0, ctx.scratch.as_deref_mut())?;
                        walk_body_node(val_n, ctx.source, &mut fevents, ctx.scratch.as_deref_mut())?;
                        if !fevents.is_empty() {
                            ctx.raw_body_events.push((
                                fsym_idx,
                                JavaCallableBodyEvents {
                                    enclosing_key: String::new(),
                                    owner_type_qname: container_str.clone(),
                                    is_static: modifiers.is_static,
                                    events: fevents,
                                },
                            ));
                        }
                    }
                }
            }
            "method_declaration" | "annotation_type_element_declaration" => {
                let Some(name_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, ctx.source).trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let modifiers = extract_modifiers(member, ctx.source, inside_interface);
                let type_params = if member.kind() == "method_declaration" {
                    extract_type_parameters(member, ctx.source)
                } else {
                    Vec::new()
                };
                let mut callable_tparams = if modifiers.is_static {
                    BTreeMap::new()
                } else {
                    enclosing_tparams.clone()
                };
                for tp in &type_params {
                    callable_tparams.insert(tp.name.clone(), tp.bounds.clone());
                }
                let (params, is_varargs) = member
                    .child_by_field_name("parameters")
                    .map(|p| extract_formal_parameters(p, ctx.source))
                    .unwrap_or_default();
                let ret_dims = member
                    .child_by_field_name("dimensions")
                    .map(count_dimensions_node)
                    .unwrap_or(0);
                let return_type = member
                    .child_by_field_name("type")
                    .map(|t| normalize_java_type_node(t, ctx.source, ret_dims));
                let full_sig = format_full_sig(&params);
                let has_err = has_java_parse_error_in_subtree_or_scope(member, &[]);
                let fp = if has_err {
                    None
                } else {
                    compute_java_ast_v2_reusing(
                        member,
                        ctx.source,
                        &JavaAstContext::default(),
                        &mut ctx.cursor,
                        &mut ctx.hash_buf,
                    )
                    .ok()
                };
                let qname = format!("{container_str}.{name}");
                let m_is_static = modifiers.is_static;
                let m_params_for_bind = params.clone();
                let m_sym_idx = ctx.raw_symbols.len();
                ctx.raw_symbols.push(JavaSymbol {
                    key: SymbolKey {
                        rel_path: ctx.rel_path.to_string(),
                        container: Some(container_str.clone()),
                        name: name.clone(),
                        kind: "method".to_string(),
                        sig_hash: None,
                    },
                    name: name.clone(),
                    container: Some(container_str.clone()),
                    qualified_name: qname,
                    kind: "method".to_string(),
                    start_line: (member.start_position().row + 1) as u32,
                    end_line: (member.end_position().row + 1) as u32,
                    header_start_byte: member.start_byte(),
                    decl_start_byte: member.start_byte(),
                    decl_end_byte: member.end_byte(),
                    stmt_end_byte: member.end_byte(),
                    name_start_byte: name_node.start_byte(),
                    name_end_byte: name_node.end_byte(),
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: has_err,
                    fingerprint: fp,
                    docstring: extract_leading_javadoc(body_node, member.start_byte(), ctx.source),
                    modifiers,
                    type_params,
                    callable: Some(JavaCallableMeta {
                        params,
                        is_varargs,
                        is_compact_record_constructor: false,
                        return_type,
                        normalized_full_sig: full_sig.clone(),
                    }),
                    field_type: None,
                    record_components: Vec::new(),
                    erased_collision_detected: false,
                });
                ctx.sig_candidates.push(SigCandidate {
                    group_key: (Some(container_str.clone()), name, "method".to_string()),
                    always_hash: true, // D1: always hash Java methods
                    full_sig,
                });
                ctx.in_scope_tparams_per_sym.push(callable_tparams);
                if let Some(ret_n) = member.child_by_field_name("type") {
                    collect_named_type_refs_from_node(
                        ret_n,
                        ctx.source,
                        Some(m_sym_idx),
                        false,
                        &mut ctx.raw_type_refs,
                    );
                }
                if let Some(p_n) = member.child_by_field_name("parameters") {
                    collect_named_type_refs_from_node(
                        p_n,
                        ctx.source,
                        Some(m_sym_idx),
                        false,
                        &mut ctx.raw_type_refs,
                    );
                }
                if let Some(tp_n) = member.child_by_field_name("type_parameters") {
                    collect_named_type_refs_from_node(
                        tp_n,
                        ctx.source,
                        Some(m_sym_idx),
                        false,
                        &mut ctx.raw_type_refs,
                    );
                }
                let mut mcur = member.walk();
                for ch in member.children(&mut mcur) {
                    if matches!(ch.kind(), "modifiers" | "annotation" | "marker_annotation") {
                        collect_named_type_refs_from_node(
                            ch,
                            ctx.source,
                            Some(m_sym_idx),
                            true,
                            &mut ctx.raw_type_refs,
                        );
                    } else if ch.kind() == "throws" {
                        collect_named_type_refs_from_node(
                            ch,
                            ctx.source,
                            Some(m_sym_idx),
                            false,
                            &mut ctx.raw_type_refs,
                        );
                    }
                }
                if let Some(body_n) = member.child_by_field_name("body") {
                    let mut events = body_event_buffer(body_n, m_params_for_bind.len(), ctx.scratch.as_deref_mut())?;
                    for p in &m_params_for_bind {
                        if let Some(pn) = &p.name {
                            if !p.ty.normalized_source.is_empty() {
                                events.push(JavaBodyEvent::LocalBind {
                                    name: java_body_text(pn, ctx.scratch.as_deref_mut())?,
                                    type_expr: java_body_text(&p.ty.normalized_source, ctx.scratch.as_deref_mut())?,
                                });
                            }
                        }
                    }
                    walk_body_node(body_n, ctx.source, &mut events, ctx.scratch.as_deref_mut())?;
                    ctx.raw_body_events.push((
                        m_sym_idx,
                        JavaCallableBodyEvents {
                            enclosing_key: String::new(),
                            owner_type_qname: container_str.clone(),
                            is_static: m_is_static,
                            events,
                        },
                    ));
                }
            }
            "constructor_declaration" | "compact_constructor_declaration" => {
                let Some(name_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, ctx.source).trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let is_compact = member.kind() == "compact_constructor_declaration";
                let modifiers = extract_modifiers(member, ctx.source, false);
                let type_params = if is_compact {
                    Vec::new()
                } else {
                    extract_type_parameters(member, ctx.source)
                };
                let mut callable_tparams = enclosing_tparams.clone();
                for tp in &type_params {
                    callable_tparams.insert(tp.name.clone(), tp.bounds.clone());
                }
                let (params, is_varargs) = if is_compact {
                    let varargs = record_components.iter().any(|p| p.is_varargs);
                    (record_components.clone(), varargs)
                } else {
                    member
                        .child_by_field_name("parameters")
                        .map(|p| extract_formal_parameters(p, ctx.source))
                        .unwrap_or_default()
                };
                let full_sig = format_full_sig(&params);
                let ast_ctx = JavaAstContext {
                    modifiers: None,
                    field_type: None,
                    record_parameters: if is_compact { record_params_node } else { None },
                    extra_context_nodes: &[],
                };
                let extra_nodes: Vec<Node<'_>> = if is_compact {
                    record_params_node.into_iter().collect()
                } else {
                    Vec::new()
                };
                let has_err = has_java_parse_error_in_subtree_or_scope(member, &extra_nodes);
                let fp = if has_err {
                    None
                } else {
                    compute_java_ast_v2_reusing(
                        member,
                        ctx.source,
                        &ast_ctx,
                        &mut ctx.cursor,
                        &mut ctx.hash_buf,
                    )
                    .ok()
                };
                let qname = format!("{container_str}.{name}");
                let c_params_for_bind = params.clone();
                let c_sym_idx = ctx.raw_symbols.len();
                ctx.raw_symbols.push(JavaSymbol {
                    key: SymbolKey {
                        rel_path: ctx.rel_path.to_string(),
                        container: Some(container_str.clone()),
                        name: name.clone(),
                        kind: "constructor".to_string(),
                        sig_hash: None,
                    },
                    name: name.clone(),
                    container: Some(container_str.clone()),
                    qualified_name: qname,
                    kind: "constructor".to_string(),
                    start_line: (member.start_position().row + 1) as u32,
                    end_line: (member.end_position().row + 1) as u32,
                    header_start_byte: member.start_byte(),
                    decl_start_byte: member.start_byte(),
                    decl_end_byte: member.end_byte(),
                    stmt_end_byte: member.end_byte(),
                    name_start_byte: name_node.start_byte(),
                    name_end_byte: name_node.end_byte(),
                    identity_stability: IrIdentityStability::DurableCanonical,
                    has_parse_error: has_err,
                    fingerprint: fp,
                    docstring: extract_leading_javadoc(body_node, member.start_byte(), ctx.source),
                    modifiers,
                    type_params,
                    callable: Some(JavaCallableMeta {
                        params,
                        is_varargs,
                        is_compact_record_constructor: is_compact,
                        return_type: None,
                        normalized_full_sig: full_sig.clone(),
                    }),
                    field_type: None,
                    record_components: Vec::new(),
                    erased_collision_detected: false,
                });
                ctx.sig_candidates.push(SigCandidate {
                    group_key: (Some(container_str.clone()), name, "constructor".to_string()),
                    always_hash: true, // D1: always hash Java constructors
                    full_sig,
                });
                ctx.in_scope_tparams_per_sym.push(callable_tparams);
                if let Some(p_n) = member.child_by_field_name("parameters") {
                    collect_named_type_refs_from_node(
                        p_n,
                        ctx.source,
                        Some(c_sym_idx),
                        false,
                        &mut ctx.raw_type_refs,
                    );
                }
                if let Some(body_n) = member.child_by_field_name("body") {
                    let mut events = body_event_buffer(body_n, c_params_for_bind.len(), ctx.scratch.as_deref_mut())?;
                    for p in &c_params_for_bind {
                        if let Some(pn) = &p.name {
                            if !p.ty.normalized_source.is_empty() {
                                events.push(JavaBodyEvent::LocalBind {
                                    name: java_body_text(pn, ctx.scratch.as_deref_mut())?,
                                    type_expr: java_body_text(&p.ty.normalized_source, ctx.scratch.as_deref_mut())?,
                                });
                            }
                        }
                    }
                    walk_body_node(body_n, ctx.source, &mut events, ctx.scratch.as_deref_mut())?;
                    ctx.raw_body_events.push((
                        c_sym_idx,
                        JavaCallableBodyEvents {
                            enclosing_key: String::new(),
                            owner_type_qname: container_str.clone(),
                            is_static: false,
                            events,
                        },
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn extract_java_file(rel_path: &str, source_bytes: &[u8]) -> JavaFileExtraction {
    let mut parser = new_java_parser();
    extract_java_file_with_parser(parser.as_mut(), rel_path, source_bytes)
}

pub fn extract_java_file_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> JavaFileExtraction {
    extract_java_file_impl(parser_opt, rel_path, source_bytes, None)
        .expect("legacy extraction has no scratch admission")
}

pub(crate) fn extract_java_file_with_scratch(
    parser_opt: Option<&mut Parser>, rel_path: &str, source_bytes: &[u8],
    scratch: &mut crate::partition_driver::RustBatchScratch,
) -> Result<JavaFileExtraction, crate::resource::ResourceBudgetError> {
    extract_java_file_impl(parser_opt, rel_path, source_bytes, Some(scratch))
}

fn extract_java_file_impl(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
    mut scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<JavaFileExtraction, crate::resource::ResourceBudgetError> {
    let norm_path = normalize_java_rel_path(rel_path);
    let file_name = Path::new(&norm_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_module_info = file_name == "module-info.java";
    let is_package_info = file_name == "package-info.java";

    let tree: Option<Tree> = parser_opt.and_then(|p| {
        JAVA_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        JAVA_THREAD_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
        p.parse(source_bytes, None)
    });

    let Some(tree) = tree else {
        return Ok(JavaFileExtraction {
            rel_path: norm_path,
            package_name: None,
            is_module_info,
            is_package_info,
            jpms_module: None,
            imports: Vec::new(),
            symbols: Vec::new(),
            heritage: Vec::new(),
            type_refs: Vec::new(),
            body_events: Vec::new(),
            parse_status: JavaParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            body_fp: String::new(),
            resolution_fp: String::new(),
        });
    };

    let root = tree.root_node();
    if let Some(scratch) = scratch.as_deref_mut() {
        use std::mem::size_of;
        let symbol = size_of::<JavaSymbol>() + size_of::<SigCandidate>()
            + size_of::<Vec<String>>() + size_of::<crate::compact_ir::CompactNodeFields<'_>>();
        scratch.admit_syntax(root, |node| {
            let body_event = size_of::<JavaBodyEvent>();
            let rows = match node.kind() {
                "class_declaration" | "interface_declaration" | "enum_declaration"
                | "record_declaration" | "annotation_type_declaration" | "enum_constant"
                | "variable_declarator" => symbol + body_event,
                "method_declaration" | "annotation_type_element_declaration"
                | "constructor_declaration" | "compact_constructor_declaration" =>
                    symbol + size_of::<JavaCallableBodyEvents>(),
                "formal_parameter" | "spread_parameter" | "receiver_parameter" =>
                    size_of::<JavaParamSpec>() + body_event,
                "type_parameter" => size_of::<JavaTypeParamSpec>(),
                "type_identifier" | "scoped_type_identifier" | "annotation" | "marker_annotation" =>
                    size_of::<JavaTypeRefSite>() + size_of::<JavaHeritageSpec>(),
                "method_invocation" | "method_reference" | "field_access" | "class_literal"
                | "cast_expression" | "instanceof_expression" | "lambda_expression"
                | "local_variable_declaration" => body_event,
                "block" | "object_creation_expression" => 2 * body_event,
                "enhanced_for_statement" => 4 * body_event,
                "import_declaration" => size_of::<JavaImportSpec>(),
                "module_declaration" => size_of::<JavaJpmsModuleInfo>(),
                "requires_module_directive" => size_of::<JavaJpmsRequires>(),
                "exports_module_directive" | "opens_module_directive" | "uses_module_directive"
                | "provides_module_directive" => size_of::<JavaJpmsExports>() + size_of::<String>(),
                _ => 0,
            };
            rows + node.parent().map_or(0, |parent| {
                if parent.kind() == "argument_list" { size_of::<JavaArgExpr>() } else { 0 }
            })
        }, |kind| {
            kind.ends_with("_type")
                || matches!(kind, "type_arguments" | "type_parameters" | "annotation"
                    | "marker_annotation" | "scoped_identifier" | "field_access"
                    | "method_reference" | "object_creation_expression")
        })?;
    }
    let parse_error_count = count_parse_errors(root);
    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let (declarations, import_sites, body_sites) = if exact {
        (
            count_extraction_sites(root, |kind| matches!(kind,
                "class_declaration" | "interface_declaration" | "enum_declaration"
                | "record_declaration" | "annotation_type_declaration" | "enum_constant"
                | "variable_declarator" | "method_declaration" | "annotation_type_element_declaration"
                | "constructor_declaration" | "compact_constructor_declaration"
            ), "java-extraction-census")?,
            count_extraction_sites(root, |kind| kind == "import_declaration", "java-extraction-census")?,
            count_extraction_sites(root, |kind| matches!(kind,
                "variable_declarator" | "method_declaration" | "annotation_type_element_declaration"
                | "constructor_declaration" | "compact_constructor_declaration"
            ), "java-extraction-census")?,
        )
    } else { (0, 0, 0) };
    let mut package_name: Option<String> = None;
    let mut imports = reserve_extraction_rows(scratch.as_deref_mut(), import_sites, "java-extraction-imports")?;
    let mut jpms_module: Option<JavaJpmsModuleInfo> = None;

    let mut ctx = ExtractCtx {
        rel_path: &norm_path,
        source: source_bytes,
        cursor: root.walk(),
        hash_buf: reserve_extraction_rows(scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "java-extraction-hash")?,
        raw_symbols: reserve_extraction_rows(scratch.as_deref_mut(), declarations, "java-extraction-symbols")?,
        sig_candidates: reserve_extraction_rows(scratch.as_deref_mut(), declarations, "java-extraction-signatures")?,
        in_scope_tparams_per_sym: reserve_extraction_rows(scratch.as_deref_mut(), declarations, "java-extraction-type-parameters")?,
        heritage: Vec::new(),
        raw_type_refs: Vec::new(),
        raw_body_events: reserve_extraction_rows(scratch.as_deref_mut(), body_sites, "java-extraction-raw-bodies")?,
        scratch: scratch.as_deref_mut(),
    };

    let empty_tparams = BTreeMap::new();
    let mut rcur = root.walk();
    for ch in root.named_children(&mut rcur) {
        match ch.kind() {
            "package_declaration" => {
                let mut pcur = ch.walk();
                for sub in ch.named_children(&mut pcur) {
                    if matches!(sub.kind(), "identifier" | "scoped_identifier") {
                        let pkg = node_text(sub, source_bytes).trim().to_string();
                        if !pkg.is_empty() {
                            package_name = Some(pkg);
                        }
                    }
                }
            }
            "import_declaration" => {
                let mut is_static = false;
                let mut is_wildcard = false;
                let mut raw_path = String::new();
                let mut icur = ch.walk();
                for sub in ch.children(&mut icur) {
                    match sub.kind() {
                        "static" => is_static = true,
                        "asterisk" => is_wildcard = true,
                        "identifier" | "scoped_identifier" => {
                            raw_path = node_text(sub, source_bytes).trim().to_string();
                        }
                        _ => {}
                    }
                }
                if !raw_path.is_empty() {
                    imports.push(JavaImportSpec {
                        raw_path,
                        is_static,
                        is_wildcard,
                        line: (ch.start_position().row + 1) as u32,
                    });
                }
            }
            "module_declaration" => {
                if jpms_module.is_none() {
                    jpms_module = extract_jpms_module(ch, source_bytes);
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                walk_type_decl(&mut ctx, ch, root, &[], &empty_tparams, false)?;
            }
            _ => {}
        }
    }

    let mut scratch = ctx.scratch.take();
    // 1. Apply shared assign_sig_hashes (exact source-signature hashing & duplicate ordinals)
    let sig_res = assign_sig_hashes_admitted(&ctx.sig_candidates, scratch.as_deref_mut())?;
    for (idx, (sh, is_ord)) in sig_res.into_iter().enumerate() {
        ctx.raw_symbols[idx].key.sig_hash = sh;
        if is_ord {
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
        }
    }

    // 2. Conservative erased-signature collision detection per (container, name, kind) callable group
    // Borrow declaration keys to group by container, name and kind. The
    // extraction ordinal preserves the original order within each group.
    fn callable_key(symbol: &JavaSymbol) -> (Option<&str>, &str, &str) {
        (symbol.container.as_deref(), &symbol.name, &symbol.kind)
    }
    let is_callable = |symbol: &JavaSymbol| matches!(symbol.kind.as_str(), "method" | "constructor");
    let mut callable_order = reserve_extraction_rows(
        scratch.as_deref_mut(),
        ctx.raw_symbols.iter().filter(|symbol| is_callable(symbol)).count(),
        "java-extraction-callable-order",
    )?;
    callable_order.extend(ctx.raw_symbols.iter().enumerate().filter_map(|(index, symbol)| {
        is_callable(symbol).then_some(index)
    }));
    callable_order.sort_unstable_by(|&left, &right| {
        callable_key(&ctx.raw_symbols[left]).cmp(&callable_key(&ctx.raw_symbols[right]))
            .then_with(|| left.cmp(&right))
    });
    let mut start = 0;
    while start < callable_order.len() {
        let key = callable_key(&ctx.raw_symbols[callable_order[start]]);
        let len = callable_order[start..].partition_point(|&index| callable_key(&ctx.raw_symbols[index]) == key);
        let indices = &callable_order[start..start + len];
        start += len;
        if indices.len() <= 1 {
            continue;
        }
        let mut erased_list = reserve_extraction_rows(
            scratch.as_deref_mut(), indices.len(), "java-extraction-erased-signatures",
        )?;
        erased_list.extend(indices.iter().map(|&index| {
            let symbol = &ctx.raw_symbols[index];
            let tparams = &ctx.in_scope_tparams_per_sym[index];
            match &symbol.callable {
                Some(callable) => compute_erased_params(callable, tparams, symbol.has_parse_error),
                None => vec![ErasedParam::Indeterminate],
            }
        }));
        let mut collides = reserve_extraction_rows(
            scratch.as_deref_mut(), indices.len(), "java-extraction-erased-collisions",
        )?;
        collides.resize(indices.len(), false);
        for i in 0..indices.len() {
            for j in (i + 1)..indices.len() {
                if ctx.sig_candidates[indices[i]].full_sig
                    != ctx.sig_candidates[indices[j]].full_sig
                    && erased_params_may_collide(&erased_list[i], &erased_list[j])
                {
                    collides[i] = true;
                    collides[j] = true;
                }
            }
        }
        let mut base_counts: BTreeMap<String, usize> = BTreeMap::new();
        for (pos, &idx) in indices.iter().enumerate() {
            if !collides[pos] {
                continue;
            }
            ctx.raw_symbols[idx].erased_collision_detected = true;
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            if !ctx.raw_symbols[idx].key.has_ordinal_discriminator() {
                if let Some(base) = ctx.raw_symbols[idx].key.sig_hash.clone() {
                    let ord = base_counts.entry(base.clone()).or_insert(0);
                    *ord += 1;
                    ctx.raw_symbols[idx].key.sig_hash = Some(format!("{base}_{ord}"));
                }
            }
        }
    }

    let has_wildcard_import = imports.iter().any(|i| i.is_wildcard);
    let parse_status = if parse_error_count == 0 {
        JavaParseStatus::Ok
    } else if ctx.raw_symbols.is_empty()
        && imports.is_empty()
        && package_name.is_none()
        && jpms_module.is_none()
    {
        JavaParseStatus::Failed
    } else {
        JavaParseStatus::PartialError
    };

    let mut body_hasher = blake3::Hasher::new();
    body_hasher.update(norm_path.as_bytes());
    body_hasher.update(parse_status.as_str().as_bytes());
    for sym in &ctx.raw_symbols {
        body_hasher.update(sym.key.to_canonical_string().as_bytes());
        body_hasher.update(&[sym.has_parse_error as u8]);
        if let Some(fp) = &sym.fingerprint {
            body_hasher.update(fp.as_storage_string().as_bytes());
        }
    }
    let body_fp = hex::encode(&body_hasher.finalize().as_bytes()[..16]);

    let mut res_hasher = blake3::Hasher::new();
    let hash_frame = |h: &mut blake3::Hasher, tag: &[u8], data: &[u8]| {
        h.update(&(tag.len() as u32).to_le_bytes());
        h.update(tag);
        h.update(&(data.len() as u64).to_le_bytes());
        h.update(data);
    };
    let hash_type_spec = |h: &mut blake3::Hasher, prefix: &[u8], ts: &JavaTypeSpec| {
        hash_frame(h, prefix, ts.normalized_source.as_bytes());
        hash_frame(h, b"raw", ts.base_raw_type.as_bytes());
        hash_frame(h, b"prim_dims", &[ts.is_primitive as u8, ts.array_dims]);
    };

    hash_frame(&mut res_hasher, b"rel_path", norm_path.as_bytes());
    hash_frame(
        &mut res_hasher,
        b"flags",
        &[
            is_module_info as u8,
            is_package_info as u8,
            has_wildcard_import as u8,
            match parse_status {
                JavaParseStatus::Ok => 0,
                JavaParseStatus::PartialError => 1,
                JavaParseStatus::Failed => 2,
            },
        ],
    );
    hash_frame(
        &mut res_hasher,
        b"parse_errs",
        &parse_error_count.to_le_bytes(),
    );
    if let Some(pkg) = &package_name {
        hash_frame(&mut res_hasher, b"pkg", pkg.as_bytes());
    } else {
        hash_frame(&mut res_hasher, b"pkg_none", b"");
    }
    if let Some(jm) = &jpms_module {
        hash_frame(&mut res_hasher, b"jpms_mod", jm.module_name.as_bytes());
        hash_frame(&mut res_hasher, b"jpms_open", &[jm.is_open as u8]);
        for r in &jm.requires {
            hash_frame(&mut res_hasher, b"jpms_req", r.module_name.as_bytes());
            hash_frame(
                &mut res_hasher,
                b"jpms_req_f",
                &[r.is_transitive as u8, r.is_static as u8],
            );
        }
        for e in &jm.exports {
            hash_frame(&mut res_hasher, b"jpms_exp", e.package_name.as_bytes());
            hash_frame(
                &mut res_hasher,
                b"jpms_exp_n",
                &(e.to_modules.len() as u32).to_le_bytes(),
            );
            for m in &e.to_modules {
                hash_frame(&mut res_hasher, b"jpms_exp_to", m.as_bytes());
            }
        }
        for o in &jm.opens {
            hash_frame(&mut res_hasher, b"jpms_opn", o.package_name.as_bytes());
            for m in &o.to_modules {
                hash_frame(&mut res_hasher, b"jpms_opn_to", m.as_bytes());
            }
        }
        for u in &jm.uses {
            hash_frame(&mut res_hasher, b"jpms_use", u.as_bytes());
        }
        for (prov, impls) in &jm.provides {
            hash_frame(&mut res_hasher, b"jpms_prov", prov.as_bytes());
            for im in impls {
                hash_frame(&mut res_hasher, b"jpms_impl", im.as_bytes());
            }
        }
    }
    for imp in &imports {
        hash_frame(&mut res_hasher, b"imp", imp.raw_path.as_bytes());
        hash_frame(
            &mut res_hasher,
            b"imp_f",
            &[imp.is_static as u8, imp.is_wildcard as u8],
        );
    }
    for h in &ctx.heritage {
        hash_frame(&mut res_hasher, b"her_owner", h.owner_qualified_name.as_bytes());
        hash_frame(
            &mut res_hasher,
            b"her_kind",
            &[match h.kind {
                JavaHeritageKind::ExtendsClass => 0,
                JavaHeritageKind::ImplementsInterface => 1,
                JavaHeritageKind::ExtendsInterface => 2,
                JavaHeritageKind::Permits => 3,
            }],
        );
        hash_frame(&mut res_hasher, b"her_tgt", h.target_type.as_bytes());
    }
    for sym in &ctx.raw_symbols {
        hash_frame(&mut res_hasher, b"sym_key", sym.key.to_canonical_string().as_bytes());
        hash_frame(&mut res_hasher, b"sym_qname", sym.qualified_name.as_bytes());
        hash_frame(&mut res_hasher, b"sym_kind", sym.kind.as_bytes());
        hash_frame(
            &mut res_hasher,
            b"sym_flags",
            &[
                (sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly) as u8,
                sym.has_parse_error as u8,
                sym.erased_collision_detected as u8,
                match sym.modifiers.visibility {
                    JavaVisibility::Public => 0,
                    JavaVisibility::Protected => 1,
                    JavaVisibility::PackagePrivate => 2,
                    JavaVisibility::Private => 3,
                },
                sym.modifiers.is_static as u8,
                sym.modifiers.is_final as u8,
                sym.modifiers.is_abstract as u8,
                sym.modifiers.is_default as u8,
                sym.modifiers.is_sealed as u8,
                sym.modifiers.is_non_sealed as u8,
            ],
        );
        for ann in &sym.modifiers.annotations {
            hash_frame(&mut res_hasher, b"sym_ann", ann.as_bytes());
        }
        for tp in &sym.type_params {
            hash_frame(&mut res_hasher, b"sym_tp", tp.name.as_bytes());
            for b in &tp.bounds {
                hash_frame(&mut res_hasher, b"sym_tp_b", b.as_bytes());
            }
        }
        if let Some(c) = &sym.callable {
            hash_frame(&mut res_hasher, b"call_sig", c.normalized_full_sig.as_bytes());
            hash_frame(
                &mut res_hasher,
                b"call_f",
                &[c.is_varargs as u8, c.is_compact_record_constructor as u8],
            );
            for p in &c.params {
                hash_frame(&mut res_hasher, b"p_var", &[p.is_varargs as u8]);
                hash_type_spec(&mut res_hasher, b"p_ty", &p.ty);
            }
            if let Some(rt) = &c.return_type {
                hash_type_spec(&mut res_hasher, b"ret_ty", rt);
            }
        }
        if let Some(ft) = &sym.field_type {
            hash_type_spec(&mut res_hasher, b"fld_ty", ft);
        }
        for rc in &sym.record_components {
            hash_frame(
                &mut res_hasher,
                b"rc_name",
                rc.name.as_deref().unwrap_or("").as_bytes(),
            );
            hash_frame(&mut res_hasher, b"rc_var", &[rc.is_varargs as u8]);
            hash_type_spec(&mut res_hasher, b"rc_ty", &rc.ty);
        }
    }
    let resolution_fp = hex::encode(&res_hasher.finalize().as_bytes()[..16]);

    let symbols = std::mem::take(&mut ctx.raw_symbols);
    let heritage = std::mem::take(&mut ctx.heritage);
    let mut type_refs = reserve_extraction_rows(
        scratch.as_deref_mut(), ctx.raw_type_refs.len(), "java-extraction-type-references",
    )?;
    for (idx_opt, mut tr) in std::mem::take(&mut ctx.raw_type_refs) {
        tr.enclosing_symbol = idx_opt
            .and_then(|i| symbols.get(i))
            .map(|s| s.key.to_canonical_string());
        type_refs.push(tr);
    }
    let mut body_events = reserve_extraction_rows(
        scratch.as_deref_mut(), ctx.raw_body_events.len(), "java-extraction-bodies",
    )?;
    for (idx, mut be) in std::mem::take(&mut ctx.raw_body_events) {
        if let Some(sym) = symbols.get(idx) {
            be.enclosing_key = sym.key.to_canonical_string();
            body_events.push(be);
        }
    }
    drop(ctx);

    Ok(JavaFileExtraction {
        rel_path: norm_path,
        package_name,
        is_module_info,
        is_package_info,
        jpms_module,
        imports,
        symbols,
        heritage,
        type_refs,
        body_events,
        parse_status,
        parse_error_count,
        has_wildcard_import,
        body_fp,
        resolution_fp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2b2_ja_parser_reuse_and_varargs_array_equivalence() {
        reset_java_thread_parse_stats();
        let mut parser = new_java_parser().unwrap();
        let s1 = b"package p; class A { void f(String... xs) {} }\n";
        let s2 = b"package p; class A { void f(String[] xs) {} }\n";
        let s3 = b"package p; class A { void f(String xs[]) {} }\n";

        let e1 = extract_java_file_with_parser(Some(&mut parser), "A.java", s1);
        let e2 = extract_java_file_with_parser(Some(&mut parser), "A.java", s2);
        let e3 = extract_java_file_with_parser(Some(&mut parser), "A.java", s3);
        let st = java_thread_parse_stats();
        assert_eq!(st.parser_inits, 1);
        assert_eq!(st.file_parse_calls, 3);

        let f1 = e1.symbols.iter().find(|s| s.name == "f").unwrap();
        let f2 = e2.symbols.iter().find(|s| s.name == "f").unwrap();
        let f3 = e3.symbols.iter().find(|s| s.name == "f").unwrap();

        assert_eq!(f1.key, f2.key);
        assert_eq!(f2.key, f3.key);
        assert!(f1.callable.as_ref().unwrap().is_varargs);
        assert!(!f2.callable.as_ref().unwrap().is_varargs);
        assert!(!f3.callable.as_ref().unwrap().is_varargs);
        assert_ne!(f1.fingerprint, f2.fingerprint);
        assert_ne!(e1.resolution_fp, e2.resolution_fp);
    }

    #[test]
    fn p2b2_ja_receiver_param_and_no_synthetic_ctor() {
        let src = b"package p; class Plain { void m(Plain this, int x) {} }\n";
        let ext = extract_java_file("Plain.java", src);
        assert!(ext.symbols.iter().all(|s| s.kind != "constructor"));
        let m = ext.symbols.iter().find(|s| s.name == "m").unwrap();
        assert_eq!(m.callable.as_ref().unwrap().normalized_full_sig, "params:(int)");
    }

    #[test]
    fn p2b2_ja_module_info_and_package_info() {
        let mod_src = b"open module com.acme.demo {\n  requires transitive com.acme.base;\n  exports com.acme.api to com.acme.client;\n}\n";
        let mod_ext = extract_java_file("src/main/java/module-info.java", mod_src);
        assert!(mod_ext.is_module_info);
        assert_eq!(mod_ext.parse_status, JavaParseStatus::Ok);
        let jm = mod_ext.jpms_module.as_ref().unwrap();
        assert_eq!(jm.module_name, "com.acme.demo");
        assert!(jm.is_open);
        assert_eq!(jm.requires[0].module_name, "com.acme.base");
        assert!(jm.requires[0].is_transitive);
        assert_eq!(jm.exports[0].package_name, "com.acme.api");
        assert_eq!(jm.exports[0].to_modules, vec!["com.acme.client"]);

        let pkg_src = b"@Deprecated\npackage com.acme.api;\n";
        let pkg_ext = extract_java_file("src/main/java/com/acme/api/package-info.java", pkg_src);
        assert!(pkg_ext.is_package_info);
        assert_eq!(pkg_ext.package_name.as_deref(), Some("com.acme.api"));
    }

    #[test]
    fn p2b2_ja_r01_dimensions_ignore_comment_and_annotation_brackets() {
        let comment_1 = b"package p; class D { void f(String /* [ ] [ */ [] xs) {} }\n";
        let comment_2 = b"package p; class D { void f(String [] /* [ ] */ [] xs) {} }\n";
        let annot_1 = b"package p; class D { void f(String @Tag(\"[0][1]\") [] xs) {} }\n";
        let annot_2 = b"package p; class D { void f(String @Tag(\"[a]\") [] @Tag(\"[b]\") [] xs) {} }\n";
        let plain = b"package p; class D { void f(String[] xs) {} }\n";
        let decl_arr = b"package p; class D { void f(String xs /* [ */ []) {} }\n";
        let decl_annot = b"package p; class D { void f(String xs @Tag(\"[0]\") []) {} }\n";
        let varargs_annot = b"package p; class D { void f(String ... @Tag(\"[0]\") xs) {} }\n";

        let get_f = |src: &[u8]| {
            let ext = extract_java_file("D.java", src);
            assert_eq!(ext.parse_status, JavaParseStatus::Ok);
            ext.symbols.into_iter().find(|s| s.name == "f").unwrap()
        };

        let s_c1 = get_f(comment_1);
        let s_c2 = get_f(comment_2);
        let s_a1 = get_f(annot_1);
        let s_a2 = get_f(annot_2);
        let s_pl = get_f(plain);
        let s_da = get_f(decl_arr);
        let s_dn = get_f(decl_annot);
        let s_va = get_f(varargs_annot);

        assert_eq!(s_c1.callable.as_ref().unwrap().normalized_full_sig, "params:(String[])");
        assert_eq!(s_c2.callable.as_ref().unwrap().normalized_full_sig, "params:(String[][])");
        assert_eq!(s_a1.callable.as_ref().unwrap().normalized_full_sig, "params:(String[])");
        assert_eq!(s_a2.callable.as_ref().unwrap().normalized_full_sig, "params:(String[][])");

        assert_eq!(s_c1.key, s_pl.key);
        assert_eq!(s_a1.key, s_pl.key);
        assert_eq!(s_da.key, s_pl.key);
        assert_eq!(s_dn.key, s_pl.key);
        assert_eq!(s_va.key, s_pl.key);

        assert!(!s_pl.callable.as_ref().unwrap().is_varargs);
        assert!(s_va.callable.as_ref().unwrap().is_varargs);

        // Irrelevant comment changes preserve canonical_key, sig_hash, and ast_v2
        let plain_with_comment = b"package p; class D { void f(String /* [ignored] */ [] xs) {} }\n";
        let s_pwc = get_f(plain_with_comment);
        assert_eq!(s_pwc.key, s_pl.key);
        assert_eq!(s_pwc.fingerprint, s_pl.fingerprint);
    }

    #[test]
    fn p2b2_ja_thread_local_parse_stats_isolated_under_concurrency() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Barrier};

        let stop = Arc::new(AtomicBool::new(false));
        let worker_parses = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(Barrier::new(5));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let stop_c = Arc::clone(&stop);
            let wp_c = Arc::clone(&worker_parses);
            let bar_c = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar_c.wait();
                while !stop_c.load(Ordering::Relaxed) {
                    let _ = extract_java_file("Worker.java", b"package w; class W { void k() {} }\n");
                    wp_c.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        barrier.wait();
        reset_java_thread_parse_stats();
        let mut parser = new_java_parser().unwrap();
        let _ = extract_java_file_with_parser(Some(&mut parser), "T.java", b"package t; class T { void a() {} }\n");
        let _ = extract_java_file_with_parser(Some(&mut parser), "T.java", b"package t; class T { void b() {} }\n");
        let _ = extract_java_file_with_parser(Some(&mut parser), "T.java", b"package t; class T { void c() {} }\n");
        let st = java_thread_parse_stats();
        stop.store(true, Ordering::Relaxed);
        for h in handles {
            h.join().unwrap();
        }
        assert!(worker_parses.load(Ordering::Relaxed) > 0);
        assert_eq!(st.parser_inits, 1);
        assert_eq!(st.file_parse_calls, 3);
    }
}
