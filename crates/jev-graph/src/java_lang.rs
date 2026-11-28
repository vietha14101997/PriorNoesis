use crate::ast_v2::{
    assign_sig_hashes, compute_java_ast_v2_reusing, has_java_parse_error_in_subtree_or_scope,
    JavaAstContext, SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use jev_symbol::{Fingerprint, SymbolKey};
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

pub fn new_java_parser() -> Option<Parser> {
    JAVA_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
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

fn count_dimensions_node(dim_node: Node<'_>, source: &[u8]) -> u8 {
    let txt = node_text(dim_node, source);
    txt.bytes().filter(|&b| b == b'[').count().min(u8::MAX as usize) as u8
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
                .map(|d| count_dimensions_node(d, source))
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
                    .map(|d| count_dimensions_node(d, source))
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
                    .map(|d| count_dimensions_node(d, source))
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

struct ExtractCtx<'a> {
    rel_path: &'a str,
    source: &'a [u8],
    cursor: tree_sitter::TreeCursor<'a>,
    hash_buf: Vec<u8>,
    raw_symbols: Vec<JavaSymbol>,
    sig_candidates: Vec<SigCandidate>,
    in_scope_tparams_per_sym: Vec<BTreeMap<String, Vec<String>>>,
    heritage: Vec<JavaHeritageSpec>,
}

fn walk_type_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    decl_node: Node<'a>,
    parent_node: Node<'a>,
    container_stack: &[String],
    inherited_tparams: &BTreeMap<String, Vec<String>>,
    inside_interface: bool,
) {
    let kind_str = match decl_node.kind() {
        "class_declaration" => "class",
        "interface_declaration" => "interface",
        "enum_declaration" => "enum",
        "record_declaration" => "record",
        "annotation_type_declaration" => "annotation",
        _ => return,
    };
    let Some(name_node) = decl_node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, ctx.source).trim().to_string();
    if name.is_empty() {
        return;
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

    let Some(body_node) = decl_node.child_by_field_name("body") else {
        return;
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
    );
}

fn walk_type_body<'a>(
    ctx: &mut ExtractCtx<'a>,
    body_node: Node<'a>,
    container_stack: &[String],
    enclosing_tparams: &BTreeMap<String, Vec<String>>,
    inside_interface: bool,
    record_params_node: Option<Node<'a>>,
    record_components: Vec<JavaParamSpec>,
) {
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
                );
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
                );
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
                        .map(|d| count_dimensions_node(d, ctx.source))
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
                    .map(|d| count_dimensions_node(d, ctx.source))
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
            }
            _ => {}
        }
    }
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
    let norm_path = normalize_java_rel_path(rel_path);
    let file_name = Path::new(&norm_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_module_info = file_name == "module-info.java";
    let is_package_info = file_name == "package-info.java";

    let tree: Option<Tree> = parser_opt.and_then(|p| {
        JAVA_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
        p.parse(source_bytes, None)
    });

    let Some(tree) = tree else {
        return JavaFileExtraction {
            rel_path: norm_path,
            package_name: None,
            is_module_info,
            is_package_info,
            jpms_module: None,
            imports: Vec::new(),
            symbols: Vec::new(),
            heritage: Vec::new(),
            parse_status: JavaParseStatus::Failed,
            parse_error_count: 1,
            has_wildcard_import: false,
            body_fp: String::new(),
            resolution_fp: String::new(),
        };
    };

    let root = tree.root_node();
    let parse_error_count = count_parse_errors(root);
    let mut package_name: Option<String> = None;
    let mut imports = Vec::new();
    let mut jpms_module: Option<JavaJpmsModuleInfo> = None;

    let mut ctx = ExtractCtx {
        rel_path: &norm_path,
        source: source_bytes,
        cursor: root.walk(),
        hash_buf: Vec::with_capacity(BOUNDED_HASH_BUF_CAP),
        raw_symbols: Vec::new(),
        sig_candidates: Vec::new(),
        in_scope_tparams_per_sym: Vec::new(),
        heritage: Vec::new(),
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
                walk_type_decl(&mut ctx, ch, root, &[], &empty_tparams, false);
            }
            _ => {}
        }
    }

    // 1. Apply shared assign_sig_hashes (exact source-signature hashing & duplicate ordinals)
    let sig_res = assign_sig_hashes(&ctx.sig_candidates);
    for (idx, (sh, is_ord)) in sig_res.into_iter().enumerate() {
        ctx.raw_symbols[idx].key.sig_hash = sh;
        if is_ord {
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
        }
    }

    // 2. Conservative erased-signature collision detection per (container, name, kind) callable group
    let mut callable_groups: BTreeMap<(Option<String>, String, String), Vec<usize>> =
        BTreeMap::new();
    for (idx, sym) in ctx.raw_symbols.iter().enumerate() {
        if matches!(sym.kind.as_str(), "method" | "constructor") {
            callable_groups
                .entry((sym.container.clone(), sym.name.clone(), sym.kind.clone()))
                .or_default()
                .push(idx);
        }
    }
    for indices in callable_groups.values() {
        if indices.len() <= 1 {
            continue;
        }
        let erased_list: Vec<Vec<ErasedParam>> = indices
            .iter()
            .map(|&idx| {
                let sym = &ctx.raw_symbols[idx];
                let tparams = &ctx.in_scope_tparams_per_sym[idx];
                match &sym.callable {
                    Some(c) => compute_erased_params(c, tparams, sym.has_parse_error),
                    None => vec![ErasedParam::Indeterminate],
                }
            })
            .collect();
        let mut collides = vec![false; indices.len()];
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
    res_hasher.update(norm_path.as_bytes());
    res_hasher.update(b"\x00");
    if let Some(pkg) = &package_name {
        res_hasher.update(pkg.as_bytes());
    }
    res_hasher.update(b"\x00");
    if let Some(jm) = &jpms_module {
        res_hasher.update(jm.module_name.as_bytes());
        res_hasher.update(&[jm.is_open as u8]);
        for r in &jm.requires {
            res_hasher.update(r.module_name.as_bytes());
            res_hasher.update(&[r.is_transitive as u8, r.is_static as u8]);
        }
        for e in &jm.exports {
            res_hasher.update(e.package_name.as_bytes());
            for m in &e.to_modules {
                res_hasher.update(m.as_bytes());
            }
        }
        for o in &jm.opens {
            res_hasher.update(o.package_name.as_bytes());
            for m in &o.to_modules {
                res_hasher.update(m.as_bytes());
            }
        }
    }
    for imp in &imports {
        res_hasher.update(imp.raw_path.as_bytes());
        res_hasher.update(&[imp.is_static as u8, imp.is_wildcard as u8]);
    }
    for h in &ctx.heritage {
        res_hasher.update(h.owner_qualified_name.as_bytes());
        res_hasher.update(h.target_type.as_bytes());
    }
    for sym in &ctx.raw_symbols {
        res_hasher.update(sym.key.to_canonical_string().as_bytes());
        res_hasher.update(&[
            (sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly) as u8,
            sym.erased_collision_detected as u8,
            sym.modifiers.is_static as u8,
            sym.modifiers.is_final as u8,
            sym.modifiers.is_abstract as u8,
        ]);
        for ann in &sym.modifiers.annotations {
            res_hasher.update(ann.as_bytes());
        }
        for tp in &sym.type_params {
            res_hasher.update(tp.name.as_bytes());
            for b in &tp.bounds {
                res_hasher.update(b.as_bytes());
            }
        }
        if let Some(c) = &sym.callable {
            res_hasher.update(c.normalized_full_sig.as_bytes());
            res_hasher.update(&[c.is_varargs as u8, c.is_compact_record_constructor as u8]);
            if let Some(rt) = &c.return_type {
                res_hasher.update(rt.normalized_source.as_bytes());
            }
        }
        if let Some(ft) = &sym.field_type {
            res_hasher.update(ft.normalized_source.as_bytes());
        }
    }
    let resolution_fp = hex::encode(&res_hasher.finalize().as_bytes()[..16]);

    let symbols = std::mem::take(&mut ctx.raw_symbols);
    let heritage = std::mem::take(&mut ctx.heritage);
    drop(ctx);

    JavaFileExtraction {
        rel_path: norm_path,
        package_name,
        is_module_info,
        is_package_info,
        jpms_module,
        imports,
        symbols,
        heritage,
        parse_status,
        parse_error_count,
        has_wildcard_import,
        body_fp,
        resolution_fp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static JAVA_PARSE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn p2b2_ja_parser_reuse_and_varargs_array_equivalence() {
        let _guard = JAVA_PARSE_TEST_LOCK.lock().unwrap();
        reset_java_parse_stats();
        let mut parser = new_java_parser().unwrap();
        let s1 = b"package p; class A { void f(String... xs) {} }\n";
        let s2 = b"package p; class A { void f(String[] xs) {} }\n";
        let s3 = b"package p; class A { void f(String xs[]) {} }\n";

        let e1 = extract_java_file_with_parser(Some(&mut parser), "A.java", s1);
        let e2 = extract_java_file_with_parser(Some(&mut parser), "A.java", s2);
        let e3 = extract_java_file_with_parser(Some(&mut parser), "A.java", s3);
        let st = java_parse_stats();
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
        let _guard = JAVA_PARSE_TEST_LOCK.lock().unwrap();
        let src = b"package p; class Plain { void m(Plain this, int x) {} }\n";
        let ext = extract_java_file("Plain.java", src);
        assert!(ext.symbols.iter().all(|s| s.kind != "constructor"));
        let m = ext.symbols.iter().find(|s| s.name == "m").unwrap();
        assert_eq!(m.callable.as_ref().unwrap().normalized_full_sig, "params:(int)");
    }

    #[test]
    fn p2b2_ja_module_info_and_package_info() {
        let _guard = JAVA_PARSE_TEST_LOCK.lock().unwrap();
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
}
