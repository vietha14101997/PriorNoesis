use crate::ast_v2::{
    assign_sig_hashes, compute_csharp_ast_v2_reusing, has_csharp_parse_error_in_subtree_or_scope,
    CSharpAstContext, SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use jev_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tree_sitter::{Node, Parser, Tree};

static CSHARP_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static CSHARP_FILE_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CSharpParseStats {
    pub parser_inits: u64,
    pub file_parse_calls: u64,
}

pub fn reset_csharp_parse_stats() {
    CSHARP_PARSER_INITS.store(0, Ordering::SeqCst);
    CSHARP_FILE_PARSE_CALLS.store(0, Ordering::SeqCst);
}

pub fn csharp_parse_stats() -> CSharpParseStats {
    CSharpParseStats {
        parser_inits: CSHARP_PARSER_INITS.load(Ordering::SeqCst),
        file_parse_calls: CSHARP_FILE_PARSE_CALLS.load(Ordering::SeqCst),
    }
}

#[cfg(test)]
thread_local! {
    static CSHARP_THREAD_PARSER_INITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static CSHARP_THREAD_FILE_PARSE_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_csharp_thread_parse_stats() {
    CSHARP_THREAD_PARSER_INITS.with(|c| c.set(0));
    CSHARP_THREAD_FILE_PARSE_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
fn csharp_thread_parse_stats() -> CSharpParseStats {
    CSharpParseStats {
        parser_inits: CSHARP_THREAD_PARSER_INITS.with(|c| c.get()),
        file_parse_calls: CSHARP_THREAD_FILE_PARSE_CALLS.with(|c| c.get()),
    }
}

pub fn new_csharp_parser() -> Option<Parser> {
    CSHARP_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    CSHARP_THREAD_PARSER_INITS.with(|c| c.set(c.get() + 1));
    let mut parser = Parser::new();
    let lang_obj = tree_sitter_c_sharp::LANGUAGE.into();
    parser.set_language(&lang_obj).ok()?;
    Some(parser)
}

pub fn normalize_csharp_rel_path(rel_path: &str) -> String {
    let norm = rel_path.trim().replace('\\', "/");
    norm.strip_prefix("./").unwrap_or(&norm).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CSharpParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl CSharpParseStatus {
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
pub enum CsVisibility {
    Public,
    Internal,
    Protected,
    ProtectedInternal,
    PrivateProtected,
    Private,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsModifiers {
    pub visibility: CsVisibility,
    pub is_static: bool,
    pub is_partial: bool,
    pub is_abstract: bool,
    pub is_sealed: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub is_new: bool,
    pub is_readonly: bool,
    pub is_ref: bool,
    pub is_async: bool,
    pub is_extern: bool,
    pub is_unsafe: bool,
    pub is_const: bool,
    pub is_file_local: bool,
    pub annotations: Vec<String>,
}

impl Default for CsModifiers {
    fn default() -> Self {
        Self {
            visibility: CsVisibility::Private,
            is_static: false,
            is_partial: false,
            is_abstract: false,
            is_sealed: false,
            is_virtual: false,
            is_override: false,
            is_new: false,
            is_readonly: false,
            is_ref: false,
            is_async: false,
            is_extern: false,
            is_unsafe: false,
            is_const: false,
            is_file_local: false,
            annotations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsTypeKind {
    Class,
    Struct,
    Interface,
    Enum,
    RecordClass,
    RecordStruct,
    Delegate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsPassMode {
    Value,
    Ref,
    Out,
    In,
    RefReadonly,
}

impl CsPassMode {
    fn sig_tag(self) -> &'static str {
        match self {
            Self::Value => "val",
            Self::Ref => "ref",
            Self::Out => "out",
            Self::In => "in",
            Self::RefReadonly => "ref_readonly",
        }
    }

    fn is_by_ref(self) -> bool {
        !matches!(self, Self::Value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsTypeParamSpec {
    pub name: String,
    pub variance: Option<String>,
    pub constraints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsTypeSpec {
    pub normalized_source: String,
    pub semantic_collision_norm: String,
    pub raw_spelling: String,
    pub is_predefined_value_type: bool,
    pub is_predefined_ref_type: bool,
    pub contains_dynamic: bool,
    pub contains_nullable_annotation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsParamSpec {
    pub name: Option<String>,
    pub ty: CsTypeSpec,
    pub pass_mode: CsPassMode,
    pub is_params: bool,
    pub is_this_extension: bool,
    pub is_scoped: bool,
    pub has_default_value: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsCallableMeta {
    pub params: Vec<CsParamSpec>,
    pub is_params: bool,
    pub is_extension_method: bool,
    pub is_static_constructor: bool,
    pub is_partial: bool,
    pub has_body: bool,
    pub method_generic_arity: u8,
    pub explicit_interface: Option<String>,
    pub return_type: Option<CsTypeSpec>,
    pub normalized_full_sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsTypeMeta {
    pub type_kind: CsTypeKind,
    pub namespace_name: Option<String>,
    pub type_path_with_arity: String,
    pub logical_fqn_with_arity: String,
    pub generic_arity: u8,
    pub is_partial: bool,
    pub is_file_local: bool,
    pub has_primary_constructor: bool,
    pub primary_constructor_params: Vec<CsParamSpec>,
    pub has_conditional_members: bool,
    pub has_unsupported_members: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsUsingDirective {
    pub raw_target: String,
    pub alias: Option<String>,
    pub is_global: bool,
    pub is_static: bool,
    pub is_unsupported_alias: bool,
    pub namespace_scope: Option<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsHeritageSpec {
    pub owner_qualified_name: String,
    pub owner_logical_fqn: String,
    pub target_type: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsScopeBarrier {
    pub enclosing_symbol: Option<String>,
    pub kind: String,
    pub bound_names: Vec<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsSymbol {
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
    pub namespace_name: Option<String>,
    pub explicit_interface: Option<String>,
    pub modifiers: CsModifiers,
    pub type_params: Vec<CsTypeParamSpec>,
    pub type_meta: Option<CsTypeMeta>,
    pub callable: Option<CsCallableMeta>,
    pub member_type: Option<CsTypeSpec>,
    pub semantic_collision_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CSharpFileExtraction {
    pub rel_path: String,
    pub usings: Vec<CsUsingDirective>,
    pub has_extern_alias: bool,
    pub has_top_level_statements: bool,
    pub has_conditional_compilation: bool,
    pub conditional_region_lines: Vec<u32>,
    pub symbols: Vec<CsSymbol>,
    pub heritage: Vec<CsHeritageSpec>,
    pub scope_barriers: Vec<CsScopeBarrier>,
    pub parse_status: CSharpParseStatus,
    pub parse_error_count: u32,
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
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.is_error() || n.is_missing() {
            count = count.saturating_add(1);
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    count
}

fn clean_text_no_comments(node: Node<'_>, source: &[u8]) -> String {
    if node.kind() == "comment" {
        return String::new();
    }
    if node.child_count() == 0 {
        return node_text(node, source).trim().to_string();
    }
    let mut out = String::new();
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "comment" {
            continue;
        }
        let part = clean_text_no_comments(ch, source);
        if part.is_empty() {
            continue;
        }
        if !out.is_empty()
            && !out.ends_with('.')
            && !out.ends_with("::")
            && !out.ends_with('<')
            && !part.starts_with('.')
            && !part.starts_with("::")
            && !part.starts_with('<')
            && !part.starts_with('>')
            && !part.starts_with(',')
            && !part.starts_with('[')
            && !part.starts_with(']')
            && !part.starts_with('(')
            && !part.starts_with(')')
            && !part.starts_with('?')
        {
            out.push(' ');
        }
        out.push_str(&part);
    }
    out
}

fn is_predefined_value_keyword(k: &str) -> bool {
    matches!(
        k,
        "bool"
            | "byte"
            | "sbyte"
            | "short"
            | "ushort"
            | "int"
            | "uint"
            | "long"
            | "ulong"
            | "float"
            | "double"
            | "decimal"
            | "char"
            | "nint"
            | "nuint"
    )
}

fn is_predefined_ref_keyword(k: &str) -> bool {
    matches!(k, "string" | "object" | "dynamic")
}

fn system_type_to_predefined_keyword(sys_name: &str) -> Option<&'static str> {
    match sys_name {
        "Boolean" => Some("bool"),
        "Byte" => Some("byte"),
        "SByte" => Some("sbyte"),
        "Int16" => Some("short"),
        "UInt16" => Some("ushort"),
        "Int32" => Some("int"),
        "UInt32" => Some("uint"),
        "Int64" => Some("long"),
        "UInt64" => Some("ulong"),
        "Single" => Some("float"),
        "Double" => Some("double"),
        "Decimal" => Some("decimal"),
        "Char" => Some("char"),
        "String" => Some("string"),
        "Object" => Some("object"),
        "Void" => Some("void"),
        "IntPtr" => Some("nint"),
        "UIntPtr" => Some("nuint"),
        _ => None,
    }
}

fn resolve_binder(
    name: &str,
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
) -> Option<String> {
    if let Some(idx) = method_tparams.iter().position(|t| t == name) {
        return Some(format!("^M:{idx}"));
    }
    for (depth_rev, scope) in type_scopes.iter().rev().enumerate() {
        if let Some(idx) = scope.iter().position(|t| t == name) {
            let depth = type_scopes.len() - 1 - depth_rev;
            return Some(format!("^T{depth}:{idx}"));
        }
    }
    None
}

fn count_array_rank(rank_node: Node<'_>) -> usize {
    let mut commas = 0usize;
    let mut cur = rank_node.walk();
    for ch in rank_node.children(&mut cur) {
        if !ch.is_named() && ch.kind() == "," {
            commas += 1;
        }
    }
    commas + 1
}

#[derive(Debug, Clone)]
struct NormTypeAcc {
    src: String,
    col: String,
    is_predef_val: bool,
    is_predef_ref: bool,
    has_dynamic: bool,
    has_nullable: bool,
}

fn extract_generic_single_type_arg<'a, 'b>(
    node: Node<'a>,
    source: &'b [u8],
) -> Option<(&'b str, Node<'a>)> {
    let mut base_name: Option<&str> = None;
    let mut type_args: Vec<Node<'a>> = Vec::new();
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "identifier" && base_name.is_none() {
            base_name = Some(node_text(ch, source).trim());
        } else if ch.kind() == "type_argument_list" {
            let mut ac = ch.walk();
            for targ in ch.children(&mut ac) {
                if targ.is_named() && targ.kind() != "comment" {
                    type_args.push(targ);
                }
            }
        }
    }
    if type_args.len() == 1 {
        base_name.map(|b| (b, type_args[0]))
    } else {
        None
    }
}

fn normalize_csharp_type_node(
    node: Node<'_>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    has_local_system: bool,
) -> NormTypeAcc {
    match node.kind() {
        "predefined_type" => {
            let kw = node_text(node, source).trim().to_string();
            let col = if kw == "dynamic" {
                "object".to_string()
            } else {
                kw.clone()
            };
            NormTypeAcc {
                is_predef_val: is_predefined_value_keyword(&kw),
                is_predef_ref: is_predefined_ref_keyword(&kw),
                has_dynamic: kw == "dynamic",
                has_nullable: false,
                src: kw,
                col,
            }
        }
        "identifier" => {
            let id = node_text(node, source).trim();
            if id == "dynamic" {
                return NormTypeAcc {
                    src: "dynamic".to_string(),
                    col: "object".to_string(),
                    is_predef_val: false,
                    is_predef_ref: true,
                    has_dynamic: true,
                    has_nullable: false,
                };
            }
            if let Some(b) = resolve_binder(id, type_scopes, method_tparams) {
                return NormTypeAcc {
                    src: b.clone(),
                    col: b,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                };
            }
            NormTypeAcc {
                src: id.to_string(),
                col: id.to_string(),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: false,
                has_nullable: false,
            }
        }
        "alias_qualified_name" => {
            let Some(alias_node) = node.child_by_field_name("alias") else {
                let raw = clean_text_no_comments(node, source).replace(' ', "");
                return NormTypeAcc {
                    src: raw.clone(),
                    col: raw,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                };
            };
            let alias_str = clean_text_no_comments(alias_node, source).replace(' ', "");
            let Some(name_node) = node.child_by_field_name("name") else {
                let raw = clean_text_no_comments(node, source).replace(' ', "");
                return NormTypeAcc {
                    src: raw.clone(),
                    col: raw,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                };
            };
            let name_acc = if name_node.kind() == "generic_name" {
                normalize_csharp_type_node(
                    name_node,
                    source,
                    type_scopes,
                    method_tparams,
                    has_local_system,
                )
            } else {
                let v = clean_text_no_comments(name_node, source).replace(' ', "");
                NormTypeAcc {
                    src: v.clone(),
                    col: v,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                }
            };
            NormTypeAcc {
                src: format!("{alias_str}::{}", name_acc.src),
                col: format!("{alias_str}::{}", name_acc.col),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: name_acc.has_dynamic,
                has_nullable: name_acc.has_nullable,
            }
        }
        "qualified_name" => {
            let (Some(qual_node), Some(name_node)) = (
                node.child_by_field_name("qualifier"),
                node.child_by_field_name("name"),
            ) else {
                let raw = clean_text_no_comments(node, source).replace(' ', "");
                return NormTypeAcc {
                    src: raw.clone(),
                    col: raw,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                };
            };
            let qual_acc = if matches!(
                qual_node.kind(),
                "generic_name" | "qualified_name" | "alias_qualified_name"
            ) {
                normalize_csharp_type_node(
                    qual_node,
                    source,
                    type_scopes,
                    method_tparams,
                    has_local_system,
                )
            } else {
                let v = clean_text_no_comments(qual_node, source).replace(' ', "");
                NormTypeAcc {
                    src: v.clone(),
                    col: v,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                }
            };
            let name_acc = if name_node.kind() == "generic_name" {
                normalize_csharp_type_node(
                    name_node,
                    source,
                    type_scopes,
                    method_tparams,
                    has_local_system,
                )
            } else {
                let v = clean_text_no_comments(name_node, source).replace(' ', "");
                NormTypeAcc {
                    src: v.clone(),
                    col: v,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                }
            };
            let is_established_system =
                qual_acc.src == "global::System" || (!has_local_system && qual_acc.src == "System");
            if is_established_system {
                if name_node.kind() != "generic_name" {
                    if let Some(kw) = system_type_to_predefined_keyword(&name_acc.src) {
                        return NormTypeAcc {
                            src: kw.to_string(),
                            col: kw.to_string(),
                            is_predef_val: is_predefined_value_keyword(kw),
                            is_predef_ref: is_predefined_ref_keyword(kw),
                            has_dynamic: false,
                            has_nullable: false,
                        };
                    }
                } else if let Some((gname, targ)) = extract_generic_single_type_arg(name_node, source)
                {
                    if gname == "Nullable" {
                        let inner = normalize_csharp_type_node(
                            targ,
                            source,
                            type_scopes,
                            method_tparams,
                            has_local_system,
                        );
                        let col = if inner.is_predef_val {
                            format!("{}?", inner.col)
                        } else {
                            inner.col.clone()
                        };
                        return NormTypeAcc {
                            src: format!("{}?", inner.src),
                            col,
                            is_predef_val: false,
                            is_predef_ref: false,
                            has_dynamic: inner.has_dynamic,
                            has_nullable: true,
                        };
                    }
                }
            }
            NormTypeAcc {
                src: format!("{}.{}", qual_acc.src, name_acc.src),
                col: format!("{}.{}", qual_acc.col, name_acc.col),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: qual_acc.has_dynamic || name_acc.has_dynamic,
                has_nullable: qual_acc.has_nullable || name_acc.has_nullable,
            }
        }
        "generic_name" => {
            let mut base_name = String::new();
            let mut arg_srcs = Vec::new();
            let mut arg_cols = Vec::new();
            let mut has_dynamic = false;
            let mut has_nullable = false;
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "identifier" {
                    base_name = node_text(ch, source).trim().to_string();
                } else if ch.kind() == "type_argument_list" {
                    let mut ac = ch.walk();
                    for targ in ch.children(&mut ac) {
                        if targ.is_named() && targ.kind() != "comment" {
                            let nt = normalize_csharp_type_node(
                                targ,
                                source,
                                type_scopes,
                                method_tparams,
                                has_local_system,
                            );
                            has_dynamic |= nt.has_dynamic;
                            has_nullable |= nt.has_nullable;
                            arg_srcs.push(nt.src);
                            arg_cols.push(nt.col);
                        }
                    }
                }
            }
            NormTypeAcc {
                src: format!("{base_name}<{}>", arg_srcs.join(",")),
                col: format!("{base_name}<{}>", arg_cols.join(",")),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic,
                has_nullable,
            }
        }
        "array_type" => {
            let elem = node.child_by_field_name("type").map(|t| {
                normalize_csharp_type_node(
                    t,
                    source,
                    type_scopes,
                    method_tparams,
                    has_local_system,
                )
            });
            let mut rank_suffix = String::new();
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "array_rank_specifier" {
                    let rank = count_array_rank(ch);
                    rank_suffix.push('[');
                    for _ in 1..rank {
                        rank_suffix.push(',');
                    }
                    rank_suffix.push(']');
                }
            }
            if rank_suffix.is_empty() {
                rank_suffix.push_str("[]");
            }
            match elem {
                Some(e) => NormTypeAcc {
                    src: format!("{}{rank_suffix}", e.src),
                    col: format!("{}{rank_suffix}", e.col),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: e.has_dynamic,
                    has_nullable: e.has_nullable,
                },
                None => NormTypeAcc {
                    src: rank_suffix.clone(),
                    col: rank_suffix,
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                },
            }
        }
        "nullable_type" => {
            let inner = node
                .child_by_field_name("type")
                .or_else(|| {
                    let mut c = node.walk();
                    let found = node
                        .children(&mut c)
                        .find(|ch| ch.is_named() && ch.kind() != "comment");
                    found
                })
                .map(|t| {
                    normalize_csharp_type_node(
                        t,
                        source,
                        type_scopes,
                        method_tparams,
                        has_local_system,
                    )
                });
            match inner {
                Some(i) => {
                    let col = if i.is_predef_val {
                        format!("{}?", i.col)
                    } else {
                        // Reference types, arrays, type params, and unresolved spellings strip `?`
                        // so unresolved `Foo` vs `Foo?` conservatively collide.
                        i.col.clone()
                    };
                    NormTypeAcc {
                        src: format!("{}?", i.src),
                        col,
                        is_predef_val: false,
                        is_predef_ref: false,
                        has_dynamic: i.has_dynamic,
                        has_nullable: true,
                    }
                }
                None => NormTypeAcc {
                    src: "?".to_string(),
                    col: "?".to_string(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: true,
                },
            }
        }
        "tuple_type" => {
            let mut elems_src = Vec::new();
            let mut elems_col = Vec::new();
            let mut has_dynamic = false;
            let mut has_nullable = false;
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "tuple_element" {
                    if let Some(ty_node) = ch.child_by_field_name("type") {
                        let nt = normalize_csharp_type_node(
                            ty_node,
                            source,
                            type_scopes,
                            method_tparams,
                            has_local_system,
                        );
                        has_dynamic |= nt.has_dynamic;
                        has_nullable |= nt.has_nullable;
                        elems_src.push(nt.src);
                        elems_col.push(nt.col);
                    }
                }
            }
            NormTypeAcc {
                src: format!("({})", elems_src.join(",")),
                col: format!("({})", elems_col.join(",")),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic,
                has_nullable,
            }
        }
        "scoped_type" => match node.child_by_field_name("type") {
            Some(t) => normalize_csharp_type_node(
                t,
                source,
                type_scopes,
                method_tparams,
                has_local_system,
            ),
            None => NormTypeAcc {
                src: String::new(),
                col: String::new(),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: false,
                has_nullable: false,
            },
        },
        "ref_type" => {
            let mut cur = node.walk();
            let is_readonly = node
                .children(&mut cur)
                .any(|c| !c.is_named() && c.kind() == "readonly");
            let prefix = if is_readonly { "ref readonly " } else { "ref " };
            let inner = node.child_by_field_name("type").map(|t| {
                normalize_csharp_type_node(
                    t,
                    source,
                    type_scopes,
                    method_tparams,
                    has_local_system,
                )
            });
            match inner {
                Some(i) => NormTypeAcc {
                    src: format!("{prefix}{}", i.src),
                    col: format!("{prefix}{}", i.col),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: i.has_dynamic,
                    has_nullable: i.has_nullable,
                },
                None => NormTypeAcc {
                    src: prefix.trim().to_string(),
                    col: prefix.trim().to_string(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                },
            }
        }
        _ => {
            let raw = clean_text_no_comments(node, source);
            NormTypeAcc {
                src: raw.clone(),
                col: raw,
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: false,
                has_nullable: false,
            }
        }
    }
}

fn build_type_spec(
    node: Node<'_>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    has_local_system: bool,
) -> CsTypeSpec {
    let raw_spelling = clean_text_no_comments(node, source);
    let acc = normalize_csharp_type_node(
        node,
        source,
        type_scopes,
        method_tparams,
        has_local_system,
    );
    CsTypeSpec {
        normalized_source: acc.src,
        semantic_collision_norm: acc.col,
        raw_spelling,
        is_predefined_value_type: acc.is_predef_val,
        is_predefined_ref_type: acc.is_predef_ref,
        contains_dynamic: acc.has_dynamic,
        contains_nullable_annotation: acc.has_nullable,
    }
}

fn collect_modifiers<'a>(node: Node<'a>, source: &[u8], default_vis: CsVisibility) -> (CsModifiers, Vec<Node<'a>>) {
    let mut mods = CsModifiers {
        visibility: default_vis,
        ..Default::default()
    };
    let mut mod_nodes = Vec::new();
    let mut has_public = false;
    let mut has_private = false;
    let mut has_protected = false;
    let mut has_internal = false;
    let mut has_file = false;

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "modifier" {
            mod_nodes.push(ch);
            let txt = node_text(ch, source).trim();
            match txt {
                "public" => has_public = true,
                "private" => has_private = true,
                "protected" => has_protected = true,
                "internal" => has_internal = true,
                "file" => {
                    has_file = true;
                    mods.is_file_local = true;
                }
                "static" => mods.is_static = true,
                "partial" => mods.is_partial = true,
                "abstract" => mods.is_abstract = true,
                "sealed" => mods.is_sealed = true,
                "virtual" => mods.is_virtual = true,
                "override" => mods.is_override = true,
                "new" => mods.is_new = true,
                "readonly" => mods.is_readonly = true,
                "ref" => mods.is_ref = true,
                "async" => mods.is_async = true,
                "extern" => mods.is_extern = true,
                "unsafe" => mods.is_unsafe = true,
                "const" => mods.is_const = true,
                _ => {}
            }
        } else if ch.kind() == "attribute_list" {
            mod_nodes.push(ch);
            let txt = clean_text_no_comments(ch, source);
            if !txt.is_empty() {
                mods.annotations.push(txt);
            }
        }
    }

    if has_file {
        mods.visibility = CsVisibility::File;
    } else if has_public {
        mods.visibility = CsVisibility::Public;
    } else if has_protected && has_internal {
        mods.visibility = CsVisibility::ProtectedInternal;
    } else if has_private && has_protected {
        mods.visibility = CsVisibility::PrivateProtected;
    } else if has_protected {
        mods.visibility = CsVisibility::Protected;
    } else if has_internal {
        mods.visibility = CsVisibility::Internal;
    } else if has_private {
        mods.visibility = CsVisibility::Private;
    }

    (mods, mod_nodes)
}

fn find_type_parameter_list<'a>(node: Node<'a>) -> Option<Node<'a>> {
    if let Some(tp) = node.child_by_field_name("type_parameters") {
        if tp.kind() == "type_parameter_list" {
            return Some(tp);
        }
    }
    let mut cur = node.walk();
    let found = node
        .children(&mut cur)
        .find(|ch| ch.kind() == "type_parameter_list");
    found
}

fn find_primary_ctor_param_list<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cur = node.walk();
    let found = node
        .children(&mut cur)
        .find(|ch| ch.kind() == "parameter_list");
    found
}

fn extract_type_params(node: Node<'_>, source: &[u8]) -> Vec<CsTypeParamSpec> {
    let Some(tp_list) = find_type_parameter_list(node) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = tp_list.walk();
    for ch in tp_list.children(&mut cur) {
        if ch.kind() == "type_parameter" {
            if let Some(name_node) = ch.child_by_field_name("name") {
                let name = node_text(name_node, source).trim().to_string();
                let mut variance = None;
                let mut tc = ch.walk();
                for sub in ch.children(&mut tc) {
                    if !sub.is_named() && matches!(sub.kind(), "in" | "out") {
                        variance = Some(sub.kind().to_string());
                    }
                }
                if !name.is_empty() {
                    out.push(CsTypeParamSpec {
                        name,
                        variance,
                        constraints: Vec::new(),
                    });
                }
            }
        }
    }

    let mut ccur = node.walk();
    for ch in node.children(&mut ccur) {
        if ch.kind() == "type_parameter_constraints_clause" {
            let mut target_id = None;
            let mut constraints = Vec::new();
            let mut kc = ch.walk();
            for sub in ch.children(&mut kc) {
                if sub.kind() == "identifier" && target_id.is_none() {
                    target_id = Some(node_text(sub, source).trim().to_string());
                } else if sub.kind() == "type_parameter_constraint" {
                    let ctxt = clean_text_no_comments(sub, source);
                    if !ctxt.is_empty() {
                        constraints.push(ctxt);
                    }
                }
            }
            if let Some(tid) = target_id {
                if let Some(tp) = out.iter_mut().find(|t| t.name == tid) {
                    tp.constraints.extend(constraints);
                }
            }
        }
    }
    out
}

fn extract_parameters(
    plist_opt: Option<Node<'_>>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    has_local_system: bool,
) -> Vec<CsParamSpec> {
    let Some(plist) = plist_opt else {
        return Vec::new();
    };
    let mut cur = plist.walk();
    let children: Vec<Node<'_>> = plist.children(&mut cur).collect();
    let mut params = Vec::new();
    let mut i = 0usize;
    while i < children.len() {
        let ch = children[i];
        if ch.kind() == "parameter" {
            let pname = ch
                .child_by_field_name("name")
                .map(|n| node_text(n, source).trim().to_string())
                .filter(|s| !s.is_empty());

            let mut mod_tokens = Vec::new();
            let mut has_default_value = false;
            let mut pc = ch.walk();
            for sub in ch.children(&mut pc) {
                if sub.kind() == "modifier" {
                    mod_tokens.push(node_text(sub, source).trim());
                } else if !sub.is_named() && sub.kind() == "=" {
                    has_default_value = true;
                }
            }
            let is_params = mod_tokens.contains(&"params");
            let is_this_extension = mod_tokens.contains(&"this");
            let type_node = ch.child_by_field_name("type");
            let is_scoped = mod_tokens.contains(&"scoped")
                || type_node.is_some_and(|t| t.kind() == "scoped_type");
            let pass_mode = if mod_tokens.contains(&"ref") && mod_tokens.contains(&"readonly") {
                CsPassMode::RefReadonly
            } else if mod_tokens.contains(&"ref") {
                CsPassMode::Ref
            } else if mod_tokens.contains(&"out") {
                CsPassMode::Out
            } else if mod_tokens.contains(&"in") {
                CsPassMode::In
            } else {
                CsPassMode::Value
            };

            let ty = match type_node {
                Some(tn) => build_type_spec(tn, source, type_scopes, method_tparams, has_local_system),
                None => CsTypeSpec {
                    normalized_source: String::new(),
                    semantic_collision_norm: String::new(),
                    raw_spelling: String::new(),
                    is_predefined_value_type: false,
                    is_predefined_ref_type: false,
                    contains_dynamic: false,
                    contains_nullable_annotation: false,
                },
            };

            params.push(CsParamSpec {
                name: pname,
                ty,
                pass_mode,
                is_params,
                is_this_extension,
                is_scoped,
                has_default_value,
            });
            i += 1;
        } else if !ch.is_named() && ch.kind() == "params" {
            // tree-sitter-c-sharp 0.23.5 inlines `params <type> <name>` directly on `parameter_list`
            let mut j = i + 1;
            let mut type_node: Option<Node<'_>> = None;
            let mut name_node: Option<Node<'_>> = None;
            while j < children.len() {
                let c = children[j];
                if !c.is_named() && matches!(c.kind(), "," | ")") {
                    break;
                }
                if c.is_named() && !matches!(c.kind(), "comment" | "attribute_list" | "parameter") {
                    if type_node.is_none() {
                        type_node = Some(c);
                    } else if c.kind() == "identifier" && name_node.is_none() {
                        name_node = Some(c);
                    }
                }
                j += 1;
            }
            if let Some(tn) = type_node {
                let pname = name_node
                    .map(|n| node_text(n, source).trim().to_string())
                    .filter(|s| !s.is_empty());
                let ty = build_type_spec(tn, source, type_scopes, method_tparams, has_local_system);
                params.push(CsParamSpec {
                    name: pname,
                    ty,
                    pass_mode: CsPassMode::Value,
                    is_params: true,
                    is_this_extension: false,
                    is_scoped: false,
                    has_default_value: false,
                });
            }
            i = j;
        } else {
            i += 1;
        }
    }
    params
}

fn build_callable_full_sig(
    method_generic_arity: u8,
    explicit_interface: Option<&str>,
    is_static_constructor: bool,
    params: &[CsParamSpec],
) -> String {
    let p_str: Vec<String> = params
        .iter()
        .map(|p| format!("{}:{}", p.pass_mode.sig_tag(), p.ty.normalized_source))
        .collect();
    let iface_part = explicit_interface.unwrap_or("");
    let role_part = if is_static_constructor { "cctor" } else { "call" };
    format!(
        "tp:{method_generic_arity}|iface:{iface_part}|role:{role_part}|params:({})",
        p_str.join(",")
    )
}

fn extract_explicit_interface(
    node: Node<'_>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    has_local_system: bool,
) -> Option<String> {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "explicit_interface_specifier" {
            let mut sub_cur = ch.walk();
            let t_node_opt = ch
                .children(&mut sub_cur)
                .find(|n| n.is_named() && n.kind() != "comment");
            if let Some(t_node) = t_node_opt {
                let spec = build_type_spec(
                    t_node,
                    source,
                    type_scopes,
                    method_tparams,
                    has_local_system,
                );
                if !spec.normalized_source.is_empty() {
                    return Some(spec.normalized_source);
                }
            }
        }
    }
    None
}

fn extract_doc_comment(node: Node<'_>, source: &[u8]) -> Option<String> {
    let mut lines = Vec::new();
    let mut prev = node.prev_sibling();
    while let Some(p) = prev {
        if p.kind() == "comment" {
            let txt = node_text(p, source).trim();
            if let Some(doc) = txt.strip_prefix("///") {
                lines.push(doc.trim().to_string());
                prev = p.prev_sibling();
                continue;
            }
        }
        break;
    }
    if lines.is_empty() {
        None
    } else {
        lines.reverse();
        Some(lines.join("\n"))
    }
}

fn format_type_name_with_arity(raw_name: &str, arity: usize) -> String {
    if arity > 0 {
        format!("{raw_name}`{arity}")
    } else {
        raw_name.to_string()
    }
}

fn qualified_logical_fqn(ns: Option<&str>, type_path: &str) -> String {
    match ns {
        Some(n) if !n.is_empty() => format!("{n}.{type_path}"),
        _ => type_path.to_string(),
    }
}

struct ExtractCtx<'a> {
    rel_path: &'a str,
    source: &'a [u8],
    cursor: tree_sitter::TreeCursor<'a>,
    hash_buf: Vec<u8>,
    has_local_system: bool,
    usings: Vec<CsUsingDirective>,
    has_extern_alias: bool,
    has_top_level_statements: bool,
    has_conditional_compilation: bool,
    conditional_region_lines: Vec<u32>,
    raw_symbols: Vec<CsSymbol>,
    sig_candidates: Vec<SigCandidate>,
    heritage: Vec<CsHeritageSpec>,
    scope_barriers: Vec<CsScopeBarrier>,
}

fn has_local_system_decl(root: Node<'_>, source: &[u8]) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "delegate_declaration" => {
                if let Some(nm) = n.child_by_field_name("name") {
                    if node_text(nm, source).trim() == "System" {
                        return true;
                    }
                }
            }
            "using_directive" => {
                if let Some(nm) = n.child_by_field_name("name") {
                    if node_text(nm, source).trim() == "System" {
                        return true;
                    }
                } else {
                    let mut cur = n.walk();
                    let has_eq = n.children(&mut cur).any(|c| !c.is_named() && c.kind() == "=");
                    if has_eq {
                        let mut c2 = n.walk();
                        let first_id = n.children(&mut c2).find(|c| c.kind() == "identifier");
                        if let Some(first_id) = first_id {
                            if node_text(first_id, source).trim() == "System" {
                                return true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

fn record_conditional_region(ctx: &mut ExtractCtx<'_>, node: Node<'_>, enclosing_sym: Option<String>) {
    ctx.has_conditional_compilation = true;
    let line = node.start_position().row as u32 + 1;
    ctx.conditional_region_lines.push(line);
    ctx.scope_barriers.push(CsScopeBarrier {
        enclosing_symbol: enclosing_sym,
        kind: "preproc_conditional".to_string(),
        bound_names: Vec::new(),
        line,
    });
}

fn scan_body_barriers(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    enclosing_sym: &str,
) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "local_function_statement" => {
                let bname = n
                    .child_by_field_name("name")
                    .map(|nm| node_text(nm, ctx.source).trim().to_string())
                    .filter(|s| !s.is_empty());
                ctx.scope_barriers.push(CsScopeBarrier {
                    enclosing_symbol: Some(enclosing_sym.to_string()),
                    kind: "local_function".to_string(),
                    bound_names: bname.into_iter().collect(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "lambda_expression" => {
                ctx.scope_barriers.push(CsScopeBarrier {
                    enclosing_symbol: Some(enclosing_sym.to_string()),
                    kind: "lambda_expression".to_string(),
                    bound_names: Vec::new(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "anonymous_method_expression" => {
                ctx.scope_barriers.push(CsScopeBarrier {
                    enclosing_symbol: Some(enclosing_sym.to_string()),
                    kind: "anonymous_method".to_string(),
                    bound_names: Vec::new(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "query_expression" => {
                ctx.scope_barriers.push(CsScopeBarrier {
                    enclosing_symbol: Some(enclosing_sym.to_string()),
                    kind: "linq_query".to_string(),
                    bound_names: Vec::new(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "preproc_if" | "preproc_elif" | "preproc_else" => {
                record_conditional_region(ctx, n, Some(enclosing_sym.to_string()));
            }
            _ => {}
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn parse_using_directive(node: Node<'_>, source: &[u8], ns_scope: Option<&str>) -> CsUsingDirective {
    let mut is_global = false;
    let mut is_static = false;
    let mut alias = node
        .child_by_field_name("name")
        .map(|n| node_text(n, source).trim().to_string())
        .filter(|s| !s.is_empty());

    let mut target_node: Option<Node<'_>> = None;
    let mut has_equals = false;
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        let k = ch.kind();
        if !ch.is_named() {
            if k == "global" {
                is_global = true;
            } else if k == "static" {
                is_static = true;
            } else if k == "=" {
                has_equals = true;
            }
        } else if k != "comment" && Some(ch.id()) != node.child_by_field_name("name").map(|n| n.id()) {
            target_node = Some(ch);
        }
    }

    if has_equals && alias.is_none() {
        let mut c2 = node.walk();
        let first_id_opt = node.children(&mut c2).find(|c| c.kind() == "identifier");
        if let Some(first_id) = first_id_opt {
            alias = Some(node_text(first_id, source).trim().to_string());
        }
    }

    let is_unsupported_alias = alias.is_some()
        && target_node.is_some_and(|t| {
            matches!(
                t.kind(),
                "tuple_type" | "pointer_type" | "function_pointer_type" | "array_type"
            )
        });
    let raw_target = target_node
        .map(|t| clean_text_no_comments(t, source).replace(' ', ""))
        .unwrap_or_default();

    CsUsingDirective {
        raw_target,
        alias,
        is_global,
        is_static,
        is_unsupported_alias,
        namespace_scope: ns_scope.map(ToString::to_string),
        line: node.start_position().row as u32 + 1,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_type_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    ns_opt: Option<&str>,
    type_chain: &[String],
    type_scopes: &[Vec<String>],
    is_nested: bool,
) {
    let default_vis = if is_nested {
        CsVisibility::Private
    } else {
        CsVisibility::Internal
    };
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);

    let type_kind = match node.kind() {
        "class_declaration" => CsTypeKind::Class,
        "struct_declaration" => CsTypeKind::Struct,
        "interface_declaration" => CsTypeKind::Interface,
        "enum_declaration" => CsTypeKind::Enum,
        "delegate_declaration" => CsTypeKind::Delegate,
        "record_declaration" => {
            let mut cur = node.walk();
            if node
                .children(&mut cur)
                .any(|c| !c.is_named() && c.kind() == "struct")
            {
                CsTypeKind::RecordStruct
            } else {
                CsTypeKind::RecordClass
            }
        }
        _ => return,
    };

    let sym_kind = match type_kind {
        CsTypeKind::Class => "class",
        CsTypeKind::Struct => "struct",
        CsTypeKind::Interface => "interface",
        CsTypeKind::Enum => "enum",
        CsTypeKind::RecordClass | CsTypeKind::RecordStruct => "record",
        CsTypeKind::Delegate => "delegate",
    };

    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let raw_name = node_text(name_node, ctx.source).trim();
    if raw_name.is_empty() {
        return;
    }

    let type_params = extract_type_params(node, ctx.source);
    let arity = type_params.len();
    let name_with_arity = format_type_name_with_arity(raw_name, arity);

    let mut next_type_chain = type_chain.to_vec();
    next_type_chain.push(name_with_arity.clone());
    let type_path_with_arity = next_type_chain.join(".");
    let logical_fqn = qualified_logical_fqn(ns_opt, &type_path_with_arity);

    let container = if type_chain.is_empty() {
        ns_opt.map(ToString::to_string)
    } else {
        let mut parts = Vec::new();
        if let Some(ns) = ns_opt {
            if !ns.is_empty() {
                parts.push(ns.to_string());
            }
        }
        parts.extend(type_chain.iter().cloned());
        Some(parts.join("."))
    };

    let mut next_scopes = type_scopes.to_vec();
    next_scopes.push(type_params.iter().map(|t| t.name.clone()).collect());

    let primary_plist = if matches!(
        type_kind,
        CsTypeKind::Class
            | CsTypeKind::Struct
            | CsTypeKind::RecordClass
            | CsTypeKind::RecordStruct
    ) {
        find_primary_ctor_param_list(node)
    } else {
        None
    };
    let primary_constructor_params =
        extract_parameters(primary_plist, ctx.source, &next_scopes, &[], ctx.has_local_system);
    let has_primary_constructor = primary_plist.is_some();

    let ast_ctx = CSharpAstContext {
        modifiers: &mod_nodes,
        field_type: None,
        extra_context_nodes: &[],
    };
    let has_err = has_csharp_parse_error_in_subtree_or_scope(node, &mod_nodes);
    let fp = if has_err {
        None
    } else {
        compute_csharp_ast_v2_reusing(
            node,
            ctx.source,
            &ast_ctx,
            &mut ctx.cursor,
            &mut ctx.hash_buf,
        )
        .ok()
    };

    let key = SymbolKey {
        rel_path: ctx.rel_path.to_string(),
        container: container.clone(),
        name: name_with_arity.clone(),
        kind: sym_kind.to_string(),
        sig_hash: None,
    };

    // Extract base_list heritage
    let mut bl_cur = node.walk();
    for ch in node.children(&mut bl_cur) {
        if ch.kind() == "base_list" {
            let mut bc = ch.walk();
            for bch in ch.children(&mut bc) {
                if !bch.is_named() || bch.kind() == "comment" {
                    continue;
                }
                let target_node = if bch.kind() == "primary_constructor_base_type" {
                    bch.child_by_field_name("type")
                } else {
                    Some(bch)
                };
                if let Some(tn) = target_node {
                    let t_str = clean_text_no_comments(tn, ctx.source).replace(' ', "");
                    if !t_str.is_empty() {
                        ctx.heritage.push(CsHeritageSpec {
                            owner_qualified_name: type_path_with_arity.clone(),
                            owner_logical_fqn: logical_fqn.clone(),
                            target_type: t_str,
                            line: bch.start_position().row as u32 + 1,
                        });
                    }
                }
            }
        }
    }

    if has_primary_constructor {
        let bound_names: Vec<String> = primary_constructor_params
            .iter()
            .filter_map(|p| p.name.clone())
            .collect();
        ctx.scope_barriers.push(CsScopeBarrier {
            enclosing_symbol: Some(key.to_canonical_string()),
            kind: "primary_constructor_params".to_string(),
            bound_names,
            line: primary_plist.map_or(node.start_position().row as u32 + 1, |p| {
                p.start_position().row as u32 + 1
            }),
        });
    }

    let type_idx = ctx.raw_symbols.len();
    let mut has_conditional_members = false;
    let mut has_unsupported_members = false;

    ctx.raw_symbols.push(CsSymbol {
        key: key.clone(),
        name: name_with_arity,
        container,
        qualified_name: type_path_with_arity.clone(),
        kind: sym_kind.to_string(),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: has_err,
        fingerprint: fp,
        docstring: extract_doc_comment(node, ctx.source),
        namespace_name: ns_opt.map(ToString::to_string),
        explicit_interface: None,
        modifiers: mods,
        type_params,
        type_meta: Some(CsTypeMeta {
            type_kind,
            namespace_name: ns_opt.map(ToString::to_string),
            type_path_with_arity: type_path_with_arity.clone(),
            logical_fqn_with_arity: logical_fqn.clone(),
            generic_arity: arity as u8,
            is_partial: false, // updated below from modifiers
            is_file_local: false,
            has_primary_constructor,
            primary_constructor_params,
            has_conditional_members: false,
            has_unsupported_members: false,
        }),
        callable: None,
        member_type: None,
        semantic_collision_detected: false,
    });
    let is_partial = ctx.raw_symbols[type_idx].modifiers.is_partial;
    let is_file_local = ctx.raw_symbols[type_idx].modifiers.is_file_local;
    if let Some(tm) = ctx.raw_symbols[type_idx].type_meta.as_mut() {
        tm.is_partial = is_partial;
        tm.is_file_local = is_file_local;
    }
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            ctx.raw_symbols[type_idx].container.clone(),
            ctx.raw_symbols[type_idx].name.clone(),
            ctx.raw_symbols[type_idx].kind.clone(),
        ),
        always_hash: false,
        full_sig: logical_fqn.clone(),
    });

    let member_container = Some(logical_fqn.clone());
    let member_default_vis = if matches!(type_kind, CsTypeKind::Interface | CsTypeKind::Enum) {
        CsVisibility::Public
    } else {
        CsVisibility::Private
    };

    if let Some(body) = node.child_by_field_name("body") {
        let mut bcur = body.walk();
        for ch in body.children(&mut bcur) {
            match ch.kind() {
                "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "delegate_declaration" => {
                    walk_type_decl(
                        ctx,
                        ch,
                        ns_opt,
                        &next_type_chain,
                        &next_scopes,
                        true,
                    );
                }
                "method_declaration" => {
                    walk_method_decl(
                        ctx,
                        ch,
                        ns_opt,
                        &type_path_with_arity,
                        member_container.as_deref(),
                        member_default_vis,
                        &next_scopes,
                    );
                }
                "constructor_declaration" => {
                    walk_ctor_decl(
                        ctx,
                        ch,
                        ns_opt,
                        &type_path_with_arity,
                        member_container.as_deref(),
                        member_default_vis,
                        &next_scopes,
                    );
                }
                "property_declaration" => {
                    walk_property_decl(
                        ctx,
                        ch,
                        ns_opt,
                        &type_path_with_arity,
                        member_container.as_deref(),
                        member_default_vis,
                        &next_scopes,
                    );
                }
                "event_declaration" | "event_field_declaration" => {
                    walk_event_decl(
                        ctx,
                        ch,
                        ns_opt,
                        &type_path_with_arity,
                        member_container.as_deref(),
                        member_default_vis,
                        &next_scopes,
                    );
                }
                "field_declaration" => {
                    walk_field_decl(
                        ctx,
                        ch,
                        ns_opt,
                        &type_path_with_arity,
                        member_container.as_deref(),
                        member_default_vis,
                        &next_scopes,
                    );
                }
                "enum_member_declaration" => {
                    if let Some(en) = ch.child_by_field_name("name") {
                        let ename = node_text(en, ctx.source).trim().to_string();
                        if !ename.is_empty() {
                            let has_e = has_csharp_parse_error_in_subtree_or_scope(ch, &[]);
                            let efp = if has_e {
                                None
                            } else {
                                compute_csharp_ast_v2_reusing(
                                    ch,
                                    ctx.source,
                                    &CSharpAstContext::default(),
                                    &mut ctx.cursor,
                                    &mut ctx.hash_buf,
                                )
                                .ok()
                            };
                            let ek = SymbolKey {
                                rel_path: ctx.rel_path.to_string(),
                                container: member_container.clone(),
                                name: ename.clone(),
                                kind: "enum_member".to_string(),
                                sig_hash: None,
                            };
                            ctx.raw_symbols.push(CsSymbol {
                                key: ek,
                                name: ename.clone(),
                                container: member_container.clone(),
                                qualified_name: format!("{type_path_with_arity}.{ename}"),
                                kind: "enum_member".to_string(),
                                start_line: ch.start_position().row as u32 + 1,
                                end_line: ch.end_position().row as u32 + 1,
                                header_start_byte: ch.start_byte(),
                                decl_start_byte: ch.start_byte(),
                                decl_end_byte: ch.end_byte(),
                                stmt_end_byte: ch.end_byte(),
                                name_start_byte: en.start_byte(),
                                name_end_byte: en.end_byte(),
                                identity_stability: IrIdentityStability::DurableCanonical,
                                has_parse_error: has_e,
                                fingerprint: efp,
                                docstring: extract_doc_comment(ch, ctx.source),
                                namespace_name: ns_opt.map(ToString::to_string),
                                explicit_interface: None,
                                modifiers: CsModifiers {
                                    visibility: CsVisibility::Public,
                                    is_static: true,
                                    ..Default::default()
                                },
                                type_params: Vec::new(),
                                type_meta: None,
                                callable: None,
                                member_type: None,
                                semantic_collision_detected: false,
                            });
                            ctx.sig_candidates.push(SigCandidate {
                                group_key: (
                                    member_container.clone(),
                                    ename.clone(),
                                    "enum_member".to_string(),
                                ),
                                always_hash: false,
                                full_sig: ename,
                            });
                        }
                    }
                }
                "indexer_declaration"
                | "operator_declaration"
                | "conversion_operator_declaration"
                | "destructor_declaration" => {
                    has_unsupported_members = true;
                    ctx.scope_barriers.push(CsScopeBarrier {
                        enclosing_symbol: Some(key.to_canonical_string()),
                        kind: ch.kind().to_string(),
                        bound_names: Vec::new(),
                        line: ch.start_position().row as u32 + 1,
                    });
                }
                "preproc_if" | "preproc_elif" | "preproc_else" => {
                    has_conditional_members = true;
                    record_conditional_region(ctx, ch, Some(key.to_canonical_string()));
                }
                _ => {}
            }
        }
    }

    if let Some(tm) = ctx.raw_symbols[type_idx].type_meta.as_mut() {
        tm.has_conditional_members = has_conditional_members;
        tm.has_unsupported_members = has_unsupported_members;
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_method_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    ns_opt: Option<&str>,
    owner_type_path: &str,
    container: Option<&str>,
    default_vis: CsVisibility,
    type_scopes: &[Vec<String>],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let mname = node_text(name_node, ctx.source).trim().to_string();
    if mname.is_empty() {
        return;
    }
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let tparams = extract_type_params(node, ctx.source);
    let tp_names: Vec<String> = tparams.iter().map(|t| t.name.clone()).collect();
    let explicit_iface = extract_explicit_interface(
        node,
        ctx.source,
        type_scopes,
        &tp_names,
        ctx.has_local_system,
    );
    let kind = if explicit_iface.is_some() {
        "explicit_interface_method"
    } else {
        "method"
    };

    let params = extract_parameters(
        node.child_by_field_name("parameters"),
        ctx.source,
        type_scopes,
        &tp_names,
        ctx.has_local_system,
    );
    let return_type = node.child_by_field_name("returns").map(|rt| {
        build_type_spec(
            rt,
            ctx.source,
            type_scopes,
            &tp_names,
            ctx.has_local_system,
        )
    });
    let is_params = params.iter().any(|p| p.is_params);
    let is_extension_method = mods.is_static && params.first().is_some_and(|p| p.is_this_extension);
    let has_body = node.child_by_field_name("body").is_some();
    let full_sig = build_callable_full_sig(
        tparams.len() as u8,
        explicit_iface.as_deref(),
        false,
        &params,
    );

    let has_err = has_csharp_parse_error_in_subtree_or_scope(node, &mod_nodes);
    let fp = if has_err {
        None
    } else {
        let ast_ctx = CSharpAstContext {
            modifiers: &mod_nodes,
            field_type: None,
            extra_context_nodes: &[],
        };
        compute_csharp_ast_v2_reusing(
            node,
            ctx.source,
            &ast_ctx,
            &mut ctx.cursor,
            &mut ctx.hash_buf,
        )
        .ok()
    };

    let key = SymbolKey {
        rel_path: ctx.rel_path.to_string(),
        container: container.map(ToString::to_string),
        name: mname.clone(),
        kind: kind.to_string(),
        sig_hash: None,
    };
    let qname = format!("{owner_type_path}.{mname}");
    if let Some(body) = node.child_by_field_name("body") {
        scan_body_barriers(ctx, body, &key.to_canonical_string());
    }

    ctx.raw_symbols.push(CsSymbol {
        key,
        name: mname.clone(),
        container: container.map(ToString::to_string),
        qualified_name: qname,
        kind: kind.to_string(),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: has_err,
        fingerprint: fp,
        docstring: extract_doc_comment(node, ctx.source),
        namespace_name: ns_opt.map(ToString::to_string),
        explicit_interface: explicit_iface.clone(),
        modifiers: mods.clone(),
        type_params: tparams.clone(),
        type_meta: None,
        callable: Some(CsCallableMeta {
            params,
            is_params,
            is_extension_method,
            is_static_constructor: false,
            is_partial: mods.is_partial,
            has_body,
            method_generic_arity: tparams.len() as u8,
            explicit_interface: explicit_iface,
            return_type,
            normalized_full_sig: full_sig.clone(),
        }),
        member_type: None,
        semantic_collision_detected: false,
    });
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            container.map(ToString::to_string),
            mname,
            kind.to_string(),
        ),
        always_hash: true,
        full_sig,
    });
}

#[allow(clippy::too_many_arguments)]
fn walk_ctor_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    ns_opt: Option<&str>,
    owner_type_path: &str,
    container: Option<&str>,
    default_vis: CsVisibility,
    type_scopes: &[Vec<String>],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let cname = node_text(name_node, ctx.source).trim().to_string();
    if cname.is_empty() {
        return;
    }
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let is_static_ctor = mods.is_static;
    let kind = if is_static_ctor {
        "static_constructor"
    } else {
        "constructor"
    };
    let params = extract_parameters(
        node.child_by_field_name("parameters"),
        ctx.source,
        type_scopes,
        &[],
        ctx.has_local_system,
    );
    let is_params = params.iter().any(|p| p.is_params);
    let has_body = node.child_by_field_name("body").is_some();
    let full_sig = build_callable_full_sig(0, None, is_static_ctor, &params);

    let has_err = has_csharp_parse_error_in_subtree_or_scope(node, &mod_nodes);
    let fp = if has_err {
        None
    } else {
        let ast_ctx = CSharpAstContext {
            modifiers: &mod_nodes,
            field_type: None,
            extra_context_nodes: &[],
        };
        compute_csharp_ast_v2_reusing(
            node,
            ctx.source,
            &ast_ctx,
            &mut ctx.cursor,
            &mut ctx.hash_buf,
        )
        .ok()
    };

    let key = SymbolKey {
        rel_path: ctx.rel_path.to_string(),
        container: container.map(ToString::to_string),
        name: cname.clone(),
        kind: kind.to_string(),
        sig_hash: None,
    };
    if let Some(body) = node.child_by_field_name("body") {
        scan_body_barriers(ctx, body, &key.to_canonical_string());
    }

    ctx.raw_symbols.push(CsSymbol {
        key,
        name: cname.clone(),
        container: container.map(ToString::to_string),
        qualified_name: format!("{owner_type_path}.{cname}"),
        kind: kind.to_string(),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: has_err,
        fingerprint: fp,
        docstring: extract_doc_comment(node, ctx.source),
        namespace_name: ns_opt.map(ToString::to_string),
        explicit_interface: None,
        modifiers: mods.clone(),
        type_params: Vec::new(),
        type_meta: None,
        callable: Some(CsCallableMeta {
            params,
            is_params,
            is_extension_method: false,
            is_static_constructor: is_static_ctor,
            is_partial: mods.is_partial,
            has_body,
            method_generic_arity: 0,
            explicit_interface: None,
            return_type: None,
            normalized_full_sig: full_sig.clone(),
        }),
        member_type: None,
        semantic_collision_detected: false,
    });
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            container.map(ToString::to_string),
            cname,
            kind.to_string(),
        ),
        always_hash: true,
        full_sig,
    });
}

#[allow(clippy::too_many_arguments)]
fn walk_property_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    ns_opt: Option<&str>,
    owner_type_path: &str,
    container: Option<&str>,
    default_vis: CsVisibility,
    type_scopes: &[Vec<String>],
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let pname = node_text(name_node, ctx.source).trim().to_string();
    if pname.is_empty() {
        return;
    }
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let explicit_iface = extract_explicit_interface(
        node,
        ctx.source,
        type_scopes,
        &[],
        ctx.has_local_system,
    );
    let kind = if explicit_iface.is_some() {
        "explicit_interface_property"
    } else {
        "property"
    };
    let member_type = node
        .child_by_field_name("type")
        .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], ctx.has_local_system));

    let has_err = has_csharp_parse_error_in_subtree_or_scope(node, &mod_nodes);
    let fp = if has_err {
        None
    } else {
        let ast_ctx = CSharpAstContext {
            modifiers: &mod_nodes,
            field_type: None,
            extra_context_nodes: &[],
        };
        compute_csharp_ast_v2_reusing(
            node,
            ctx.source,
            &ast_ctx,
            &mut ctx.cursor,
            &mut ctx.hash_buf,
        )
        .ok()
    };

    let key = SymbolKey {
        rel_path: ctx.rel_path.to_string(),
        container: container.map(ToString::to_string),
        name: pname.clone(),
        kind: kind.to_string(),
        sig_hash: None,
    };
    scan_body_barriers(ctx, node, &key.to_canonical_string());
    let full_sig = explicit_iface
        .as_ref()
        .map(|i| format!("iface:{i}"))
        .unwrap_or_else(|| pname.clone());

    ctx.raw_symbols.push(CsSymbol {
        key,
        name: pname.clone(),
        container: container.map(ToString::to_string),
        qualified_name: format!("{owner_type_path}.{pname}"),
        kind: kind.to_string(),
        start_line: node.start_position().row as u32 + 1,
        end_line: node.end_position().row as u32 + 1,
        header_start_byte: node.start_byte(),
        decl_start_byte: node.start_byte(),
        decl_end_byte: node.end_byte(),
        stmt_end_byte: node.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: has_err,
        fingerprint: fp,
        docstring: extract_doc_comment(node, ctx.source),
        namespace_name: ns_opt.map(ToString::to_string),
        explicit_interface: explicit_iface.clone(),
        modifiers: mods,
        type_params: Vec::new(),
        type_meta: None,
        callable: None,
        member_type,
        semantic_collision_detected: false,
    });
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            container.map(ToString::to_string),
            pname,
            kind.to_string(),
        ),
        always_hash: explicit_iface.is_some(),
        full_sig,
    });
}

#[allow(clippy::too_many_arguments)]
fn walk_event_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    ns_opt: Option<&str>,
    owner_type_path: &str,
    container: Option<&str>,
    default_vis: CsVisibility,
    type_scopes: &[Vec<String>],
) {
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let explicit_iface = extract_explicit_interface(
        node,
        ctx.source,
        type_scopes,
        &[],
        ctx.has_local_system,
    );
    let kind = if explicit_iface.is_some() {
        "explicit_interface_event"
    } else {
        "event"
    };

    if node.kind() == "event_declaration" {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let ename = node_text(name_node, ctx.source).trim().to_string();
        if ename.is_empty() {
            return;
        }
        let member_type = node
            .child_by_field_name("type")
            .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], ctx.has_local_system));
        let has_err = has_csharp_parse_error_in_subtree_or_scope(node, &mod_nodes);
        let fp = if has_err {
            None
        } else {
            let ast_ctx = CSharpAstContext {
                modifiers: &mod_nodes,
                field_type: None,
                extra_context_nodes: &[],
            };
            compute_csharp_ast_v2_reusing(
                node,
                ctx.source,
                &ast_ctx,
                &mut ctx.cursor,
                &mut ctx.hash_buf,
            )
            .ok()
        };
        let key = SymbolKey {
            rel_path: ctx.rel_path.to_string(),
            container: container.map(ToString::to_string),
            name: ename.clone(),
            kind: kind.to_string(),
            sig_hash: None,
        };
        let full_sig = explicit_iface
            .as_ref()
            .map(|i| format!("iface:{i}"))
            .unwrap_or_else(|| ename.clone());
        ctx.raw_symbols.push(CsSymbol {
            key,
            name: ename.clone(),
            container: container.map(ToString::to_string),
            qualified_name: format!("{owner_type_path}.{ename}"),
            kind: kind.to_string(),
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_node.start_byte(),
            name_end_byte: name_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: has_err,
            fingerprint: fp,
            docstring: extract_doc_comment(node, ctx.source),
            namespace_name: ns_opt.map(ToString::to_string),
            explicit_interface: explicit_iface.clone(),
            modifiers: mods,
            type_params: Vec::new(),
            type_meta: None,
            callable: None,
            member_type,
            semantic_collision_detected: false,
        });
        ctx.sig_candidates.push(SigCandidate {
            group_key: (
                container.map(ToString::to_string),
                ename,
                kind.to_string(),
            ),
            always_hash: explicit_iface.is_some(),
            full_sig,
        });
        return;
    }

    // event_field_declaration -> variable_declaration -> variable_declarator*
    let mut cur = node.walk();
    let Some(vdecl) = node.children(&mut cur).find(|c| c.kind() == "variable_declaration") else {
        return;
    };
    let ftype_node = vdecl.child_by_field_name("type");
    let member_type = ftype_node
        .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], ctx.has_local_system));
    let mut vc = vdecl.walk();
    for declor in vdecl.children(&mut vc) {
        if declor.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = declor.child_by_field_name("name") else {
            continue;
        };
        let ename = node_text(name_node, ctx.source).trim().to_string();
        if ename.is_empty() {
            continue;
        }
        let ast_ctx = CSharpAstContext {
            modifiers: &mod_nodes,
            field_type: ftype_node,
            extra_context_nodes: &[node],
        };
        let mut extra = mod_nodes.clone();
        extra.push(node);
        if let Some(ft) = ftype_node {
            extra.push(ft);
        }
        let has_err = has_csharp_parse_error_in_subtree_or_scope(declor, &extra);
        let fp = if has_err {
            None
        } else {
            compute_csharp_ast_v2_reusing(
                declor,
                ctx.source,
                &ast_ctx,
                &mut ctx.cursor,
                &mut ctx.hash_buf,
            )
            .ok()
        };
        ctx.raw_symbols.push(CsSymbol {
            key: SymbolKey {
                rel_path: ctx.rel_path.to_string(),
                container: container.map(ToString::to_string),
                name: ename.clone(),
                kind: kind.to_string(),
                sig_hash: None,
            },
            name: ename.clone(),
            container: container.map(ToString::to_string),
            qualified_name: format!("{owner_type_path}.{ename}"),
            kind: kind.to_string(),
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_node.start_byte(),
            name_end_byte: name_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: has_err,
            fingerprint: fp,
            docstring: extract_doc_comment(node, ctx.source),
            namespace_name: ns_opt.map(ToString::to_string),
            explicit_interface: None,
            modifiers: mods.clone(),
            type_params: Vec::new(),
            type_meta: None,
            callable: None,
            member_type: member_type.clone(),
            semantic_collision_detected: false,
        });
        ctx.sig_candidates.push(SigCandidate {
            group_key: (
                container.map(ToString::to_string),
                ename.clone(),
                kind.to_string(),
            ),
            always_hash: false,
            full_sig: ename,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_field_decl<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    ns_opt: Option<&str>,
    owner_type_path: &str,
    container: Option<&str>,
    default_vis: CsVisibility,
    type_scopes: &[Vec<String>],
) {
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let mut cur = node.walk();
    let Some(vdecl) = node.children(&mut cur).find(|c| c.kind() == "variable_declaration") else {
        return;
    };
    let ftype_node = vdecl.child_by_field_name("type");
    let member_type = ftype_node
        .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], ctx.has_local_system));
    let mut vc = vdecl.walk();
    for declor in vdecl.children(&mut vc) {
        if declor.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = declor.child_by_field_name("name") else {
            continue;
        };
        let fname = node_text(name_node, ctx.source).trim().to_string();
        if fname.is_empty() {
            continue;
        }
        let ast_ctx = CSharpAstContext {
            modifiers: &mod_nodes,
            field_type: ftype_node,
            extra_context_nodes: &[node],
        };
        let mut extra = mod_nodes.clone();
        extra.push(node);
        if let Some(ft) = ftype_node {
            extra.push(ft);
        }
        let has_err = has_csharp_parse_error_in_subtree_or_scope(declor, &extra);
        let fp = if has_err {
            None
        } else {
            compute_csharp_ast_v2_reusing(
                declor,
                ctx.source,
                &ast_ctx,
                &mut ctx.cursor,
                &mut ctx.hash_buf,
            )
            .ok()
        };
        ctx.raw_symbols.push(CsSymbol {
            key: SymbolKey {
                rel_path: ctx.rel_path.to_string(),
                container: container.map(ToString::to_string),
                name: fname.clone(),
                kind: "field".to_string(),
                sig_hash: None,
            },
            name: fname.clone(),
            container: container.map(ToString::to_string),
            qualified_name: format!("{owner_type_path}.{fname}"),
            kind: "field".to_string(),
            start_line: node.start_position().row as u32 + 1,
            end_line: node.end_position().row as u32 + 1,
            header_start_byte: node.start_byte(),
            decl_start_byte: node.start_byte(),
            decl_end_byte: node.end_byte(),
            stmt_end_byte: node.end_byte(),
            name_start_byte: name_node.start_byte(),
            name_end_byte: name_node.end_byte(),
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: has_err,
            fingerprint: fp,
            docstring: extract_doc_comment(node, ctx.source),
            namespace_name: ns_opt.map(ToString::to_string),
            explicit_interface: None,
            modifiers: mods.clone(),
            type_params: Vec::new(),
            type_meta: None,
            callable: None,
            member_type: member_type.clone(),
            semantic_collision_detected: false,
        });
        ctx.sig_candidates.push(SigCandidate {
            group_key: (
                container.map(ToString::to_string),
                fname.clone(),
                "field".to_string(),
            ),
            always_hash: false,
            full_sig: fname,
        });
    }
}

fn walk_namespace_block<'a>(ctx: &mut ExtractCtx<'a>, node: Node<'a>, outer_ns: Option<&str>) {
    let seg = node
        .child_by_field_name("name")
        .map(|n| clean_text_no_comments(n, ctx.source).replace(' ', ""))
        .unwrap_or_default();
    let full_ns = match (outer_ns, seg.is_empty()) {
        (Some(o), false) if !o.is_empty() => format!("{o}.{seg}"),
        (Some(o), _) => o.to_string(),
        (None, false) => seg,
        (None, true) => String::new(),
    };
    let ns_arg = if full_ns.is_empty() {
        None
    } else {
        Some(full_ns.as_str())
    };
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let mut cur = body.walk();
    for ch in body.children(&mut cur) {
        match ch.kind() {
            "using_directive" => {
                ctx.usings.push(parse_using_directive(ch, ctx.source, ns_arg));
            }
            "extern_alias_directive" => {
                ctx.has_extern_alias = true;
            }
            "namespace_declaration" => {
                walk_namespace_block(ctx, ch, ns_arg);
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "delegate_declaration" => {
                walk_type_decl(ctx, ch, ns_arg, &[], &[], false);
            }
            "preproc_if" | "preproc_elif" | "preproc_else" => {
                record_conditional_region(ctx, ch, None);
            }
            _ => {}
        }
    }
}

fn csharp_semantic_signatures_may_collide(a: &CsCallableMeta, b: &CsCallableMeta) -> bool {
    if a.params.len() != b.params.len() {
        return false;
    }
    if a.explicit_interface != b.explicit_interface
        || a.method_generic_arity != b.method_generic_arity
        || a.is_static_constructor != b.is_static_constructor
    {
        return false;
    }
    a.params.iter().zip(b.params.iter()).all(|(pa, pb)| {
        pa.pass_mode.is_by_ref() == pb.pass_mode.is_by_ref()
            && pa.ty.semantic_collision_norm == pb.ty.semantic_collision_norm
    })
}

pub fn extract_csharp_file(rel_path: &str, source_bytes: &[u8]) -> CSharpFileExtraction {
    let mut parser = new_csharp_parser();
    extract_csharp_file_with_parser(parser.as_mut(), rel_path, source_bytes)
}

pub fn extract_csharp_file_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> CSharpFileExtraction {
    let norm_path = normalize_csharp_rel_path(rel_path);
    let tree: Option<Tree> = parser_opt.and_then(|p| {
        CSHARP_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        CSHARP_THREAD_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
        p.parse(source_bytes, None)
    });

    let Some(tree) = tree else {
        return CSharpFileExtraction {
            rel_path: norm_path,
            usings: Vec::new(),
            has_extern_alias: false,
            has_top_level_statements: false,
            has_conditional_compilation: false,
            conditional_region_lines: Vec::new(),
            symbols: Vec::new(),
            heritage: Vec::new(),
            scope_barriers: Vec::new(),
            parse_status: CSharpParseStatus::Failed,
            parse_error_count: 1,
            body_fp: String::new(),
            resolution_fp: String::new(),
        };
    };

    let root = tree.root_node();
    let parse_error_count = count_parse_errors(root);
    let has_local_system = has_local_system_decl(root, source_bytes);

    let mut ctx = ExtractCtx {
        rel_path: &norm_path,
        source: source_bytes,
        cursor: root.walk(),
        hash_buf: Vec::with_capacity(BOUNDED_HASH_BUF_CAP),
        has_local_system,
        usings: Vec::new(),
        has_extern_alias: false,
        has_top_level_statements: false,
        has_conditional_compilation: false,
        conditional_region_lines: Vec::new(),
        raw_symbols: Vec::new(),
        sig_candidates: Vec::new(),
        heritage: Vec::new(),
        scope_barriers: Vec::new(),
    };

    let mut file_ns: Option<String> = None;
    let mut rcur = root.walk();
    for ch in root.children(&mut rcur) {
        match ch.kind() {
            "using_directive" => {
                ctx.usings
                    .push(parse_using_directive(ch, source_bytes, file_ns.as_deref()));
            }
            "extern_alias_directive" => {
                ctx.has_extern_alias = true;
            }
            "file_scoped_namespace_declaration" => {
                let ns = ch
                    .child_by_field_name("name")
                    .map(|n| clean_text_no_comments(n, source_bytes).replace(' ', ""))
                    .filter(|s| !s.is_empty());
                file_ns = ns;
            }
            "namespace_declaration" => {
                walk_namespace_block(&mut ctx, ch, file_ns.as_deref());
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "delegate_declaration" => {
                walk_type_decl(&mut ctx, ch, file_ns.as_deref(), &[], &[], false);
            }
            "global_statement" => {
                ctx.has_top_level_statements = true;
                ctx.scope_barriers.push(CsScopeBarrier {
                    enclosing_symbol: None,
                    kind: "global_statement".to_string(),
                    bound_names: Vec::new(),
                    line: ch.start_position().row as u32 + 1,
                });
            }
            "preproc_if" | "preproc_elif" | "preproc_else" => {
                record_conditional_region(&mut ctx, ch, None);
            }
            _ => {}
        }
    }

    // 1. Apply shared assign_sig_hashes unchanged
    let sig_res = assign_sig_hashes(&ctx.sig_candidates);
    for (idx, (sh, is_ord)) in sig_res.into_iter().enumerate() {
        ctx.raw_symbols[idx].key.sig_hash = sh;
        if is_ord {
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
        }
    }

    // 2. Conservative C# semantic signature-collision detection per (container, name, kind)
    let mut callable_groups: BTreeMap<(Option<String>, String, String), Vec<usize>> =
        BTreeMap::new();
    for (idx, sym) in ctx.raw_symbols.iter().enumerate() {
        if sym.callable.is_some() {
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
        let mut collides = vec![false; indices.len()];
        for i in 0..indices.len() {
            for j in (i + 1)..indices.len() {
                let ca = ctx.raw_symbols[indices[i]].callable.as_ref();
                let cb = ctx.raw_symbols[indices[j]].callable.as_ref();
                if let (Some(ca), Some(cb)) = (ca, cb) {
                    if csharp_semantic_signatures_may_collide(ca, cb) {
                        collides[i] = true;
                        collides[j] = true;
                    }
                }
            }
        }
        let mut base_counts: BTreeMap<String, usize> = BTreeMap::new();
        for (pos, &idx) in indices.iter().enumerate() {
            if !collides[pos] {
                continue;
            }
            ctx.raw_symbols[idx].semantic_collision_detected = true;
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

    let parse_status = if parse_error_count == 0 {
        CSharpParseStatus::Ok
    } else if ctx.raw_symbols.is_empty() && ctx.usings.is_empty() && !ctx.has_top_level_statements {
        CSharpParseStatus::Failed
    } else {
        CSharpParseStatus::PartialError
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
    let hash_type_spec = |h: &mut blake3::Hasher, prefix: &[u8], ts: &CsTypeSpec| {
        hash_frame(h, prefix, ts.normalized_source.as_bytes());
        hash_frame(h, b"scol", ts.semantic_collision_norm.as_bytes());
        hash_frame(h, b"raw", ts.raw_spelling.as_bytes());
        hash_frame(
            h,
            b"tflags",
            &[
                ts.is_predefined_value_type as u8,
                ts.is_predefined_ref_type as u8,
                ts.contains_dynamic as u8,
                ts.contains_nullable_annotation as u8,
            ],
        );
    };

    hash_frame(&mut res_hasher, b"rel_path", norm_path.as_bytes());
    hash_frame(
        &mut res_hasher,
        b"flags",
        &[
            ctx.has_extern_alias as u8,
            ctx.has_top_level_statements as u8,
            ctx.has_conditional_compilation as u8,
            match parse_status {
                CSharpParseStatus::Ok => 0,
                CSharpParseStatus::PartialError => 1,
                CSharpParseStatus::Failed => 2,
            },
        ],
    );
    hash_frame(&mut res_hasher, b"parse_errs", &parse_error_count.to_le_bytes());
    for u in &ctx.usings {
        hash_frame(&mut res_hasher, b"use", u.raw_target.as_bytes());
        hash_frame(
            &mut res_hasher,
            b"use_a",
            u.alias.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(
            &mut res_hasher,
            b"use_ns",
            u.namespace_scope.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(
            &mut res_hasher,
            b"use_f",
            &[u.is_global as u8, u.is_static as u8, u.is_unsupported_alias as u8],
        );
    }
    for h in &ctx.heritage {
        hash_frame(&mut res_hasher, b"her_own", h.owner_logical_fqn.as_bytes());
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
                sym.semantic_collision_detected as u8,
                match sym.modifiers.visibility {
                    CsVisibility::Public => 0,
                    CsVisibility::Internal => 1,
                    CsVisibility::Protected => 2,
                    CsVisibility::ProtectedInternal => 3,
                    CsVisibility::PrivateProtected => 4,
                    CsVisibility::Private => 5,
                    CsVisibility::File => 6,
                },
                sym.modifiers.is_static as u8,
                sym.modifiers.is_partial as u8,
                sym.modifiers.is_abstract as u8,
                sym.modifiers.is_sealed as u8,
                sym.modifiers.is_virtual as u8,
                sym.modifiers.is_override as u8,
                sym.modifiers.is_new as u8,
                sym.modifiers.is_readonly as u8,
                sym.modifiers.is_ref as u8,
                sym.modifiers.is_async as u8,
                sym.modifiers.is_extern as u8,
                sym.modifiers.is_unsafe as u8,
                sym.modifiers.is_const as u8,
                sym.modifiers.is_file_local as u8,
            ],
        );
        if let Some(iface) = &sym.explicit_interface {
            hash_frame(&mut res_hasher, b"sym_iface", iface.as_bytes());
        }
        for tp in &sym.type_params {
            hash_frame(&mut res_hasher, b"tp_name", tp.name.as_bytes());
            hash_frame(
                &mut res_hasher,
                b"tp_var",
                tp.variance.as_deref().unwrap_or("").as_bytes(),
            );
            for con in &tp.constraints {
                hash_frame(&mut res_hasher, b"tp_con", con.as_bytes());
            }
        }
        if let Some(tm) = &sym.type_meta {
            hash_frame(&mut res_hasher, b"tm_fqn", tm.logical_fqn_with_arity.as_bytes());
            hash_frame(
                &mut res_hasher,
                b"tm_flags",
                &[
                    tm.generic_arity,
                    tm.is_partial as u8,
                    tm.is_file_local as u8,
                    tm.has_primary_constructor as u8,
                    tm.has_conditional_members as u8,
                    tm.has_unsupported_members as u8,
                ],
            );
            for p in &tm.primary_constructor_params {
                hash_type_spec(&mut res_hasher, b"pc_p", &p.ty);
            }
        }
        if let Some(c) = &sym.callable {
            hash_frame(&mut res_hasher, b"call_sig", c.normalized_full_sig.as_bytes());
            hash_frame(
                &mut res_hasher,
                b"call_f",
                &[
                    c.is_params as u8,
                    c.is_extension_method as u8,
                    c.is_static_constructor as u8,
                    c.is_partial as u8,
                    c.has_body as u8,
                    c.method_generic_arity,
                ],
            );
            for p in &c.params {
                hash_frame(
                    &mut res_hasher,
                    b"p_f",
                    &[
                        p.pass_mode as u8,
                        p.is_params as u8,
                        p.is_this_extension as u8,
                        p.is_scoped as u8,
                        p.has_default_value as u8,
                    ],
                );
                hash_type_spec(&mut res_hasher, b"p_ty", &p.ty);
            }
            if let Some(rt) = &c.return_type {
                hash_type_spec(&mut res_hasher, b"ret_ty", rt);
            }
        }
        if let Some(mt) = &sym.member_type {
            hash_type_spec(&mut res_hasher, b"mem_ty", mt);
        }
    }
    let resolution_fp = hex::encode(&res_hasher.finalize().as_bytes()[..16]);

    let has_extern_alias = ctx.has_extern_alias;
    let has_top_level_statements = ctx.has_top_level_statements;
    let has_conditional_compilation = ctx.has_conditional_compilation;
    let symbols = std::mem::take(&mut ctx.raw_symbols);
    let heritage = std::mem::take(&mut ctx.heritage);
    let usings = std::mem::take(&mut ctx.usings);
    let scope_barriers = std::mem::take(&mut ctx.scope_barriers);
    let conditional_region_lines = std::mem::take(&mut ctx.conditional_region_lines);
    drop(ctx);

    CSharpFileExtraction {
        rel_path: norm_path,
        usings,
        has_extern_alias,
        has_top_level_statements,
        has_conditional_compilation,
        conditional_region_lines,
        symbols,
        heritage,
        scope_barriers,
        parse_status,
        parse_error_count,
        body_fp,
        resolution_fp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2b3_csa_parser_reuse_and_params_array_equivalence() {
        reset_csharp_thread_parse_stats();
        let mut parser = new_csharp_parser().unwrap();
        let s1 = b"namespace P; class A { void F(params string[] xs) {} }\n";
        let s2 = b"namespace P; class A { void F(string[] xs) {} }\n";
        let s3 = b"namespace P; class A { void F(string[] /* comment */ xs) {} }\n";
        let s4 = b"namespace P; class A { void F(string[] items) {} }\n";

        let e1 = extract_csharp_file_with_parser(Some(&mut parser), "A.cs", s1);
        let e2 = extract_csharp_file_with_parser(Some(&mut parser), "A.cs", s2);
        let e3 = extract_csharp_file_with_parser(Some(&mut parser), "A.cs", s3);
        let e4 = extract_csharp_file_with_parser(Some(&mut parser), "A.cs", s4);
        let st = csharp_thread_parse_stats();
        assert_eq!(st.parser_inits, 1);
        assert_eq!(st.file_parse_calls, 4);

        let f1 = e1.symbols.iter().find(|s| s.name == "F").unwrap();
        let f2 = e2.symbols.iter().find(|s| s.name == "F").unwrap();
        let f3 = e3.symbols.iter().find(|s| s.name == "F").unwrap();
        let f4 = e4.symbols.iter().find(|s| s.name == "F").unwrap();
        assert_eq!(f1.key, f2.key);
        assert_eq!(f2.key, f3.key);
        assert_eq!(f2.key, f4.key);
        assert!(f1.callable.as_ref().unwrap().is_params);
        assert!(!f2.callable.as_ref().unwrap().is_params);
        assert_ne!(f1.fingerprint, f2.fingerprint);
        assert_eq!(f2.fingerprint, f3.fingerprint);
        assert_ne!(e1.resolution_fp, e2.resolution_fp);
    }

    #[test]
    fn p2b3_csa_thread_local_parse_stats_isolated_under_concurrency() {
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
                while !stop_c.load(Ordering::Acquire) {
                    let _ = extract_csharp_file("Worker.cs", b"namespace W; class W { void K() {} }\n");
                    wp_c.fetch_add(1, Ordering::Release);
                }
            }));
        }
        barrier.wait();
        while worker_parses.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        let before = worker_parses.load(Ordering::Acquire);
        reset_csharp_thread_parse_stats();
        let mut parser = new_csharp_parser().unwrap();
        let _ = extract_csharp_file_with_parser(Some(&mut parser), "T.cs", b"namespace T; class T { void A() {} }\n");
        let _ = extract_csharp_file_with_parser(Some(&mut parser), "T.cs", b"namespace T; class T { void B() {} }\n");
        let _ = extract_csharp_file_with_parser(Some(&mut parser), "T.cs", b"namespace T; class T { void C() {} }\n");
        while worker_parses.load(Ordering::Acquire) == before {
            std::thread::yield_now();
        }
        let st = csharp_thread_parse_stats();
        stop.store(true, Ordering::Release);
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(st.parser_inits, 1);
        assert_eq!(st.file_parse_calls, 3);
    }
}
