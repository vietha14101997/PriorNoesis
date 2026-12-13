//! Bounded Phase 2B.5-CPP: Single-parse C++ extractor (`tree-sitter-cpp 0.23.4`).
//! Independent of `c_lang.rs`; no general preprocessor, template instantiation,
//! or build-system execution is performed.

use crate::ast_v2::{assign_sig_hashes_admitted, compute_cpp_ast_v2_reusing, SigCandidate};
use crate::cc_preproc::{
    detect_canonical_include_guard, is_cpp_header_path, is_cpp_source_admitted, is_pragma_once,
    normalize_cc_rel_path, parse_quoted_include_literal, CPP_ADMISSION_RULE_VER,
};
use crate::ir::{IrIdentityStability, NodeIdentityKind};
use crate::partition_driver::{count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::ResourceBudgetError;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CppThreadParseStats {
    pub file_parse_calls: u64,
    pub parser_init_calls: u64,
}

thread_local! {
    static CPP_PARSE_STATS: Cell<CppThreadParseStats> = Cell::new(CppThreadParseStats::default());
}

pub fn reset_cpp_thread_parse_stats() {
    CPP_PARSE_STATS.with(|s| s.set(CppThreadParseStats::default()));
}

pub fn cpp_thread_parse_stats() -> CppThreadParseStats {
    CPP_PARSE_STATS.with(|s| s.get())
}

fn record_cpp_parser_init() {
    CPP_PARSE_STATS.with(|s| {
        let mut st = s.get();
        st.parser_init_calls += 1;
        s.set(st);
    });
}

fn record_cpp_file_parse() {
    CPP_PARSE_STATS.with(|s| {
        let mut st = s.get();
        st.file_parse_calls += 1;
        s.set(st);
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppParseStatus {
    Ok,
    PartialError,
    Error,
    Unavailable,
}

impl CppParseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Error => "failed",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CppScalarType {
    Bool,
    Char,
    SignedChar,
    UnsignedChar,
    Short,
    UnsignedShort,
    Int,
    UnsignedInt,
    Long,
    UnsignedLong,
    LongLong,
    UnsignedLongLong,
    Float,
    Double,
    LongDouble,
}

impl CppScalarType {
    pub fn encode_tag(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Char => "char",
            Self::SignedChar => "schar",
            Self::UnsignedChar => "uchar",
            Self::Short => "short",
            Self::UnsignedShort => "ushort",
            Self::Int => "int",
            Self::UnsignedInt => "uint",
            Self::Long => "long",
            Self::UnsignedLong => "ulong",
            Self::LongLong => "llong",
            Self::UnsignedLongLong => "ullong",
            Self::Float => "float",
            Self::Double => "double",
            Self::LongDouble => "ldouble",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CppType {
    Void,
    Scalar {
        base: CppScalarType,
        is_const: bool,
        is_volatile: bool,
    },
    Pointer {
        pointee: Box<CppType>,
        is_const: bool,
        is_volatile: bool,
    },
    LValueRef {
        target: Box<CppType>,
    },
    RValueRef {
        target: Box<CppType>,
    },
    Named {
        raw_qualified: String,
        is_const: bool,
        is_volatile: bool,
    },
    Unsupported,
}

impl CppType {
    pub fn strip_top_level_param_cv(&self) -> Self {
        match self {
            Self::Void => Self::Void,
            Self::Scalar { base, .. } => Self::Scalar {
                base: *base,
                is_const: false,
                is_volatile: false,
            },
            Self::Pointer { pointee, .. } => Self::Pointer {
                pointee: pointee.clone(),
                is_const: false,
                is_volatile: false,
            },
            Self::LValueRef { target } => Self::LValueRef {
                target: target.clone(),
            },
            Self::RValueRef { target } => Self::RValueRef {
                target: target.clone(),
            },
            Self::Named { raw_qualified, .. } => Self::Named {
                raw_qualified: raw_qualified.clone(),
                is_const: false,
                is_volatile: false,
            },
            Self::Unsupported => Self::Unsupported,
        }
    }

    pub fn canonical_fp_tag(&self) -> String {
        match self {
            Self::Void => "void".to_string(),
            Self::Scalar {
                base,
                is_const,
                is_volatile,
            } => format!(
                "{}{}{}",
                if *is_const { "const " } else { "" },
                if *is_volatile { "volatile " } else { "" },
                base.encode_tag()
            ),
            Self::Pointer {
                pointee,
                is_const,
                is_volatile,
            } => format!(
                "ptr({}){}{}",
                pointee.canonical_fp_tag(),
                if *is_const { " const" } else { "" },
                if *is_volatile { " volatile" } else { "" }
            ),
            Self::LValueRef { target } => format!("lref({})", target.canonical_fp_tag()),
            Self::RValueRef { target } => format!("rref({})", target.canonical_fp_tag()),
            Self::Named {
                raw_qualified,
                is_const,
                is_volatile,
            } => format!(
                "named({}{}{})",
                if *is_const { "const " } else { "" },
                if *is_volatile { "volatile " } else { "" },
                raw_qualified
            ),
            Self::Unsupported => "unsupported".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CppSigStatus {
    Supported {
        return_type: CppType,
        params: Vec<CppType>,
        is_variadic: bool,
        has_default_arg: bool,
        is_const_method: bool,
        is_volatile_method: bool,
        ref_qualifier: Option<String>,
    },
    Unsupported {
        is_variadic: bool,
        has_default_arg: bool,
        is_const_method: bool,
        is_volatile_method: bool,
        ref_qualifier: Option<String>,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppAccess {
    Public,
    Protected,
    Private,
}

impl CppAccess {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Protected => "protected",
            Self::Private => "private",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppIncludeKind {
    Quoted,
    Angle,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppIncludeSite {
    pub kind: CppIncludeKind,
    pub raw_text: String,
    pub line: u32,
    pub start_byte: usize,
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppBaseSpec {
    pub raw_name: String,
    pub access: CppAccess,
    pub is_virtual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppClassInfo {
    pub ns_scope: Vec<String>,
    pub owner_class_chain: Vec<String>,
    pub name: String,
    pub container_str: Option<String>,
    pub canonical_key: String,
    pub is_struct: bool,
    pub is_union: bool,
    pub has_body: bool,
    pub is_template: bool,
    pub is_internal_linkage: bool,
    pub is_conditional: bool,
    pub has_parse_error: bool,
    pub has_unsupported_base: bool,
    pub has_friend_decl: bool,
    pub has_using_member_decl: bool,
    pub start_byte: usize,
    pub line: u32,
    pub bases: Vec<CppBaseSpec>,
    pub data_member_names: BTreeSet<String>,
    pub nested_type_names: BTreeSet<String>,
    pub operator_names: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppTypeAliasInfo {
    pub ns_scope: Vec<String>,
    pub owner_class_chain: Vec<String>,
    pub name: String,
    pub canonical_key: Option<String>,
    pub target_raw: String,
    pub is_template: bool,
    pub is_conditional: bool,
    pub has_parse_error: bool,
    pub start_byte: usize,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppFuncDeclInfo {
    pub ns_scope: Vec<String>,
    pub owner_class_chain: Vec<String>,
    pub name: String,
    pub is_method: bool,
    pub is_static: bool,
    pub is_inline: bool,
    pub is_extern_c: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub is_final: bool,
    pub is_pure_virtual: bool,
    pub is_defaulted: bool,
    pub is_deleted: bool,
    pub is_template: bool,
    pub is_internal_linkage: bool,
    pub is_operator_or_special: bool,
    pub has_unsupported_attr: bool,
    pub access: CppAccess,
    pub sig: CppSigStatus,
    pub start_byte: usize,
    pub line: u32,
    pub is_conditional: bool,
    pub has_parse_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppFuncDefInfo {
    pub ns_scope: Vec<String>,
    pub owner_class_chain: Vec<String>,
    pub name: String,
    pub canonical_key: Option<String>,
    pub is_method: bool,
    pub is_out_of_class_def: bool,
    pub is_static: bool,
    pub is_inline: bool,
    pub is_extern_c: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub is_final: bool,
    pub is_template: bool,
    pub is_internal_linkage: bool,
    pub is_operator_or_special: bool,
    pub has_unsupported_attr: bool,
    pub access: CppAccess,
    pub sig: CppSigStatus,
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: u32,
    pub is_conditional: bool,
    pub has_parse_error: bool,
    pub is_duplicate_in_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppUsingDirectiveInfo {
    pub enclosing_ns: Vec<String>,
    pub target_ns: String,
    pub start_byte: usize,
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppUsingDeclInfo {
    pub enclosing_ns: Vec<String>,
    pub target_qualified: String,
    pub local_name: String,
    pub start_byte: usize,
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppNsAliasInfo {
    pub enclosing_ns: Vec<String>,
    pub alias_name: String,
    pub target_ns: String,
    pub start_byte: usize,
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppNonFuncDeclInfo {
    pub ns_scope: Vec<String>,
    pub name: String,
    pub var_type: CppType,
    pub start_byte: usize,
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CppTopLevelItem {
    Include(CppIncludeSite),
    Class(CppClassInfo),
    TypeAlias(CppTypeAliasInfo),
    FuncDecl(CppFuncDeclInfo),
    FuncDef(CppFuncDefInfo),
    UsingDirective(CppUsingDirectiveInfo),
    UsingDecl(CppUsingDeclInfo),
    NsAlias(CppNsAliasInfo),
    NonFuncDecl(CppNonFuncDeclInfo),
    NamespaceDecl {
        ns_scope: Vec<String>,
        name: String,
        start_byte: usize,
        is_conditional: bool,
    },
    InlineNamespace {
        ns_scope: Vec<String>,
        start_byte: usize,
    },
    UnsupportedPreprocOrStmt {
        start_byte: usize,
        kind: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppCallKind {
    UnqualifiedIdent,
    QualifiedIdent,
    ThisArrowMember,
    FieldMember,
    UnsupportedCallee,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CppCallArg {
    ScalarLiteral(CppScalarType),
    ScalarIdent {
        name: String,
        ty: CppType,
    },
    NonScalarIdent {
        name: String,
        ty: CppType,
    },
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppCallSite {
    pub enclosing_func_ck: Option<String>,
    pub enclosing_ns: Vec<String>,
    pub enclosing_class_chain: Vec<String>,
    pub enclosing_is_const_method: bool,
    pub enclosing_is_static_method: bool,
    pub enclosing_is_internal_linkage: bool,
    pub enclosing_has_parse_error: bool,
    pub enclosing_is_conditional: bool,
    pub kind: CppCallKind,
    pub raw_callee: String,
    pub scope_segments: Vec<String>,
    pub is_global_qualified: bool,
    pub callee_name: Option<String>,
    pub args: Vec<CppCallArg>,
    pub enclosing_call_targets: Vec<String>,
    pub line: u32,
    pub start_byte: usize,
    pub shadowed_by_local: bool,
    pub shadowed_by_param: bool,
    pub shadowed_as_non_func_local: bool,
    pub in_conditional: bool,
    pub has_parse_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppSymbol {
    pub key: SymbolKey,
    pub name: String,
    pub container: Option<String>,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub identity_kind: NodeIdentityKind,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppFileExtraction {
    pub rel_path: String,
    pub module_name: String,
    pub admission_rule_ver: u32,
    pub is_admitted: bool,
    pub is_header: bool,
    pub content_blake3: String,
    pub body_fp: String,
    pub provider_fp: String,
    pub resolution_fp: String,
    pub parse_status: CppParseStatus,
    pub parse_error_count: u32,
    pub has_parse_errors: bool,
    pub canonical_guard_macro: Option<String>,
    pub has_pragma_once: bool,
    pub has_unsupported_preproc: bool,
    pub defined_macros: BTreeSet<String>,
    pub undefd_macros: BTreeSet<String>,
    pub referenced_idents: BTreeSet<String>,
    pub conditional_idents: BTreeSet<String>,
    pub includes: Vec<CppIncludeSite>,
    pub items: Vec<CppTopLevelItem>,
    pub calls: Vec<CppCallSite>,
    pub symbols: Vec<CppSymbol>,
}

pub fn new_cpp_parser() -> Option<Parser> {
    record_cpp_parser_init();
    let mut parser = Parser::new();
    let lang: tree_sitter::Language = tree_sitter_cpp::LANGUAGE.into();
    parser.set_language(&lang).ok()?;
    Some(parser)
}

pub fn parse_cpp_tree(parser_opt: Option<&mut Parser>, source_bytes: &[u8]) -> Option<Tree> {
    record_cpp_file_parse();
    if let Some(p) = parser_opt {
        return p.parse(source_bytes, None);
    }
    let mut own = new_cpp_parser()?;
    own.parse(source_bytes, None)
}

pub fn cpp_module_name_from_path(rel_path: &str) -> String {
    let norm = normalize_cc_rel_path(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    for ext in [".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"] {
        if let Some(stem) = fname.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    fname.to_string()
}

pub fn cpp_module_canonical_key(rel_path: &str) -> String {
    format!("{}::<module>#module", normalize_cc_rel_path(rel_path))
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn has_syntax_error_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    let t_start = target.start_byte();
    let t_end = target.end_byte();
    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        if cur.kind() == "translation_unit" {
            let mut cursor = cur.walk();
            for ch in cur.children(&mut cursor) {
                if (ch.is_error() || ch.is_missing())
                    && ch.start_byte() < t_end
                    && ch.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        if cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

fn count_syntax_errors(root: Node<'_>) -> u32 {
    let mut count = 0u32;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.is_error() || n.is_missing() {
            count = count.saturating_add(1);
            continue;
        }
        if n.has_error() {
            let mut cur = n.walk();
            for ch in n.children(&mut cur) {
                stack.push(ch);
            }
        }
    }
    count
}

fn format_container(ns_scope: &[String], class_chain: &[String]) -> Option<String> {
    let mut parts = Vec::with_capacity(ns_scope.len() + class_chain.len());
    parts.extend(ns_scope.iter().cloned());
    parts.extend(class_chain.iter().cloned());
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

pub(crate) fn parse_qualified_parts(raw: &str) -> (bool, Vec<String>, String) {
    let trimmed = raw.trim();
    let is_global = trimmed.starts_with("::");
    let stripped = trimmed.strip_prefix("::").unwrap_or(trimmed);
    let parts: Vec<String> = stripped
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if let Some((last, rest)) = parts.split_last() {
        (is_global, rest.to_vec(), last.clone())
    } else {
        (is_global, Vec::new(), String::new())
    }
}

fn parse_cpp_base_type_tokens(tokens: &[&str]) -> CppType {
    let mut is_const = false;
    let mut is_volatile = false;
    let mut is_signed = false;
    let mut is_unsigned = false;
    let mut long_count = 0u8;
    let mut is_short = false;
    let mut base_kw: Option<&str> = None;
    let mut named_parts: Vec<&str> = Vec::new();

    for &tok in tokens {
        match tok {
            "const" => is_const = true,
            "volatile" => is_volatile = true,
            "signed" => is_signed = true,
            "unsigned" => is_unsigned = true,
            "short" => is_short = true,
            "long" => long_count = long_count.saturating_add(1),
            "void" | "bool" | "char" | "int" | "float" | "double" => {
                if base_kw.is_some() {
                    return CppType::Unsupported;
                }
                base_kw = Some(tok);
            }
            "wchar_t" | "char8_t" | "char16_t" | "char32_t" | "auto" | "decltype" => {
                return CppType::Unsupported;
            }
            "struct" | "class" | "union" | "enum" | "typename" => {}
            other => named_parts.push(other),
        }
    }

    if !named_parts.is_empty() {
        if base_kw.is_some() || is_signed || is_unsigned || is_short || long_count > 0 || named_parts.len() > 1 {
            return CppType::Unsupported;
        }
        let raw_q = named_parts[0];
        if raw_q.contains('<') || raw_q.contains('(') || raw_q.contains('[') {
            return CppType::Unsupported;
        }
        return CppType::Named {
            raw_qualified: raw_q.to_string(),
            is_const,
            is_volatile,
        };
    }

    if base_kw == Some("void") {
        if is_const || is_volatile || is_signed || is_unsigned || is_short || long_count > 0 {
            return CppType::Unsupported;
        }
        return CppType::Void;
    }

    let base = match (base_kw, is_signed, is_unsigned, is_short, long_count) {
        (Some("bool"), false, false, false, 0) => CppScalarType::Bool,
        (Some("char"), false, false, false, 0) => CppScalarType::Char,
        (Some("char"), true, false, false, 0) => CppScalarType::SignedChar,
        (Some("char"), false, true, false, 0) => CppScalarType::UnsignedChar,
        (None | Some("int"), false | true, false, true, 0) => CppScalarType::Short,
        (None | Some("int"), false, true, true, 0) => CppScalarType::UnsignedShort,
        (Some("int"), false | true, false, false, 0) => CppScalarType::Int,
        (None, true, false, false, 0) => CppScalarType::Int,
        (None | Some("int"), false, true, false, 0) => CppScalarType::UnsignedInt,
        (None | Some("int"), false | true, false, false, 1) => CppScalarType::Long,
        (None | Some("int"), false, true, false, 1) => CppScalarType::UnsignedLong,
        (None | Some("int"), false | true, false, false, 2) => CppScalarType::LongLong,
        (None | Some("int"), false, true, false, 2) => CppScalarType::UnsignedLongLong,
        (Some("float"), false, false, false, 0) => CppScalarType::Float,
        (Some("double"), false, false, false, 0) => CppScalarType::Double,
        (Some("double"), false, false, false, 1) => CppScalarType::LongDouble,
        _ => return CppType::Unsupported,
    };

    CppType::Scalar {
        base,
        is_const,
        is_volatile,
    }
}

fn collect_decl_spec_tokens<'a>(node: Node<'_>, source: &'a [u8]) -> Option<Vec<&'a str>> {
    let kind = node.kind();
    match kind {
        "primitive_type" | "sized_type_specifier" | "type_qualifier" | "type_identifier"
        | "qualified_identifier" => {
            let txt = node_text(node, source).trim();
            if txt.is_empty() {
                return None;
            }
            if kind == "sized_type_specifier" {
                let mut out = Vec::new();
                let mut cur = node.walk();
                for ch in node.children(&mut cur) {
                    let t = node_text(ch, source).trim();
                    if !t.is_empty() {
                        out.push(t);
                    }
                }
                if out.is_empty() {
                    out.push(txt);
                }
                return Some(out);
            }
            Some(vec![txt])
        }
        "struct_specifier" | "class_specifier" | "union_specifier" | "enum_specifier" => {
            if node.child_by_field_name("body").is_some() {
                return None;
            }
            let name_n = node.child_by_field_name("name")?;
            let txt = node_text(name_n, source).trim();
            if txt.is_empty() {
                None
            } else {
                Some(vec![txt])
            }
        }
        _ => None,
    }
}

fn parse_cpp_type_from_specifiers(spec_nodes: &[Node<'_>], source: &[u8]) -> CppType {
    let mut tokens: Vec<&str> = Vec::new();
    for &sn in spec_nodes {
        let Some(mut ts) = collect_decl_spec_tokens(sn, source) else {
            return CppType::Unsupported;
        };
        tokens.append(&mut ts);
    }
    if tokens.is_empty() {
        return CppType::Unsupported;
    }
    parse_cpp_base_type_tokens(&tokens)
}

fn unwrap_declarator_type<'a>(mut base_ty: CppType, mut decl: Node<'a>, source: &'a [u8]) -> (CppType, Option<Node<'a>>) {
    loop {
        match decl.kind() {
            "pointer_declarator" => {
                let mut is_const = false;
                let mut is_volatile = false;
                let mut cur = decl.walk();
                for ch in decl.children(&mut cur) {
                    if ch.kind() == "type_qualifier" {
                        match node_text(ch, source).trim() {
                            "const" => is_const = true,
                            "volatile" => is_volatile = true,
                            _ => return (CppType::Unsupported, None),
                        }
                    }
                }
                base_ty = CppType::Pointer {
                    pointee: Box::new(base_ty),
                    is_const,
                    is_volatile,
                };
                let Some(inner) = decl.child_by_field_name("declarator") else {
                    return (CppType::Unsupported, None);
                };
                decl = inner;
            }
            "reference_declarator" => {
                let raw = node_text(decl, source);
                let is_rvalue = raw.trim_start().starts_with("&&");
                base_ty = if is_rvalue {
                    CppType::RValueRef {
                        target: Box::new(base_ty),
                    }
                } else {
                    CppType::LValueRef {
                        target: Box::new(base_ty),
                    }
                };
                let mut inner_opt = decl.child_by_field_name("declarator");
                if inner_opt.is_none() {
                    let mut cur = decl.walk();
                    let next_n = decl.named_children(&mut cur).next();
                    inner_opt = next_n;
                }
                let Some(inner) = inner_opt else {
                    return (CppType::Unsupported, None);
                };
                decl = inner;
            }
            "parenthesized_declarator" => {
                let mut inner_opt = None;
                let mut cur = decl.walk();
                if let Some(ch) = decl.named_children(&mut cur).next() {
                    inner_opt = Some(ch);
                }
                let Some(inner) = inner_opt else {
                    return (CppType::Unsupported, None);
                };
                decl = inner;
            }
            _ => return (base_ty, Some(decl)),
        }
    }
}

fn parse_param_list(param_list: Node<'_>, source: &[u8]) -> Result<(Vec<CppType>, bool, bool), String> {
    let mut params = Vec::new();
    let mut is_variadic = false;
    let mut has_default_arg = false;
    let mut cur = param_list.walk();
    for ch in param_list.named_children(&mut cur) {
        match ch.kind() {
            "variadic_parameter_declaration" | "variadic_parameter" => {
                is_variadic = true;
            }
            "optional_parameter_declaration" => {
                has_default_arg = true;
                params.push(CppType::Unsupported);
            }
            "parameter_declaration" => {
                if ch.child_by_field_name("default_value").is_some() {
                    has_default_arg = true;
                }
                let mut spec_nodes = Vec::new();
                let mut pcur = ch.walk();
                let decl_node = ch.child_by_field_name("declarator");
                for sub in ch.children(&mut pcur) {
                    if Some(sub.id()) == decl_node.map(|d| d.id()) {
                        continue;
                    }
                    if matches!(
                        sub.kind(),
                        "primitive_type"
                            | "sized_type_specifier"
                            | "type_qualifier"
                            | "type_identifier"
                            | "qualified_identifier"
                            | "struct_specifier"
                            | "class_specifier"
                            | "union_specifier"
                            | "enum_specifier"
                    ) {
                        spec_nodes.push(sub);
                    } else if sub.is_named() && sub.kind() != "comment" {
                        return Err(format!("unsupported parameter child {}", sub.kind()));
                    }
                }
                let base_ty = parse_cpp_type_from_specifiers(&spec_nodes, source);
                if matches!(base_ty, CppType::Unsupported) {
                    return Err("unsupported parameter base type".to_string());
                }
                let final_ty = if let Some(d) = decl_node {
                    let (ty, leaf_opt) = unwrap_declarator_type(base_ty, d, source);
                    if let Some(leaf) = leaf_opt {
                        if !matches!(
                            leaf.kind(),
                            "identifier" | "abstract_pointer_declarator" | "abstract_reference_declarator"
                        ) {
                            return Err(format!("unsupported parameter declarator {}", leaf.kind()));
                        }
                    }
                    ty
                } else {
                    base_ty
                };
                if matches!(final_ty, CppType::Unsupported) {
                    return Err("unsupported parameter declarator type".to_string());
                }
                params.push(final_ty);
            }
            "comment" => {}
            other => return Err(format!("unsupported param node {other}")),
        }
    }
    if params.len() == 1 && params[0] == CppType::Void && !is_variadic && !has_default_arg {
        params.clear();
    } else if params.contains(&CppType::Void) {
        return Err("invalid void parameter in multi-param list".to_string());
    }
    Ok((params, is_variadic, has_default_arg))
}

fn inspect_func_declarator_qualifiers(func_decl: Node<'_>, source: &[u8]) -> (bool, bool, Option<String>) {
    let mut is_const = false;
    let mut is_volatile = false;
    let mut ref_q = None;
    let mut cur = func_decl.walk();
    for ch in func_decl.children(&mut cur) {
        match ch.kind() {
            "type_qualifier" => match node_text(ch, source).trim() {
                "const" => is_const = true,
                "volatile" => is_volatile = true,
                _ => {}
            },
            "ref_qualifier" => {
                let txt = node_text(ch, source).trim().to_string();
                if !txt.is_empty() {
                    ref_q = Some(txt);
                }
            }
            _ => {}
        }
    }
    (is_const, is_volatile, ref_q)
}

fn parse_cpp_integer_literal(raw: &str) -> Option<CppScalarType> {
    let cleaned: String = raw.chars().filter(|&c| c != '\'').collect();
    if cleaned.is_empty() {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    let (digits_part, suffix) = if let Some(idx) = lower.find(['u', 'l']) {
        (&lower[..idx], &lower[idx..])
    } else {
        (lower.as_str(), "")
    };

    if !matches!(suffix, "" | "u" | "l" | "ul" | "lu" | "ll" | "ull" | "llu") {
        return None;
    }

    let (radix, num_str, is_decimal) = if let Some(h) = digits_part.strip_prefix("0x") {
        (16, h, false)
    } else if let Some(b) = digits_part.strip_prefix("0b") {
        (2, b, false)
    } else if digits_part.len() > 1 && digits_part.starts_with('0') {
        (8, &digits_part[1..], false)
    } else {
        (10, digits_part, true)
    };

    if num_str.is_empty() {
        return None;
    }
    let val = u128::from_str_radix(num_str, radix).ok()?;

    // Portable C++ minimum guaranteed widths (no host-ABI assumption):
    // int: 16-bit signed (<= 32767), unsigned int: 16-bit (<= 65535),
    // long: 32-bit signed (<= 2147483647), unsigned long: 32-bit (<= 4294967295),
    // long long: 64-bit signed, unsigned long long: 64-bit unsigned.
    match suffix {
        "" => {
            if val <= 32767 {
                Some(CppScalarType::Int)
            } else if !is_decimal && val <= 65535 {
                Some(CppScalarType::UnsignedInt)
            } else if val <= 2_147_483_647 {
                Some(CppScalarType::Long)
            } else if !is_decimal && val <= 4_294_967_295 {
                Some(CppScalarType::UnsignedLong)
            } else if val <= i64::MAX as u128 {
                Some(CppScalarType::LongLong)
            } else if !is_decimal && val <= u64::MAX as u128 {
                Some(CppScalarType::UnsignedLongLong)
            } else {
                None
            }
        }
        "u" => {
            if val <= 65535 {
                Some(CppScalarType::UnsignedInt)
            } else if val <= 4_294_967_295 {
                Some(CppScalarType::UnsignedLong)
            } else if val <= u64::MAX as u128 {
                Some(CppScalarType::UnsignedLongLong)
            } else {
                None
            }
        }
        "l" => {
            if val <= 2_147_483_647 {
                Some(CppScalarType::Long)
            } else if !is_decimal && val <= 4_294_967_295 {
                Some(CppScalarType::UnsignedLong)
            } else if val <= i64::MAX as u128 {
                Some(CppScalarType::LongLong)
            } else if !is_decimal && val <= u64::MAX as u128 {
                Some(CppScalarType::UnsignedLongLong)
            } else {
                None
            }
        }
        "ul" | "lu" => {
            if val <= 4_294_967_295 {
                Some(CppScalarType::UnsignedLong)
            } else if val <= u64::MAX as u128 {
                Some(CppScalarType::UnsignedLongLong)
            } else {
                None
            }
        }
        "ll" => {
            if val <= i64::MAX as u128 {
                Some(CppScalarType::LongLong)
            } else if !is_decimal && val <= u64::MAX as u128 {
                Some(CppScalarType::UnsignedLongLong)
            } else {
                None
            }
        }
        "ull" | "llu" => {
            if val <= u64::MAX as u128 {
                Some(CppScalarType::UnsignedLongLong)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_cpp_literal_arg(node: Node<'_>, source: &[u8]) -> Option<CppScalarType> {
    let raw = node_text(node, source).trim();
    match node.kind() {
        "true" | "false" => Some(CppScalarType::Bool),
        "char_literal" => {
            if !raw.starts_with('\'') || !raw.ends_with('\'') || raw.len() < 3 {
                return None;
            }
            let inner = &raw[1..raw.len() - 1];
            if inner.len() == 1 && inner != "\\" {
                return Some(CppScalarType::Char);
            }
            if matches!(
                inner,
                "\\n" | "\\t" | "\\r" | "\\0" | "\\\\" | "\\'" | "\\\"" | "\\a" | "\\b" | "\\f" | "\\v"
            ) {
                return Some(CppScalarType::Char);
            }
            None
        }
        "number_literal" => {
            let lower = raw.to_ascii_lowercase();
            let is_hex = lower.starts_with("0x");
            let is_float = (!is_hex && (lower.contains('.') || lower.contains('e')))
                || (is_hex && lower.contains('p'))
                || (!is_hex && lower.ends_with('f'));
            if is_float {
                if is_hex {
                    return None;
                }
                if lower.ends_with('f') {
                    Some(CppScalarType::Float)
                } else if lower.ends_with('l') {
                    Some(CppScalarType::LongDouble)
                } else if lower.chars().last().is_some_and(|c| c.is_ascii_digit() || c == '.') {
                    Some(CppScalarType::Double)
                } else {
                    None
                }
            } else {
                parse_cpp_integer_literal(raw)
            }
        }
        _ => None,
    }
}

fn collect_referenced_idents(
    root: Node<'_>,
    source: &[u8],
    guard_macro: Option<&str>,
) -> BTreeSet<String> {
    let mut excluded_spans: Vec<(usize, usize)> = Vec::new();
    if guard_macro.is_some() {
        let mut cur = root.walk();
        for ch in root.children(&mut cur) {
            if ch.kind() == "preproc_ifdef" {
                if let Some(name_n) = ch.child_by_field_name("name") {
                    excluded_spans.push((name_n.start_byte(), name_n.end_byte()));
                }
                let mut bcur = ch.walk();
                let name_id = ch.child_by_field_name("name").map(|n| n.id());
                for bch in ch.named_children(&mut bcur) {
                    if Some(bch.id()) != name_id && bch.kind() == "preproc_def" {
                        if let Some(def_n) = bch.child_by_field_name("name") {
                            excluded_spans.push((def_n.start_byte(), def_n.end_byte()));
                        }
                        break;
                    }
                }
                break;
            }
        }
    }
    crate::cc_preproc::collect_cpp_lexical_idents(source, &excluded_spans)
}

#[derive(Clone)]
struct LocalScope {
    vars: BTreeMap<String, CppType>,
    non_func_shadow: BTreeSet<String>,
    params: BTreeSet<String>,
}

struct ExtractCtx<'a> {
    rel_path: &'a str,
    source: &'a [u8],
    #[allow(dead_code)]
    is_header: bool,
    parse_cursor: tree_sitter::TreeCursor<'a>,
    ast_buf: Vec<u8>,
    anon_counter: usize,
    has_unsupported_preproc: bool,
    defined_macros: BTreeSet<String>,
    undefd_macros: BTreeSet<String>,
    conditional_idents: BTreeSet<String>,
    includes: Vec<CppIncludeSite>,
    items: Vec<CppTopLevelItem>,
    calls: Vec<CppCallSite>,
    call_enclosing_sym_idx: Vec<Option<usize>>,
    pending_syms: Vec<PendingCppSym>,
    dup_func_keys: BTreeMap<(Option<String>, String, String), usize>,
}

struct PendingCppSym {
    container: Option<String>,
    name: String,
    qualified_name: String,
    kind: String,
    sig_str: String,
    start_line: u32,
    end_line: u32,
    identity_kind: NodeIdentityKind,
    has_parse_error: bool,
    is_conditional: bool,
    is_template: bool,
    ast_v2_fp: Option<Fingerprint>,
    item_idx: Option<usize>,
    is_class_item: bool,
    is_alias_item: bool,
}

fn is_function_pointer_or_wrapped_declarator(node: Node<'_>) -> bool {
    let mut cur = node;
    let mut saw_ptr_ref_or_paren = false;
    loop {
        match cur.kind() {
            "function_declarator" => {
                if saw_ptr_ref_or_paren {
                    return true;
                }
                if let Some(inner) = cur.child_by_field_name("declarator") {
                    if matches!(
                        inner.kind(),
                        "parenthesized_declarator" | "pointer_declarator" | "reference_declarator"
                    ) {
                        return true;
                    }
                }
                return false;
            }
            "pointer_declarator" | "reference_declarator" | "parenthesized_declarator" => {
                saw_ptr_ref_or_paren = true;
                let Some(next_n) = cur.child_by_field_name("declarator").or_else(|| {
                    let mut c = cur.walk();
                    let found = cur.named_children(&mut c).next();
                    found
                }) else {
                    return false;
                };
                cur = next_n;
            }
            _ => return false,
        }
    }
}

fn find_func_declarator(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node;
    loop {
        match cur.kind() {
            "function_declarator" => return Some(cur),
            "pointer_declarator" | "reference_declarator" | "parenthesized_declarator" => {
                cur = cur.child_by_field_name("declarator").or_else(|| {
                    let mut c = cur.walk();
                    let next_n = cur.named_children(&mut c).next();
                    next_n
                })?;
            }
            _ => return None,
        }
    }
}

fn extract_func_sig_and_name<'a>(
    decl_parent: Node<'a>,
    declarator: Node<'a>,
    source: &'a [u8],
) -> (Option<Node<'a>>, CppSigStatus, bool, bool, bool) {
    let mut is_static = false;
    let mut is_inline = false;
    let mut is_virtual = false;
    let mut is_override = false;
    let mut is_final = false;
    let mut has_unsupported_attr = false;
    let mut spec_nodes = Vec::new();

    let mut cur = decl_parent.walk();
    for ch in decl_parent.children(&mut cur) {
        if ch.id() == declarator.id() {
            continue;
        }
        match ch.kind() {
            "storage_class_specifier" => match node_text(ch, source).trim() {
                "static" => is_static = true,
                "inline" => is_inline = true,
                "extern" => {}
                _ => has_unsupported_attr = true,
            },
            "type_qualifier" if node_text(ch, source).trim() == "constexpr" => {
                is_inline = true;
            }
            "virtual" | "virtual_specifier" => {
                let t = node_text(ch, source).trim();
                if t == "override" {
                    is_override = true;
                    is_virtual = true;
                } else if t == "final" {
                    is_final = true;
                } else {
                    is_virtual = true;
                }
            }
            "explicit_function_specifier" => {}
            "attribute_specifier" | "attribute_declaration" | "ms_declspec_modifier" => {
                has_unsupported_attr = true;
            }
            "primitive_type"
            | "sized_type_specifier"
            | "type_qualifier"
            | "type_identifier"
            | "qualified_identifier"
            | "struct_specifier"
            | "class_specifier"
            | "union_specifier"
            | "enum_specifier" => spec_nodes.push(ch),
            "trailing_return_type" => has_unsupported_attr = true,
            _ => {}
        }
    }

    let Some(fdecl) = find_func_declarator(declarator) else {
        return (
            None,
            CppSigStatus::Unsupported {
                is_variadic: false,
                has_default_arg: false,
                is_const_method: false,
                is_volatile_method: false,
                ref_qualifier: None,
                reason: "not a function_declarator".to_string(),
            },
            is_static,
            is_inline,
            is_virtual || is_override || is_final || has_unsupported_attr,
        );
    };

    let (is_const_method, is_volatile_method, ref_qualifier) =
        inspect_func_declarator_qualifiers(fdecl, source);

    // Check pointer/reference wrapping around function_declarator -> unsupported return declarator
    let base_ret = if spec_nodes.is_empty() {
        CppType::Unsupported
    } else {
        parse_cpp_type_from_specifiers(&spec_nodes, source)
    };
    let (ret_ty, _) = unwrap_declarator_type(base_ret, declarator, source);

    let params_res = match fdecl.child_by_field_name("parameters") {
        Some(pl) => parse_param_list(pl, source),
        None => Err("missing parameter_list".to_string()),
    };

    let sig = match params_res {
        Ok((params, is_variadic, has_default_arg)) => {
            if matches!(ret_ty, CppType::Unsupported) || has_unsupported_attr {
                CppSigStatus::Unsupported {
                    is_variadic,
                    has_default_arg,
                    is_const_method,
                    is_volatile_method,
                    ref_qualifier,
                    reason: "unsupported return type or attribute".to_string(),
                }
            } else {
                CppSigStatus::Supported {
                    return_type: ret_ty,
                    params,
                    is_variadic,
                    has_default_arg,
                    is_const_method,
                    is_volatile_method,
                    ref_qualifier,
                }
            }
        }
        Err(reason) => CppSigStatus::Unsupported {
            is_variadic: false,
            has_default_arg: false,
            is_const_method,
            is_volatile_method,
            ref_qualifier,
            reason,
        },
    };

    (
        fdecl.child_by_field_name("declarator"),
        sig,
        is_static,
        is_inline,
        is_virtual || is_override || is_final || has_unsupported_attr,
    )
}

fn format_sig_str(sig: &CppSigStatus) -> String {
    match sig {
        CppSigStatus::Supported {
            return_type,
            params,
            is_variadic,
            is_const_method,
            is_volatile_method,
            ref_qualifier,
            ..
        } => {
            let ps: Vec<String> = params.iter().map(CppType::canonical_fp_tag).collect();
            format!(
                "({})->{}{}{}{}{}",
                ps.join(","),
                return_type.canonical_fp_tag(),
                if *is_variadic { ",..." } else { "" },
                if *is_const_method { " const" } else { "" },
                if *is_volatile_method { " volatile" } else { "" },
                ref_qualifier.as_deref().unwrap_or("")
            )
        }
        CppSigStatus::Unsupported { reason, .. } => format!("unsupported:{reason}"),
    }
}

fn collect_conditional_idents_in_subtree(node: Node<'_>, source: &[u8], out: &mut BTreeSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if matches!(
            n.kind(),
            "identifier" | "type_identifier" | "field_identifier" | "namespace_identifier"
        ) {
            let t = node_text(n, source).trim();
            if !t.is_empty() {
                out.insert(t.to_string());
            }
            continue;
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

impl<'a> ExtractCtx<'a> {
    fn compute_ast_v2(&mut self, node: Node<'a>) -> Option<Fingerprint> {
        compute_cpp_ast_v2_reusing(node, self.source, &mut self.parse_cursor, &mut self.ast_buf).ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_scope(
        &mut self,
        container_node: Node<'a>,
        ns_scope: &[String],
        class_chain: &[String],
        in_class_is_struct: Option<bool>,
        is_internal_linkage: bool,
        is_extern_c: bool,
        is_conditional: bool,
        is_template: bool,
        skip_guard_header_decls: bool,
    ) {
        let mut current_access = match in_class_is_struct {
            Some(true) => CppAccess::Public,
            Some(false) => CppAccess::Private,
            None => CppAccess::Public,
        };
        let mut skipped_guard_first_def = !skip_guard_header_decls;

        let mut cur = container_node.walk();
        for ch in container_node.children(&mut cur) {
            let kind = ch.kind();
            match kind {
                "comment" | "{" | "}" | ";" => continue,
                "access_specifier" => {
                    let txt = node_text(ch, self.source).trim();
                    if txt.starts_with("public") {
                        current_access = CppAccess::Public;
                    } else if txt.starts_with("protected") {
                        current_access = CppAccess::Protected;
                    } else if txt.starts_with("private") {
                        current_access = CppAccess::Private;
                    }
                }
                "preproc_include" => {
                    let line = ch.start_position().row as u32 + 1;
                    let start_byte = ch.start_byte();
                    let path_node = ch.child_by_field_name("path");
                    let (inc_kind, raw_text) = match path_node {
                        Some(pn) if pn.kind() == "string_literal" => {
                            let raw = node_text(pn, self.source);
                            if let Some(inner) = parse_quoted_include_literal(raw) {
                                (CppIncludeKind::Quoted, inner)
                            } else {
                                (CppIncludeKind::Unsupported, raw.to_string())
                            }
                        }
                        Some(pn) if pn.kind() == "system_lib_string" => {
                            (CppIncludeKind::Angle, node_text(pn, self.source).trim().to_string())
                        }
                        Some(pn) => (
                            CppIncludeKind::Unsupported,
                            node_text(pn, self.source).trim().to_string(),
                        ),
                        None => (
                            CppIncludeKind::Unsupported,
                            node_text(ch, self.source).trim().to_string(),
                        ),
                    };
                    let site = CppIncludeSite {
                        kind: inc_kind,
                        raw_text,
                        line,
                        start_byte,
                        is_conditional,
                    };
                    self.includes.push(site.clone());
                    self.items.push(CppTopLevelItem::Include(site));
                }
                "preproc_def" | "preproc_function_def" => {
                    if !skipped_guard_first_def {
                        skipped_guard_first_def = true;
                        continue;
                    }
                    if let Some(nn) = ch.child_by_field_name("name") {
                        let m = node_text(nn, self.source).trim().to_string();
                        if !m.is_empty() {
                            self.defined_macros.insert(m);
                        }
                    }
                    self.has_unsupported_preproc = true;
                    self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                        start_byte: ch.start_byte(),
                        kind: kind.to_string(),
                    });
                }
                "preproc_call" => {
                    let dir = ch
                        .child_by_field_name("directive")
                        .map(|n| node_text(n, self.source))
                        .unwrap_or("");
                    let arg = ch
                        .child_by_field_name("argument")
                        .map(|n| node_text(n, self.source))
                        .unwrap_or("");
                    if is_pragma_once(dir, arg) && ns_scope.is_empty() && class_chain.is_empty() && !is_conditional {
                        continue;
                    }
                    if dir.trim() == "#undef" {
                        let m = arg.trim().to_string();
                        if !m.is_empty() {
                            self.undefd_macros.insert(m);
                        }
                    }
                    self.has_unsupported_preproc = true;
                    self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                        start_byte: ch.start_byte(),
                        kind: kind.to_string(),
                    });
                }
                "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef"
                | "preproc_else" => {
                    self.has_unsupported_preproc = true;
                    collect_conditional_idents_in_subtree(ch, self.source, &mut self.conditional_idents);
                    self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                        start_byte: ch.start_byte(),
                        kind: kind.to_string(),
                    });
                    if let Some(body) = ch.child_by_field_name("body") {
                        self.walk_scope(
                            body,
                            ns_scope,
                            class_chain,
                            in_class_is_struct,
                            is_internal_linkage,
                            is_extern_c,
                            true,
                            is_template,
                            false,
                        );
                    } else {
                        self.walk_scope(
                            ch,
                            ns_scope,
                            class_chain,
                            in_class_is_struct,
                            is_internal_linkage,
                            is_extern_c,
                            true,
                            is_template,
                            false,
                        );
                    }
                }
                "namespace_definition" => {
                    let mut is_inline_ns = false;
                    let mut ncur = ch.walk();
                    for sub in ch.children(&mut ncur) {
                        if node_text(sub, self.source).trim() == "inline" {
                            is_inline_ns = true;
                        }
                    }
                    let mut next_ns = ns_scope.to_vec();
                    let mut next_internal = is_internal_linkage;
                    let name_node_opt = ch.child_by_field_name("name").or_else(|| {
                        let mut c2 = ch.walk();
                        let found = ch.children(&mut c2).find(|n| {
                            matches!(
                                n.kind(),
                                "nested_namespace_specifier" | "namespace_identifier" | "identifier"
                            )
                        });
                        found
                    });
                    if let Some(name_n) = name_node_opt {
                        let raw_n = node_text(name_n, self.source).trim();
                        if raw_n.is_empty() {
                            next_internal = true;
                            let seg = if self.anon_counter == 0 {
                                "<anon>".to_string()
                            } else {
                                format!("<anon_{}>", self.anon_counter)
                            };
                            self.anon_counter += 1;
                            next_ns.push(seg);
                        } else {
                            for seg in raw_n.split("::").map(str::trim).filter(|s| !s.is_empty()) {
                                self.items.push(CppTopLevelItem::NamespaceDecl {
                                    ns_scope: next_ns.clone(),
                                    name: seg.to_string(),
                                    start_byte: ch.start_byte(),
                                    is_conditional,
                                });
                                next_ns.push(seg.to_string());
                            }
                        }
                    } else {
                        next_internal = true;
                        let seg = if self.anon_counter == 0 {
                            "<anon>".to_string()
                        } else {
                            format!("<anon_{}>", self.anon_counter)
                        };
                        self.anon_counter += 1;
                        next_ns.push(seg);
                    }
                    if is_inline_ns {
                        self.items.push(CppTopLevelItem::InlineNamespace {
                            ns_scope: next_ns.clone(),
                            start_byte: ch.start_byte(),
                        });
                    }
                    if let Some(body) = ch.child_by_field_name("body") {
                        self.walk_scope(
                            body,
                            &next_ns,
                            class_chain,
                            None,
                            next_internal,
                            is_extern_c,
                            is_conditional,
                            is_template,
                            false,
                        );
                    }
                }
                "linkage_specification" => {
                    let mut lcur = ch.walk();
                    let has_c_str = ch.children(&mut lcur).any(|n| {
                        n.kind() == "string_literal" && node_text(n, self.source).trim() == "\"C\""
                    });
                    let next_ext_c = is_extern_c
                        || has_c_str
                        || node_text(ch, self.source)
                            .trim_start()
                            .starts_with("extern \"C\"");
                    if let Some(body) = ch.child_by_field_name("body") {
                        if body.kind() == "declaration_list" {
                            self.walk_scope(
                                body,
                                ns_scope,
                                class_chain,
                                None,
                                is_internal_linkage,
                                next_ext_c,
                                is_conditional,
                                is_template,
                                false,
                            );
                        } else {
                            self.handle_single_item(
                                body,
                                ns_scope,
                                class_chain,
                                None,
                                current_access,
                                is_internal_linkage,
                                next_ext_c,
                                is_conditional,
                                is_template,
                            );
                        }
                    } else {
                        self.walk_scope(
                            ch,
                            ns_scope,
                            class_chain,
                            None,
                            is_internal_linkage,
                            next_ext_c,
                            is_conditional,
                            is_template,
                            false,
                        );
                    }
                }
                "declaration_list" => {
                    self.walk_scope(
                        ch,
                        ns_scope,
                        class_chain,
                        in_class_is_struct,
                        is_internal_linkage,
                        is_extern_c,
                        is_conditional,
                        is_template,
                        false,
                    );
                }
                "template_declaration" => {
                    let mut tcur = ch.walk();
                    for tch in ch.named_children(&mut tcur) {
                        if tch.kind() == "template_parameter_list" {
                            continue;
                        }
                        self.handle_single_item(
                            tch,
                            ns_scope,
                            class_chain,
                            in_class_is_struct,
                            current_access,
                            is_internal_linkage,
                            is_extern_c,
                            is_conditional,
                            true,
                        );
                    }
                }
                _ => {
                    self.handle_single_item(
                        ch,
                        ns_scope,
                        class_chain,
                        in_class_is_struct,
                        current_access,
                        is_internal_linkage,
                        is_extern_c,
                        is_conditional,
                        is_template,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_single_item(
        &mut self,
        ch: Node<'a>,
        ns_scope: &[String],
        class_chain: &[String],
        in_class_is_struct: Option<bool>,
        current_access: CppAccess,
        is_internal_linkage: bool,
        is_extern_c: bool,
        is_conditional: bool,
        is_template: bool,
    ) {
        let kind = ch.kind();
        match kind {
            "using_declaration" => {
                let raw = node_text(ch, self.source).trim();
                let body = raw
                    .strip_prefix("using")
                    .unwrap_or(raw)
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if let Some(target) = body.strip_prefix("namespace") {
                    self.items.push(CppTopLevelItem::UsingDirective(CppUsingDirectiveInfo {
                        enclosing_ns: ns_scope.to_vec(),
                        target_ns: target.trim().to_string(),
                        start_byte: ch.start_byte(),
                        is_conditional,
                    }));
                } else {
                    let (_, _, local_name) = parse_qualified_parts(body);
                    self.items.push(CppTopLevelItem::UsingDecl(CppUsingDeclInfo {
                        enclosing_ns: ns_scope.to_vec(),
                        target_qualified: body.to_string(),
                        local_name,
                        start_byte: ch.start_byte(),
                        is_conditional,
                    }));
                }
            }
            "namespace_alias_definition" => {
                if let Some(nn) = ch.child_by_field_name("name") {
                    let alias_name = node_text(nn, self.source).trim().to_string();
                    let raw = node_text(ch, self.source).trim();
                    let target_ns = raw
                        .split_once('=')
                        .map(|(_, r)| r.trim().trim_end_matches(';').trim().to_string())
                        .unwrap_or_default();
                    self.items.push(CppTopLevelItem::NsAlias(CppNsAliasInfo {
                        enclosing_ns: ns_scope.to_vec(),
                        alias_name,
                        target_ns,
                        start_byte: ch.start_byte(),
                        is_conditional,
                    }));
                }
            }
            "alias_declaration" => {
                if let Some(nn) = ch.child_by_field_name("name") {
                    let name = node_text(nn, self.source).trim().to_string();
                    let target_raw = ch
                        .child_by_field_name("type")
                        .map(|t| node_text(t, self.source).trim().to_string())
                        .unwrap_or_default();
                    let has_err = has_syntax_error_subtree_or_scope(ch);
                    let container = format_container(ns_scope, class_chain);
                    let qn = match &container {
                        Some(c) => format!("{c}.{name}"),
                        None => name.clone(),
                    };
                    let idx = self.items.len();
                    self.items.push(CppTopLevelItem::TypeAlias(CppTypeAliasInfo {
                        ns_scope: ns_scope.to_vec(),
                        owner_class_chain: class_chain.to_vec(),
                        name: name.clone(),
                        canonical_key: None,
                        target_raw,
                        is_template,
                        is_conditional,
                        has_parse_error: has_err,
                        start_byte: ch.start_byte(),
                        line: ch.start_position().row as u32 + 1,
                    }));
                    if !is_template && !has_err && !is_conditional {
                        let ast_v2_fp = self.compute_ast_v2(ch);
                        self.pending_syms.push(PendingCppSym {
                            container,
                            name,
                            qualified_name: qn,
                            kind: "type_alias".to_string(),
                            sig_str: String::new(),
                            start_line: ch.start_position().row as u32 + 1,
                            end_line: ch.end_position().row as u32 + 1,
                            identity_kind: NodeIdentityKind::Symbol,
                            has_parse_error: has_err,
                            is_conditional,
                            is_template,
                            ast_v2_fp,
                            item_idx: Some(idx),
                            is_class_item: false,
                            is_alias_item: true,
                        });
                    }
                }
            }
            "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier" => {
                self.extract_type_specifier(
                    ch,
                    ns_scope,
                    class_chain,
                    is_internal_linkage,
                    is_extern_c,
                    is_conditional,
                    is_template,
                );
            }
            "function_definition" => {
                self.extract_function_definition(
                    ch,
                    ns_scope,
                    class_chain,
                    in_class_is_struct,
                    current_access,
                    is_internal_linkage,
                    is_extern_c,
                    is_conditional,
                    is_template,
                );
            }
            "declaration" | "field_declaration" => {
                self.extract_declaration_or_field(
                    ch,
                    ns_scope,
                    class_chain,
                    in_class_is_struct,
                    current_access,
                    is_internal_linkage,
                    is_extern_c,
                    is_conditional,
                    is_template,
                );
            }
            "type_definition" => {
                // `typedef ... Alias;`
                if let Some(d) = ch.child_by_field_name("declarator") {
                    if d.kind() == "type_identifier" {
                        let name = node_text(d, self.source).trim().to_string();
                        let target_raw = ch
                            .child_by_field_name("type")
                            .map(|t| node_text(t, self.source).trim().to_string())
                            .unwrap_or_default();
                        let has_err = has_syntax_error_subtree_or_scope(ch);
                        let container = format_container(ns_scope, class_chain);
                        let qn = match &container {
                            Some(c) => format!("{c}.{name}"),
                            None => name.clone(),
                        };
                        let idx = self.items.len();
                        self.items.push(CppTopLevelItem::TypeAlias(CppTypeAliasInfo {
                            ns_scope: ns_scope.to_vec(),
                            owner_class_chain: class_chain.to_vec(),
                            name: name.clone(),
                            canonical_key: None,
                            target_raw,
                            is_template,
                            is_conditional,
                            has_parse_error: has_err,
                            start_byte: ch.start_byte(),
                            line: ch.start_position().row as u32 + 1,
                        }));
                        if !is_template && !has_err && !is_conditional {
                            let ast_v2_fp = self.compute_ast_v2(ch);
                            self.pending_syms.push(PendingCppSym {
                                container,
                                name,
                                qualified_name: qn,
                                kind: "type_alias".to_string(),
                                sig_str: String::new(),
                                start_line: ch.start_position().row as u32 + 1,
                                end_line: ch.end_position().row as u32 + 1,
                                identity_kind: NodeIdentityKind::Symbol,
                                has_parse_error: has_err,
                                is_conditional,
                                is_template,
                                ast_v2_fp,
                                item_idx: Some(idx),
                                is_class_item: false,
                                is_alias_item: true,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_type_specifier(
        &mut self,
        node: Node<'a>,
        ns_scope: &[String],
        class_chain: &[String],
        is_internal_linkage: bool,
        is_extern_c: bool,
        is_conditional: bool,
        is_template: bool,
    ) {
        let Some(name_n) = node.child_by_field_name("name") else {
            return;
        };
        let raw_name = node_text(name_n, self.source).trim();
        if raw_name.is_empty() || raw_name.contains('<') || raw_name.contains("::") {
            return;
        }
        let body_opt = node.child_by_field_name("body");
        if body_opt.is_none() {
            return;
        }
        let body = body_opt.unwrap();
        let is_struct = matches!(node.kind(), "struct_specifier" | "union_specifier");
        let is_union = node.kind() == "union_specifier";
        let sym_kind = match node.kind() {
            "class_specifier" => "class",
            "struct_specifier" => "struct",
            "union_specifier" => "union",
            "enum_specifier" => "enum",
            _ => return,
        };

        let mut bases = Vec::new();
        let mut has_unsupported_base = false;
        let mut ccur = node.walk();
        for ch in node.children(&mut ccur) {
            if ch.kind() == "base_class_clause" {
                let mut access = if is_struct {
                    CppAccess::Public
                } else {
                    CppAccess::Private
                };
                let mut is_virtual = false;
                let mut bcur = ch.walk();
                for bch in ch.children(&mut bcur) {
                    match bch.kind() {
                        "access_specifier" => {
                            let t = node_text(bch, self.source).trim();
                            access = if t == "public" {
                                CppAccess::Public
                            } else if t == "protected" {
                                CppAccess::Protected
                            } else {
                                CppAccess::Private
                            };
                        }
                        "virtual" => is_virtual = true,
                        "type_identifier" | "qualified_identifier" => {
                            let raw_b = node_text(bch, self.source).trim().to_string();
                            if raw_b.contains('<') {
                                has_unsupported_base = true;
                            } else {
                                bases.push(CppBaseSpec {
                                    raw_name: raw_b,
                                    access,
                                    is_virtual,
                                });
                            }
                            access = if is_struct {
                                CppAccess::Public
                            } else {
                                CppAccess::Private
                            };
                            is_virtual = false;
                        }
                        "template_type" | "dependent_type" => {
                            has_unsupported_base = true;
                        }
                        _ => {}
                    }
                }
            }
        }

        let mut data_member_names = BTreeSet::new();
        let mut nested_type_names = BTreeSet::new();
        let mut operator_names = BTreeSet::new();
        let mut has_friend_decl = false;
        let mut has_using_member_decl = false;

        fn collect_unscoped_enum_enumerators(
            enum_node: Node<'_>,
            source: &[u8],
            out: &mut BTreeSet<String>,
        ) {
            let mut cur = enum_node.walk();
            let is_scoped = enum_node
                .children(&mut cur)
                .any(|c| matches!(c.kind(), "class" | "struct"));
            if is_scoped {
                return;
            }
            if let Some(body) = enum_node.child_by_field_name("body") {
                let mut bcur = body.walk();
                for ch in body.named_children(&mut bcur) {
                    if ch.kind() == "enumerator" {
                        if let Some(nn) = ch.child_by_field_name("name") {
                            let name = node_text(nn, source).trim();
                            if !name.is_empty() {
                                out.insert(name.to_string());
                            }
                        }
                    }
                }
            }
        }

        if node.kind() != "enum_specifier" {
            let mut mcur = body.walk();
            for m in body.named_children(&mut mcur) {
                match m.kind() {
                    "friend_declaration" => has_friend_decl = true,
                    "using_declaration" => has_using_member_decl = true,
                    "enum_specifier" => {
                        if let Some(nn) = m.child_by_field_name("name") {
                            nested_type_names.insert(node_text(nn, self.source).trim().to_string());
                        }
                        collect_unscoped_enum_enumerators(m, self.source, &mut data_member_names);
                    }
                    "class_specifier" | "struct_specifier" | "union_specifier" => {
                        if let Some(nn) = m.child_by_field_name("name") {
                            nested_type_names.insert(node_text(nn, self.source).trim().to_string());
                        }
                    }
                    "alias_declaration" => {
                        if let Some(nn) = m.child_by_field_name("name") {
                            nested_type_names.insert(node_text(nn, self.source).trim().to_string());
                        }
                    }
                    "field_declaration" | "declaration" => {
                        let mut ccur = m.walk();
                        for ch in m.children(&mut ccur) {
                            match ch.kind() {
                                "enum_specifier" => {
                                    if let Some(nn) = ch.child_by_field_name("name") {
                                        nested_type_names
                                            .insert(node_text(nn, self.source).trim().to_string());
                                    }
                                    collect_unscoped_enum_enumerators(
                                        ch,
                                        self.source,
                                        &mut data_member_names,
                                    );
                                }
                                "class_specifier" | "struct_specifier" | "union_specifier" => {
                                    if let Some(nn) = ch.child_by_field_name("name") {
                                        nested_type_names
                                            .insert(node_text(nn, self.source).trim().to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                        let mut fcur = m.walk();
                        for d in m.children_by_field_name("declarator", &mut fcur) {
                            let actual_d = if d.kind() == "init_declarator" {
                                d.child_by_field_name("declarator").unwrap_or(d)
                            } else {
                                d
                            };
                            if find_func_declarator(actual_d).is_none()
                                || is_function_pointer_or_wrapped_declarator(actual_d)
                            {
                                if let Some(id_name) = extract_leaf_ident(actual_d, self.source) {
                                    data_member_names.insert(id_name);
                                }
                            } else if node_text(actual_d, self.source).contains("operator") {
                                operator_names
                                    .insert(node_text(actual_d, self.source).trim().to_string());
                            }
                        }
                    }
                    "template_declaration" => {
                        let mut tcur = m.walk();
                        for tch in m.named_children(&mut tcur) {
                            match tch.kind() {
                                "field_declaration" | "declaration" => {
                                    let mut fcur = tch.walk();
                                    for d in tch.children_by_field_name("declarator", &mut fcur) {
                                        let actual_d = if d.kind() == "init_declarator" {
                                            d.child_by_field_name("declarator").unwrap_or(d)
                                        } else {
                                            d
                                        };
                                        if find_func_declarator(actual_d).is_none()
                                            || is_function_pointer_or_wrapped_declarator(actual_d)
                                        {
                                            if let Some(id_name) =
                                                extract_leaf_ident(actual_d, self.source)
                                            {
                                                data_member_names.insert(id_name);
                                            }
                                        }
                                    }
                                }
                                "class_specifier"
                                | "struct_specifier"
                                | "union_specifier"
                                | "alias_declaration" => {
                                    if let Some(nn) = tch.child_by_field_name("name") {
                                        nested_type_names
                                            .insert(node_text(nn, self.source).trim().to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    "function_definition" => {
                        if let Some(d) = m.child_by_field_name("declarator") {
                            if node_text(d, self.source).contains("operator") {
                                operator_names.insert(node_text(d, self.source).trim().to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let has_err = has_syntax_error_subtree_or_scope(node);
        let container = format_container(ns_scope, class_chain);
        let qn = match &container {
            Some(c) => format!("{c}.{raw_name}"),
            None => raw_name.to_string(),
        };
        let placeholder_ck = SymbolKey {
            rel_path: self.rel_path.to_string(),
            container: container.clone(),
            name: raw_name.to_string(),
            kind: sym_kind.to_string(),
            sig_hash: None,
        }
        .to_canonical_string();

        let item_idx = self.items.len();
        self.items.push(CppTopLevelItem::Class(CppClassInfo {
            ns_scope: ns_scope.to_vec(),
            owner_class_chain: class_chain.to_vec(),
            name: raw_name.to_string(),
            container_str: container.clone(),
            canonical_key: placeholder_ck,
            is_struct,
            is_union,
            has_body: true,
            is_template,
            is_internal_linkage,
            is_conditional,
            has_parse_error: has_err,
            has_unsupported_base,
            has_friend_decl,
            has_using_member_decl,
            start_byte: node.start_byte(),
            line: node.start_position().row as u32 + 1,
            bases,
            data_member_names,
            nested_type_names,
            operator_names,
        }));

        if !is_template && !has_err && !is_conditional {
            let ast_v2_fp = self.compute_ast_v2(node);
            self.pending_syms.push(PendingCppSym {
                container,
                name: raw_name.to_string(),
                qualified_name: qn,
                kind: sym_kind.to_string(),
                sig_str: String::new(),
                start_line: node.start_position().row as u32 + 1,
                end_line: node.end_position().row as u32 + 1,
                identity_kind: NodeIdentityKind::Symbol,
                has_parse_error: has_err,
                is_conditional,
                is_template,
                ast_v2_fp,
                item_idx: Some(item_idx),
                is_class_item: true,
                is_alias_item: false,
            });
        }

        if node.kind() != "enum_specifier" {
            let mut next_class_chain = class_chain.to_vec();
            next_class_chain.push(raw_name.to_string());
            self.walk_scope(
                body,
                ns_scope,
                &next_class_chain,
                Some(is_struct),
                is_internal_linkage,
                is_extern_c,
                is_conditional,
                is_template,
                false,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_function_definition(
        &mut self,
        node: Node<'a>,
        ns_scope: &[String],
        class_chain: &[String],
        in_class_is_struct: Option<bool>,
        current_access: CppAccess,
        is_internal_linkage: bool,
        is_extern_c: bool,
        is_conditional: bool,
        is_template: bool,
    ) {
        let Some(declarator) = node.child_by_field_name("declarator") else {
            return;
        };
        let mut is_deleted_fn = false;
        let mut is_defaulted_fn = false;
        let mut fcur = node.walk();
        for fch in node.children(&mut fcur) {
            match fch.kind() {
                "delete_method_clause" => is_deleted_fn = true,
                "default_method_clause" => is_defaulted_fn = true,
                _ => {}
            }
        }
        let has_compound_body = node
            .child_by_field_name("body")
            .is_some_and(|b| b.kind() == "compound_statement");
        let (leaf_opt, sig, is_static, is_inline, extra_flag) =
            extract_func_sig_and_name(node, declarator, self.source);
        let Some(leaf) = leaf_opt else {
            return;
        };
        let raw_leaf = node_text(leaf, self.source).trim();
        if raw_leaf.is_empty() {
            return;
        }
        let is_operator = leaf.kind() == "operator_name" || raw_leaf.starts_with("operator");
        let (_, qual_segs, base_name) = parse_qualified_parts(raw_leaf);
        let is_destructor = leaf.kind() == "destructor_name" || base_name.starts_with('~');
        let is_out_of_class = !qual_segs.is_empty() && in_class_is_struct.is_none();

        let (eff_ns, eff_class_chain, is_method, sym_kind) = if is_out_of_class {
            let mut full_ns = ns_scope.to_vec();
            if let Some(cls_name) = qual_segs.last() {
                if qual_segs.len() > 1 {
                    full_ns.extend(qual_segs[..qual_segs.len() - 1].iter().cloned());
                }
                let ctor = base_name == *cls_name;
                let k = if ctor {
                    "constructor"
                } else if is_destructor {
                    "destructor"
                } else {
                    "method"
                };
                (full_ns, vec![cls_name.clone()], true, k)
            } else {
                (full_ns, Vec::new(), false, "function")
            }
        } else if let Some(cls) = class_chain.last() {
            let ctor = base_name == *cls;
            let k = if ctor {
                "constructor"
            } else if is_destructor {
                "destructor"
            } else {
                "method"
            };
            (ns_scope.to_vec(), class_chain.to_vec(), true, k)
        } else {
            (ns_scope.to_vec(), Vec::new(), false, "function")
        };

        let is_internal = is_internal_linkage || (is_static && !is_method);
        let has_err = has_syntax_error_subtree_or_scope(node);
        let is_const_method = matches!(
            sig,
            CppSigStatus::Supported {
                is_const_method: true,
                ..
            }
        );

        if is_deleted_fn || is_defaulted_fn || !has_compound_body {
            self.items.push(CppTopLevelItem::FuncDecl(CppFuncDeclInfo {
                ns_scope: eff_ns,
                owner_class_chain: eff_class_chain,
                is_method,
                name: base_name,
                sig,
                access: current_access,
                is_static,
                is_inline,
                is_internal_linkage: is_internal,
                is_extern_c,
                is_virtual: extra_flag,
                is_override: false,
                is_final: false,
                is_pure_virtual: false,
                is_deleted: is_deleted_fn,
                is_defaulted: is_defaulted_fn,
                is_template,
                is_conditional,
                has_unsupported_attr: false,
                is_operator_or_special: is_operator,
                has_parse_error: has_err,
                start_byte: node.start_byte(),
                line: node.start_position().row as u32 + 1,
            }));
            return;
        }

        let container = format_container(&eff_ns, &eff_class_chain);
        let key_triple = (container.clone(), base_name.clone(), sym_kind.to_string());
        let seen_cnt = self.dup_func_keys.entry(key_triple).or_insert(0);
        *seen_cnt += 1;
        let is_dup = *seen_cnt > 1;

        let item_idx = self.items.len();
        self.items.push(CppTopLevelItem::FuncDef(CppFuncDefInfo {
            ns_scope: eff_ns.clone(),
            owner_class_chain: eff_class_chain.clone(),
            name: base_name.clone(),
            canonical_key: None,
            is_method,
            is_out_of_class_def: is_out_of_class,
            is_static,
            is_inline: is_inline || (is_method && in_class_is_struct.is_some()),
            is_extern_c,
            is_virtual: extra_flag,
            is_override: false,
            is_final: false,
            is_template,
            is_internal_linkage: is_internal,
            is_operator_or_special: is_operator || is_destructor || sym_kind == "constructor",
            has_unsupported_attr: extra_flag,
            access: current_access,
            sig: sig.clone(),
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            line: node.start_position().row as u32 + 1,
            is_conditional,
            has_parse_error: has_err,
            is_duplicate_in_file: is_dup,
        }));

        let can_mint = !is_operator
            && !is_template
            && base_name
                .chars()
                .all(|c| !c.is_whitespace() && c != '#' && c != '.');

        let mut minted_ck = None;
        if can_mint {
            let qn = match &container {
                Some(c) => format!("{c}.{base_name}"),
                None => base_name.clone(),
            };
            let ast_v2_fp = self.compute_ast_v2(node);
            let tentative_ck = SymbolKey {
                rel_path: self.rel_path.to_string(),
                container: container.clone(),
                name: base_name.clone(),
                kind: sym_kind.to_string(),
                sig_hash: None,
            }
            .to_canonical_string();
            minted_ck = Some(tentative_ck);
            let minted_sym_idx = Some(self.pending_syms.len());
            self.pending_syms.push(PendingCppSym {
                container,
                name: base_name,
                qualified_name: qn,
                kind: sym_kind.to_string(),
                sig_str: format_sig_str(&sig),
                start_line: node.start_position().row as u32 + 1,
                end_line: node.end_position().row as u32 + 1,
                identity_kind: NodeIdentityKind::Symbol,
                has_parse_error: has_err,
                is_conditional,
                is_template,
                ast_v2_fp,
                item_idx: Some(item_idx),
                is_class_item: false,
                is_alias_item: false,
            });
            let _ = minted_sym_idx;
        }

        if let Some(body) = node.child_by_field_name("body") {
            let enclosing_sym_idx = minted_ck.as_ref().map(|_| self.pending_syms.len() - 1);
            let mut params_scope = LocalScope {
                vars: BTreeMap::new(),
                non_func_shadow: BTreeSet::new(),
                params: BTreeSet::new(),
            };
            if let Some(fdecl) = find_func_declarator(declarator) {
                if let Some(pl) = fdecl.child_by_field_name("parameters") {
                    collect_param_locals(pl, self.source, &mut params_scope);
                }
            }
            let mut scopes = vec![params_scope];
            let mut enclosing_calls = Vec::new();
            self.collect_calls_in_block(
                body,
                &mut scopes,
                &mut enclosing_calls,
                minted_ck.as_deref(),
                enclosing_sym_idx,
                &eff_ns,
                &eff_class_chain,
                is_const_method,
                is_static,
                is_internal,
                has_err,
                is_conditional,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_declaration_or_field(
        &mut self,
        node: Node<'a>,
        ns_scope: &[String],
        class_chain: &[String],
        in_class_is_struct: Option<bool>,
        current_access: CppAccess,
        is_internal_linkage: bool,
        is_extern_c: bool,
        is_conditional: bool,
        is_template: bool,
    ) {
        // Check `= default` / `= delete` / `= 0`
        let raw_decl = node_text(node, self.source);
        let is_defaulted = raw_decl.contains("= default");
        let is_deleted = raw_decl.contains("= delete");
        let mut is_pure_virtual = false;
        let mut c_cur = node.walk();
        for ch in node.children(&mut c_cur) {
            match ch.kind() {
                "pure_virtual_clause" => is_pure_virtual = true,
                "struct_specifier" | "class_specifier" | "union_specifier" | "enum_specifier"
                    if ch.child_by_field_name("body").is_some() =>
                {
                    self.extract_type_specifier(
                        ch,
                        ns_scope,
                        class_chain,
                        is_internal_linkage,
                        is_extern_c,
                        is_conditional,
                        is_template,
                    );
                }
                _ => {}
            }
        }

        let mut dcur = node.walk();
        let declarators: Vec<Node<'a>> = node.children_by_field_name("declarator", &mut dcur).collect();
        if declarators.is_empty() {
            // Forward-declared class/struct/union (`class Foo;` / `struct Foo;`) without body
            let mut fcur = node.walk();
            for ch in node.children(&mut fcur) {
                if matches!(
                    ch.kind(),
                    "struct_specifier" | "class_specifier" | "union_specifier"
                ) && ch.child_by_field_name("body").is_none()
                {
                    if let Some(name_n) = ch.child_by_field_name("name") {
                        let raw_name = node_text(name_n, self.source).trim();
                        if !raw_name.is_empty() && !raw_name.contains('<') && !raw_name.contains("::") {
                            let container = format_container(ns_scope, class_chain);
                            let qn = match &container {
                                Some(c) => format!("{c}.{raw_name}"),
                                None => raw_name.to_string(),
                            };
                            let sym_kind = if ch.kind() == "class_specifier" {
                                "class"
                            } else if ch.kind() == "union_specifier" {
                                "union"
                            } else {
                                "struct"
                            };
                            let ck = SymbolKey {
                                rel_path: self.rel_path.to_string(),
                                container: container.clone(),
                                name: raw_name.to_string(),
                                kind: sym_kind.to_string(),
                                sig_hash: None,
                            }
                            .to_canonical_string();
                            let _ = qn;
                            self.items.push(CppTopLevelItem::Class(CppClassInfo {
                                ns_scope: ns_scope.to_vec(),
                                owner_class_chain: class_chain.to_vec(),
                                name: raw_name.to_string(),
                                container_str: container,
                                canonical_key: ck,
                                is_struct: sym_kind != "class",
                                is_union: sym_kind == "union",
                                has_body: false,
                                is_template,
                                is_internal_linkage,
                                is_conditional,
                                has_parse_error: has_syntax_error_subtree_or_scope(ch),
                                has_unsupported_base: false,
                                has_friend_decl: false,
                                has_using_member_decl: false,
                                start_byte: node.start_byte(),
                                line: node.start_position().row as u32 + 1,
                                bases: Vec::new(),
                                data_member_names: BTreeSet::new(),
                                nested_type_names: BTreeSet::new(),
                                operator_names: BTreeSet::new(),
                            }));
                        }
                    }
                }
            }
            return;
        }

        for declarator in declarators {
            let actual_decl = if declarator.kind() == "init_declarator" {
                declarator.child_by_field_name("declarator").unwrap_or(declarator)
            } else {
                declarator
            };

            if find_func_declarator(actual_decl).is_some()
                && !is_function_pointer_or_wrapped_declarator(actual_decl)
            {
                let (leaf_opt, sig, is_static, is_inline, extra_flag) =
                    extract_func_sig_and_name(node, actual_decl, self.source);
                let Some(leaf) = leaf_opt else {
                    continue;
                };
                let raw_leaf = node_text(leaf, self.source).trim();
                if raw_leaf.is_empty() {
                    continue;
                }
                let is_operator = leaf.kind() == "operator_name" || raw_leaf.starts_with("operator");
                let (_, qual_segs, base_name) = parse_qualified_parts(raw_leaf);
                let is_destructor = leaf.kind() == "destructor_name" || base_name.starts_with('~');
                let is_method = in_class_is_struct.is_some() || !qual_segs.is_empty();
                let is_internal = is_internal_linkage || (is_static && !is_method);
                let has_err = has_syntax_error_subtree_or_scope(node);

                self.items.push(CppTopLevelItem::FuncDecl(CppFuncDeclInfo {
                    ns_scope: ns_scope.to_vec(),
                    owner_class_chain: class_chain.to_vec(),
                    name: base_name,
                    is_method,
                    is_static,
                    is_inline,
                    is_extern_c,
                    is_virtual: extra_flag || is_pure_virtual,
                    is_override: false,
                    is_final: false,
                    is_pure_virtual,
                    is_defaulted,
                    is_deleted,
                    is_template,
                    is_internal_linkage: is_internal,
                    is_operator_or_special: is_operator || is_destructor,
                    has_unsupported_attr: extra_flag,
                    access: current_access,
                    sig,
                    start_byte: node.start_byte(),
                    line: node.start_position().row as u32 + 1,
                    is_conditional,
                    has_parse_error: has_err,
                }));
            } else if in_class_is_struct.is_none() {
                if let Some(id_name) = extract_leaf_ident(actual_decl, self.source) {
                    let var_ty = if is_function_pointer_or_wrapped_declarator(actual_decl)
                        || find_func_declarator(actual_decl).is_some()
                    {
                        CppType::Unsupported
                    } else {
                        extract_var_type(node, actual_decl, self.source)
                    };
                    self.items.push(CppTopLevelItem::NonFuncDecl(CppNonFuncDeclInfo {
                        ns_scope: ns_scope.to_vec(),
                        name: id_name,
                        var_type: var_ty,
                        start_byte: node.start_byte(),
                        is_conditional,
                    }));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_calls_in_block(
        &mut self,
        node: Node<'_>,
        scopes: &mut Vec<LocalScope>,
        enclosing_calls: &mut Vec<String>,
        enclosing_ck: Option<&str>,
        enclosing_sym_idx: Option<usize>,
        enclosing_ns: &[String],
        enclosing_class_chain: &[String],
        enclosing_is_const_method: bool,
        enclosing_is_static_method: bool,
        enclosing_is_internal_linkage: bool,
        enclosing_has_parse_error: bool,
        enclosing_is_conditional: bool,
    ) {
        let kind = node.kind();
        if kind == "compound_statement" {
            scopes.push(LocalScope {
                vars: BTreeMap::new(),
                non_func_shadow: BTreeSet::new(),
                params: BTreeSet::new(),
            });
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                self.collect_calls_in_block(
                    ch,
                    scopes,
                    enclosing_calls,
                    enclosing_ck,
                    enclosing_sym_idx,
                    enclosing_ns,
                    enclosing_class_chain,
                    enclosing_is_const_method,
                    enclosing_is_static_method,
                    enclosing_is_internal_linkage,
                    enclosing_has_parse_error,
                    enclosing_is_conditional,
                );
            }
            scopes.pop();
            return;
        }

        // CPP-R01-C: body-local preprocessor directives propagate TU-wide
        match kind {
            "preproc_def" | "preproc_function_def" => {
                self.has_unsupported_preproc = true;
                if let Some(nn) = node.child_by_field_name("name") {
                    let m = node_text(nn, self.source).trim().to_string();
                    if !m.is_empty() {
                        self.defined_macros.insert(m);
                    }
                }
                self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                    start_byte: node.start_byte(),
                    kind: kind.to_string(),
                });
                return;
            }
            "preproc_call" => {
                self.has_unsupported_preproc = true;
                let dir = node
                    .child_by_field_name("directive")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                let arg = node
                    .child_by_field_name("argument")
                    .map(|n| node_text(n, self.source))
                    .unwrap_or("");
                if dir.trim() == "#undef" {
                    let m = arg.trim().to_string();
                    if !m.is_empty() {
                        self.undefd_macros.insert(m);
                    }
                }
                self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                    start_byte: node.start_byte(),
                    kind: kind.to_string(),
                });
                return;
            }
            "preproc_include" => {
                self.has_unsupported_preproc = true;
                self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                    start_byte: node.start_byte(),
                    kind: kind.to_string(),
                });
                return;
            }
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef"
            | "preproc_else" => {
                self.has_unsupported_preproc = true;
                collect_conditional_idents_in_subtree(node, self.source, &mut self.conditional_idents);
                self.items.push(CppTopLevelItem::UnsupportedPreprocOrStmt {
                    start_byte: node.start_byte(),
                    kind: kind.to_string(),
                });
            }
            "using_directive" => {
                self.has_unsupported_preproc = true;
                return;
            }
            "using_declaration" | "namespace_alias_definition" | "type_definition"
            | "alias_declaration" => {
                if let Some(id_n) = node
                    .child_by_field_name("name")
                    .or_else(|| node.child_by_field_name("declarator"))
                {
                    if let Some(id) = extract_leaf_ident(id_n, self.source) {
                        if let Some(top) = scopes.last_mut() {
                            top.non_func_shadow.insert(id);
                        }
                    }
                }
                return;
            }
            _ => {}
        }

        // CPP-R02-A: process ALL declarators in source order with point-of-declaration semantics
        if kind == "declaration" {
            let mut dcur = node.walk();
            let decls: Vec<Node<'_>> = node.children_by_field_name("declarator", &mut dcur).collect();
            if !decls.is_empty() {
                for d in decls {
                    let (actual_d, init_val) = if d.kind() == "init_declarator" {
                        (
                            d.child_by_field_name("declarator").unwrap_or(d),
                            d.child_by_field_name("value"),
                        )
                    } else {
                        (d, None)
                    };
                    if let Some(id_name) = extract_leaf_ident(actual_d, self.source) {
                        let var_ty = if is_function_pointer_or_wrapped_declarator(actual_d)
                            || find_func_declarator(actual_d).is_some()
                        {
                            CppType::Unsupported
                        } else {
                            extract_var_type(node, actual_d, self.source)
                        };
                        if let Some(top) = scopes.last_mut() {
                            top.vars.insert(id_name.clone(), var_ty);
                            top.non_func_shadow.insert(id_name);
                        }
                    }
                    if let Some(val_n) = init_val {
                        self.collect_calls_in_block(
                            val_n,
                            scopes,
                            enclosing_calls,
                            enclosing_ck,
                            enclosing_sym_idx,
                            enclosing_ns,
                            enclosing_class_chain,
                            enclosing_is_const_method,
                            enclosing_is_static_method,
                            enclosing_is_internal_linkage,
                            enclosing_has_parse_error,
                            enclosing_is_conditional,
                        );
                    }
                }
                return;
            }
        }

        if kind == "call_expression" {
            let pushed_callee = self.record_call_site(
                node,
                scopes,
                enclosing_calls,
                enclosing_ck,
                enclosing_sym_idx,
                enclosing_ns,
                enclosing_class_chain,
                enclosing_is_const_method,
                enclosing_is_static_method,
                enclosing_is_internal_linkage,
                enclosing_has_parse_error,
                enclosing_is_conditional,
            );
            if let Some(fn_node) = node.child_by_field_name("function") {
                if fn_node.kind() != "identifier" {
                    self.collect_calls_in_block(
                        fn_node,
                        scopes,
                        enclosing_calls,
                        enclosing_ck,
                        enclosing_sym_idx,
                        enclosing_ns,
                        enclosing_class_chain,
                        enclosing_is_const_method,
                        enclosing_is_static_method,
                        enclosing_is_internal_linkage,
                        enclosing_has_parse_error,
                        enclosing_is_conditional,
                    );
                }
            }
            if let Some(arg_list) = node.child_by_field_name("arguments") {
                if let Some(ref c) = pushed_callee {
                    enclosing_calls.push(c.clone());
                }
                self.collect_calls_in_block(
                    arg_list,
                    scopes,
                    enclosing_calls,
                    enclosing_ck,
                    enclosing_sym_idx,
                    enclosing_ns,
                    enclosing_class_chain,
                    enclosing_is_const_method,
                    enclosing_is_static_method,
                    enclosing_is_internal_linkage,
                    enclosing_has_parse_error,
                    enclosing_is_conditional,
                );
                if pushed_callee.is_some() {
                    enclosing_calls.pop();
                }
            }
            return;
        }

        let is_cond = enclosing_is_conditional
            || matches!(
                kind,
                "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
            );
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            self.collect_calls_in_block(
                ch,
                scopes,
                enclosing_calls,
                enclosing_ck,
                enclosing_sym_idx,
                enclosing_ns,
                enclosing_class_chain,
                enclosing_is_const_method,
                enclosing_is_static_method,
                enclosing_is_internal_linkage,
                enclosing_has_parse_error,
                is_cond,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_call_site(
        &mut self,
        call_node: Node<'_>,
        scopes: &mut [LocalScope],
        enclosing_calls: &[String],
        enclosing_ck: Option<&str>,
        enclosing_sym_idx: Option<usize>,
        enclosing_ns: &[String],
        enclosing_class_chain: &[String],
        enclosing_is_const_method: bool,
        enclosing_is_static_method: bool,
        enclosing_is_internal_linkage: bool,
        enclosing_has_parse_error: bool,
        enclosing_is_conditional: bool,
    ) -> Option<String> {
        let func_node = call_node.child_by_field_name("function")?;
        let raw_callee = node_text(func_node, self.source).trim().to_string();
        let (call_kind, is_global, scope_segments, callee_name) = match func_node.kind() {
            "identifier" => (
                CppCallKind::UnqualifiedIdent,
                false,
                Vec::new(),
                Some(raw_callee.clone()),
            ),
            "qualified_identifier" => {
                let (glob, segs, name) = parse_qualified_parts(&raw_callee);
                if name.is_empty() || raw_callee.contains('<') {
                    (CppCallKind::UnsupportedCallee, glob, segs, None)
                } else {
                    (CppCallKind::QualifiedIdent, glob, segs, Some(name))
                }
            }
            "field_expression" => {
                let arg_txt = func_node
                    .child_by_field_name("argument")
                    .map(|n| node_text(n, self.source).trim())
                    .unwrap_or("");
                let op_txt = func_node
                    .child_by_field_name("operator")
                    .map(|n| node_text(n, self.source).trim())
                    .unwrap_or("");
                let field_txt = func_node
                    .child_by_field_name("field")
                    .map(|n| node_text(n, self.source).trim().to_string())
                    .unwrap_or_default();
                if arg_txt == "this" && op_txt == "->" && !field_txt.is_empty() && !field_txt.contains('<') {
                    (CppCallKind::ThisArrowMember, false, Vec::new(), Some(field_txt))
                } else {
                    (CppCallKind::FieldMember, false, Vec::new(), if field_txt.is_empty() { None } else { Some(field_txt) })
                }
            }
            _ => (CppCallKind::UnsupportedCallee, false, Vec::new(), None),
        };

        let mut shadowed_by_local = false;
        let mut shadowed_by_param = false;
        let mut shadowed_as_non_func_local = false;
        if call_kind == CppCallKind::UnqualifiedIdent {
            if let Some(ref cname) = callee_name {
                for sc in scopes.iter().rev() {
                    if sc.params.contains(cname) {
                        shadowed_by_param = true;
                        shadowed_by_local = true;
                        break;
                    }
                    if sc.non_func_shadow.contains(cname) {
                        shadowed_by_local = true;
                        shadowed_as_non_func_local = true;
                        break;
                    }
                }
            }
        }

        let mut args = Vec::new();
        if let Some(arg_list) = call_node.child_by_field_name("arguments") {
            let mut acur = arg_list.walk();
            for ach in arg_list.named_children(&mut acur) {
                if ach.kind() == "comment" {
                    continue;
                }
                if let Some(lit_ty) = parse_cpp_literal_arg(ach, self.source) {
                    args.push(CppCallArg::ScalarLiteral(lit_ty));
                } else if ach.kind() == "identifier" {
                    let id_name = node_text(ach, self.source).trim().to_string();
                    let found_ty = scopes
                        .iter()
                        .rev()
                        .find_map(|sc| sc.vars.get(&id_name).cloned());
                    match found_ty {
                        Some(ty @ CppType::Scalar { .. }) => args.push(CppCallArg::ScalarIdent {
                            name: id_name,
                            ty,
                        }),
                        Some(ty) => args.push(CppCallArg::NonScalarIdent { name: id_name, ty }),
                        None => args.push(CppCallArg::NonScalarIdent {
                            name: id_name,
                            ty: CppType::Unsupported,
                        }),
                    }
                } else {
                    args.push(CppCallArg::Unsupported);
                }
            }
        }

        let ret_outer = callee_name.clone();
        self.call_enclosing_sym_idx.push(enclosing_sym_idx);
        self.calls.push(CppCallSite {
            enclosing_func_ck: enclosing_ck.map(ToString::to_string),
            enclosing_ns: enclosing_ns.to_vec(),
            enclosing_class_chain: enclosing_class_chain.to_vec(),
            enclosing_is_const_method,
            enclosing_is_static_method,
            enclosing_is_internal_linkage,
            enclosing_has_parse_error,
            enclosing_is_conditional,
            kind: call_kind,
            raw_callee,
            scope_segments,
            is_global_qualified: is_global,
            callee_name,
            args,
            enclosing_call_targets: enclosing_calls.to_vec(),
            line: call_node.start_position().row as u32 + 1,
            start_byte: call_node.start_byte(),
            shadowed_by_local,
            shadowed_by_param,
            shadowed_as_non_func_local,
            in_conditional: enclosing_is_conditional,
            has_parse_error: has_syntax_error_subtree_or_scope(call_node),
        });
        ret_outer
    }
}

fn extract_leaf_ident(mut node: Node<'_>, source: &[u8]) -> Option<String> {
    loop {
        match node.kind() {
            "identifier" | "field_identifier" => {
                let s = node_text(node, source).trim();
                return if s.is_empty() { None } else { Some(s.to_string()) };
            }
            "pointer_declarator" | "reference_declarator" | "parenthesized_declarator"
            | "array_declarator" | "function_declarator" | "init_declarator"
            | "attributed_declarator" => {
                node = node.child_by_field_name("declarator").or_else(|| {
                    let mut c = node.walk();
                    let next_n = node.named_children(&mut c).next();
                    next_n
                })?;
            }
            _ => return None,
        }
    }
}

fn extract_var_type(decl_node: Node<'_>, declarator: Node<'_>, source: &[u8]) -> CppType {
    let mut spec_nodes = Vec::new();
    let mut cur = decl_node.walk();
    for ch in decl_node.children(&mut cur) {
        if matches!(
            ch.kind(),
            "primitive_type"
                | "sized_type_specifier"
                | "type_qualifier"
                | "type_identifier"
                | "qualified_identifier"
                | "struct_specifier"
                | "class_specifier"
                | "union_specifier"
                | "enum_specifier"
        ) {
            spec_nodes.push(ch);
        }
    }
    let base_ty = parse_cpp_type_from_specifiers(&spec_nodes, source);
    let (ty, _) = unwrap_declarator_type(base_ty, declarator, source);
    ty
}

fn collect_param_locals(param_list: Node<'_>, source: &[u8], scope: &mut LocalScope) {
    let mut cur = param_list.walk();
    for ch in param_list.named_children(&mut cur) {
        if matches!(ch.kind(), "parameter_declaration" | "optional_parameter_declaration") {
            if let Some(d) = ch.child_by_field_name("declarator") {
                if let Some(name) = extract_leaf_ident(d, source) {
                    let ty = extract_var_type(ch, d, source);
                    scope.vars.insert(name.clone(), ty);
                    scope.params.insert(name);
                }
            }
        }
    }
}

pub fn extract_cpp_file(rel_path: &str, source_bytes: &[u8]) -> CppFileExtraction {
    extract_cpp_file_with_parser(None, rel_path, source_bytes)
}

pub fn extract_cpp_file_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> CppFileExtraction {
    extract_cpp_file_with_syntax(parser_opt, rel_path, source_bytes, None, |_, _| Ok(()))
        .unwrap_or_else(|never| unreachable!("ordinary Cpp extraction has no governor: {never}"))
}

pub(crate) fn extract_cpp_file_with_syntax(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
    mut scratch: Option<&mut RustBatchScratch>,
    admit_syntax: impl FnOnce(&mut RustBatchScratch, &Tree) -> Result<(), ResourceBudgetError>,
) -> Result<CppFileExtraction, ResourceBudgetError> {
    let norm_rel = normalize_cc_rel_path(rel_path);
    let module_name = cpp_module_name_from_path(&norm_rel);
    let is_header = is_cpp_header_path(&norm_rel);
    let content_blake3 = hex::encode(blake3::hash(source_bytes).as_bytes());
    let is_admitted = is_cpp_source_admitted(&norm_rel, source_bytes);

    if !is_admitted {
        let mut ext = CppFileExtraction {
            rel_path: norm_rel,
            module_name,
            admission_rule_ver: CPP_ADMISSION_RULE_VER,
            is_admitted: false,
            is_header,
            content_blake3: content_blake3.clone(),
            body_fp: content_blake3,
            provider_fp: String::new(),
            resolution_fp: String::new(),
            parse_status: CppParseStatus::Unavailable,
            parse_error_count: 0,
            has_parse_errors: false,
            canonical_guard_macro: None,
            has_pragma_once: false,
            has_unsupported_preproc: false,
            defined_macros: BTreeSet::new(),
            undefd_macros: BTreeSet::new(),
            referenced_idents: BTreeSet::new(),
            conditional_idents: BTreeSet::new(),
            includes: Vec::new(),
            items: Vec::new(),
            calls: Vec::new(),
            symbols: Vec::new(),
        };
        recompute_cpp_fps(&mut ext);
        return Ok(ext);
    }

    let Some(tree) = parse_cpp_tree(parser_opt, source_bytes) else {
        let mut ext = CppFileExtraction {
            rel_path: norm_rel,
            module_name,
            admission_rule_ver: CPP_ADMISSION_RULE_VER,
            is_admitted: true,
            is_header,
            content_blake3: content_blake3.clone(),
            body_fp: content_blake3,
            provider_fp: String::new(),
            resolution_fp: String::new(),
            parse_status: CppParseStatus::Error,
            parse_error_count: 1,
            has_parse_errors: true,
            canonical_guard_macro: None,
            has_pragma_once: false,
            has_unsupported_preproc: false,
            defined_macros: BTreeSet::new(),
            undefd_macros: BTreeSet::new(),
            referenced_idents: BTreeSet::new(),
            conditional_idents: BTreeSet::new(),
            includes: Vec::new(),
            items: Vec::new(),
            calls: Vec::new(),
            symbols: Vec::new(),
        };
        recompute_cpp_fps(&mut ext);
        return Ok(ext);
    };

    if let Some(scratch) = scratch.as_deref_mut() {
        admit_syntax(scratch, &tree)?;
    }
    let root = tree.root_node();
    let parse_error_count = count_syntax_errors(root);
    let has_parse_errors = parse_error_count > 0 || root.has_error();
    let parse_status = if !has_parse_errors {
        CppParseStatus::Ok
    } else if root.named_child_count() > 0 {
        CppParseStatus::PartialError
    } else {
        CppParseStatus::Error
    };

    let canonical_guard_macro = if is_header {
        detect_canonical_include_guard(root, source_bytes)
    } else {
        None
    };

    let mut has_pragma_once = false;
    let mut top_cur = root.walk();
    for ch in root.children(&mut top_cur) {
        if ch.kind() == "preproc_call" {
            let dir = ch
                .child_by_field_name("directive")
                .map(|n| node_text(n, source_bytes))
                .unwrap_or("");
            let arg = ch
                .child_by_field_name("argument")
                .map(|n| node_text(n, source_bytes))
                .unwrap_or("");
            if is_pragma_once(dir, arg) {
                has_pragma_once = true;
            }
        }
    }

    let referenced_idents =
        collect_referenced_idents(root, source_bytes, canonical_guard_macro.as_deref());

    let (include_sites, call_sites) = if scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts()) {
        const CENSUS: &str = "cpp-extraction-census";
        (
            count_extraction_sites(root, |kind| kind == "preproc_include", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "call_expression", CENSUS)?,
        )
    } else {
        (0, 0)
    };

    let mut ctx = ExtractCtx {
        rel_path: &norm_rel,
        source: source_bytes,
        is_header,
        parse_cursor: root.walk(),
        ast_buf: reserve_extraction_rows(
            scratch.as_deref_mut(), crate::ast_v2::BOUNDED_HASH_BUF_CAP, "cpp-extraction-hash",
        )?,
        anon_counter: 0,
        has_unsupported_preproc: false,
        defined_macros: BTreeSet::new(),
        undefd_macros: BTreeSet::new(),
        conditional_idents: BTreeSet::new(),
        includes: reserve_extraction_rows(scratch.as_deref_mut(), include_sites, "cpp-extraction-includes")?,
        items: Vec::new(),
        calls: reserve_extraction_rows(scratch.as_deref_mut(), call_sites, "cpp-extraction-calls")?,
        call_enclosing_sym_idx: reserve_extraction_rows(scratch.as_deref_mut(), call_sites, "cpp-extraction-call-owners")?,
        pending_syms: Vec::new(),
        dup_func_keys: BTreeMap::new(),
    };

    if canonical_guard_macro.is_some() {
        let mut rcur = root.walk();
        for ch in root.children(&mut rcur) {
            if ch.kind() == "preproc_ifdef" {
                ctx.walk_scope(ch, &[], &[], None, false, false, false, false, true);
                break;
            }
        }
    } else {
        ctx.walk_scope(root, &[], &[], None, false, false, false, false, false);
    }

    // Disambiguate overloads/duplicates via ast_v2::assign_sig_hashes
    let mut sig_cands = reserve_extraction_rows(
        scratch.as_deref_mut(), ctx.pending_syms.len(), "cpp-extraction-signatures",
    )?;
    sig_cands.extend(ctx.pending_syms.iter().map(|s| SigCandidate {
        group_key: (s.container.clone(), s.name.clone(), s.kind.clone()),
        always_hash: false,
        full_sig: s.sig_str.clone(),
    }));
    let assigned = assign_sig_hashes_admitted(&sig_cands, scratch.as_deref_mut())?;

    let mut symbols = reserve_extraction_rows(
        scratch.as_deref_mut(), ctx.pending_syms.len(), "cpp-extraction-symbols",
    )?;
    for (ps, (sig_hash_opt, is_ordinal)) in ctx.pending_syms.into_iter().zip(assigned) {
        let eff_stability = if ps.is_conditional || ps.has_parse_error || ps.is_template || is_ordinal {
            IrIdentityStability::SnapshotOrdinalOnly
        } else {
            IrIdentityStability::DurableCanonical
        };
        let key = SymbolKey {
            rel_path: norm_rel.clone(),
            container: ps.container.clone(),
            name: ps.name.clone(),
            kind: ps.kind.clone(),
            sig_hash: sig_hash_opt,
        };
        let ck_str = key.to_canonical_string();
        if let Some(idx) = ps.item_idx {
            match &mut ctx.items[idx] {
                CppTopLevelItem::FuncDef(fd) => fd.canonical_key = Some(ck_str.clone()),
                CppTopLevelItem::Class(ci) if ps.is_class_item => ci.canonical_key = ck_str.clone(),
                CppTopLevelItem::TypeAlias(ta) if ps.is_alias_item => ta.canonical_key = Some(ck_str.clone()),
                _ => {}
            }
        }
        symbols.push(CppSymbol {
            key,
            name: ps.name,
            container: ps.container,
            qualified_name: ps.qualified_name,
            kind: ps.kind,
            start_line: ps.start_line,
            end_line: ps.end_line,
            identity_kind: ps.identity_kind,
            identity_stability: eff_stability,
            has_parse_error: ps.has_parse_error,
            fingerprint: ps.ast_v2_fp,
        });
    }

    for (c, sym_idx_opt) in ctx.calls.iter_mut().zip(ctx.call_enclosing_sym_idx) {
        if let Some(sym_idx) = sym_idx_opt {
            if let Some(sym) = symbols.get(sym_idx) {
                c.enclosing_func_ck = Some(sym.key.to_canonical_string());
            }
        }
    }

    let mut ext = CppFileExtraction {
        rel_path: norm_rel.clone(),
        module_name,
        admission_rule_ver: CPP_ADMISSION_RULE_VER,
        is_admitted: true,
        is_header,
        content_blake3: content_blake3.clone(),
        body_fp: content_blake3,
        provider_fp: String::new(),
        resolution_fp: String::new(),
        parse_status,
        parse_error_count,
        has_parse_errors,
        canonical_guard_macro,
        has_pragma_once,
        has_unsupported_preproc: ctx.has_unsupported_preproc,
        defined_macros: ctx.defined_macros,
        undefd_macros: ctx.undefd_macros,
        referenced_idents,
        conditional_idents: ctx.conditional_idents,
        includes: ctx.includes,
        items: ctx.items,
        calls: ctx.calls,
        symbols,
    };
    recompute_cpp_fps(&mut ext);
    Ok(ext)
}

pub fn recompute_cpp_provider_fp(ext: &CppFileExtraction) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cpp-prov-fp-v3\0");
    h.update(&ext.admission_rule_ver.to_le_bytes());
    h.update(&[u8::from(ext.is_admitted), u8::from(ext.is_header)]);
    h.update(ext.rel_path.as_bytes());
    h.update(&[0]);
    h.update(ext.parse_status.as_str().as_bytes());
    h.update(&ext.parse_error_count.to_le_bytes());
    h.update(&[
        u8::from(ext.has_parse_errors),
        u8::from(ext.has_pragma_once),
        u8::from(ext.has_unsupported_preproc),
    ]);
    if let Some(ref g) = ext.canonical_guard_macro {
        h.update(&[1]);
        h.update(g.as_bytes());
    } else {
        h.update(&[0]);
    }
    h.update(&(ext.defined_macros.len() as u64).to_le_bytes());
    for m in &ext.defined_macros {
        h.update(&(m.len() as u32).to_le_bytes());
        h.update(m.as_bytes());
    }
    h.update(&(ext.undefd_macros.len() as u64).to_le_bytes());
    for m in &ext.undefd_macros {
        h.update(&(m.len() as u32).to_le_bytes());
        h.update(m.as_bytes());
    }
    h.update(&(ext.referenced_idents.len() as u64).to_le_bytes());
    for r in &ext.referenced_idents {
        h.update(&(r.len() as u32).to_le_bytes());
        h.update(r.as_bytes());
    }
    h.update(&(ext.conditional_idents.len() as u64).to_le_bytes());
    for c in &ext.conditional_idents {
        h.update(&(c.len() as u32).to_le_bytes());
        h.update(c.as_bytes());
    }
    h.update(&(ext.includes.len() as u64).to_le_bytes());
    for inc in &ext.includes {
        h.update(&[inc.kind as u8, u8::from(inc.is_conditional)]);
        h.update(&inc.line.to_le_bytes());
        h.update(&inc.start_byte.to_le_bytes());
        h.update(&(inc.raw_text.len() as u32).to_le_bytes());
        h.update(inc.raw_text.as_bytes());
    }
    h.update(&(ext.items.len() as u64).to_le_bytes());
    for it in &ext.items {
        let s = format!("{it:?}");
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    h.update(&(ext.symbols.len() as u64).to_le_bytes());
    for sym in &ext.symbols {
        let ck = sym.key.to_canonical_string();
        h.update(&(ck.len() as u32).to_le_bytes());
        h.update(ck.as_bytes());
        h.update(&[u8::from(sym.has_parse_error)]);
    }
    hex::encode(h.finalize().as_bytes())
}

pub fn recompute_cpp_resolution_fp(ext: &CppFileExtraction) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cpp-res-fp-v3\0");
    h.update(recompute_cpp_provider_fp(ext).as_bytes());
    h.update(&(ext.calls.len() as u64).to_le_bytes());
    for c in &ext.calls {
        let s = format!("{c:?}");
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    hex::encode(h.finalize().as_bytes())
}

pub fn recompute_cpp_fps(ext: &mut CppFileExtraction) {
    ext.provider_fp = recompute_cpp_provider_fp(ext);
    ext.resolution_fp = recompute_cpp_resolution_fp(ext);
}
