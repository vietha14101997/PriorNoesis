//! Bounded Phase 2B.5-C: C AST extraction, H1-strict source admission,
//! physical symbol identity, positive C function-type subset, and single-parse stats.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use priornoesis_symbol::{Fingerprint, SymbolKey};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tree_sitter::{Node, Parser, Tree};

use crate::ast_v2::{assign_sig_hashes_admitted, compute_c_ast_v2_reusing, SigCandidate};
use crate::cc_preproc::{
    detect_canonical_include_guard, is_c_header_path, is_c_source_admitted, is_pragma_once,
    normalize_cc_rel_path, parse_quoted_include_literal, resolve_relative_include_path,
    screen_c_lexical, C_ADMISSION_RULE_VER,
};
use crate::ir::IrIdentityStability;
use crate::partition_driver::{count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::ResourceBudgetError;

thread_local! {
    static C_FILE_PARSE_CALLS: Cell<u64> = const { Cell::new(0) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CThreadParseStats {
    pub file_parse_calls: u64,
}

pub fn reset_c_thread_parse_stats() {
    C_FILE_PARSE_CALLS.with(|c| c.set(0));
}

pub fn c_thread_parse_stats() -> CThreadParseStats {
    CThreadParseStats {
        file_parse_calls: C_FILE_PARSE_CALLS.with(Cell::get),
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize,
)]
#[repr(u8)]
pub enum CParseStatus {
    Ok = 0,
    PartialError = 1,
    Failed = 2,
}

impl CParseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize,
)]
#[repr(u8)]
pub enum CSimpleBaseType {
    Void = 0,
    Bool = 1,
    Char = 2,
    SignedChar = 3,
    UnsignedChar = 4,
    Short = 5,
    UnsignedShort = 6,
    Int = 7,
    UnsignedInt = 8,
    Long = 9,
    UnsignedLong = 10,
    LongLong = 11,
    UnsignedLongLong = 12,
    Float = 13,
    Double = 14,
    LongDouble = 15,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CSimpleType {
    pub base: CSimpleBaseType,
    pub base_const: bool,
    pub base_volatile: bool,
    /// Per-pointer-indirection qualifier bitmask (bit 0 = const, bit 1 = volatile, bit 2 = restrict).
    pub ptr_quals: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CSigStatus {
    Supported {
        ret: CSimpleType,
        params: Vec<CSimpleType>,
        is_variadic: bool,
    },
    Unsupported {
        reason: String,
    },
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Archive, RkyvSerialize, RkyvDeserialize,
)]
#[repr(u8)]
pub enum CStorageSpec {
    Default = 0,
    Static = 1,
    Extern = 2,
    StaticInline = 3,
    BareInline = 4,
    ExternInline = 5,
    Unsupported = 6,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CIncludeKind {
    Quoted {
        raw: String,
        resolved_rel: Option<String>,
    },
    AngleBracket {
        raw: String,
    },
    MacroGenerated {
        raw: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CIncludeSite {
    pub kind: CIncludeKind,
    pub line: u32,
    pub start_byte: usize,
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CFuncDeclInfo {
    pub name: String,
    pub storage: CStorageSpec,
    pub sig: CSigStatus,
    pub has_unsupported_attr: bool,
    pub line: u32,
    pub start_byte: usize,
    pub is_conditional: bool,
    pub has_parse_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CFuncDefInfo {
    pub symbol_idx: usize,
    pub name: String,
    pub storage: CStorageSpec,
    pub sig: CSigStatus,
    pub has_unsupported_attr: bool,
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: u32,
    pub is_conditional: bool,
    pub has_parse_error: bool,
    pub has_body_preproc_hazard: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CTopLevelItem {
    Include(CIncludeSite),
    NonGuardMacroDef {
        name: String,
        is_function_like: bool,
        line: u32,
        start_byte: usize,
    },
    Undef {
        name: String,
        line: u32,
        start_byte: usize,
    },
    UnknownDirective {
        raw: String,
        line: u32,
        start_byte: usize,
    },
    NonGuardConditional {
        start_byte: usize,
        end_byte: usize,
        line: u32,
        macro_names: Vec<String>,
        decl_names: Vec<String>,
    },
    FuncDecl(CFuncDeclInfo),
    FuncDef(usize),
    OrdinaryShadow {
        name: String,
        start_byte: usize,
    },
    UnsupportedTopLevel {
        line: u32,
        start_byte: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CCallKind {
    DirectIdent(String),
    DynamicIndirect(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CCallArg {
    ExactScalarType(CSimpleType),
    OrdinaryStringLiteral,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CCallSite {
    pub func_def_idx: usize,
    pub enclosing_symbol_idx: usize,
    pub kind: CCallKind,
    pub raw_target: String,
    pub arg_count: usize,
    pub args: Vec<CCallArg>,
    pub line: u32,
    pub byte_offset: usize,
    pub shadowed_by_local: bool,
    pub shadowed_by_block_func_decl: bool,
    pub has_prior_body_preproc_hazard: bool,
    pub has_generic_in_expr: bool,
    pub has_parse_error: bool,
    pub enclosing_call_targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSymbol {
    pub key: SymbolKey,
    pub name: String,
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
    pub is_conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CFileExtraction {
    pub rel_path: String,
    pub module_name: String,
    pub admission_rule_ver: u32,
    pub is_header: bool,
    pub is_admitted: bool,
    pub parse_status: CParseStatus,
    pub parse_error_count: u32,
    pub has_top_level_parse_error: bool,
    pub has_unsupported_lexing: bool,
    pub has_pragma_once: bool,
    pub canonical_include_guard: Option<String>,
    pub symbols: Vec<CSymbol>,
    pub func_defs: Vec<CFuncDefInfo>,
    pub top_level_items: Vec<CTopLevelItem>,
    pub call_sites: Vec<CCallSite>,
    pub referenced_idents: Vec<String>,
    pub body_fp: String,
    pub provider_fp: String,
    pub resolution_fp: String,
}

pub fn new_c_parser() -> Option<Parser> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_c::LANGUAGE.into()).ok()?;
    Some(parser)
}

pub fn parse_c_tree(parser_opt: Option<&mut Parser>, source_bytes: &[u8]) -> Option<Tree> {
    C_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
    if let Some(p) = parser_opt {
        p.parse(source_bytes, None)
    } else {
        let mut p = new_c_parser()?;
        p.parse(source_bytes, None)
    }
}

pub fn c_module_name_from_path(rel_path: &str) -> String {
    let norm = normalize_cc_rel_path(rel_path);
    let stem = norm
        .strip_suffix(".c")
        .or_else(|| norm.strip_suffix(".h"))
        .unwrap_or(&norm);
    stem.replace('/', ".")
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn has_subtree_error(node: Node<'_>) -> bool {
    node.has_error() || node.is_error() || node.is_missing()
}

fn count_parse_errors(root: Node<'_>) -> (u32, bool) {
    let mut total = 0u32;
    let mut top_level = false;
    let mut stack = vec![(root, true)];
    while let Some((n, is_top)) = stack.pop() {
        if n.is_error() || n.is_missing() {
            total = total.saturating_add(1);
            if is_top {
                top_level = true;
            }
            continue;
        }
        let next_top = n.kind() == "translation_unit";
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push((ch, next_top));
        }
    }
    (total, top_level)
}

fn extract_storage_and_attrs(node: Node<'_>, source: &[u8]) -> (CStorageSpec, bool) {
    let mut saw_static = false;
    let mut saw_extern = false;
    let mut saw_inline = false;
    let mut saw_unsupported_storage = false;
    let mut saw_unsupported_attr = false;

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        match ch.kind() {
            "storage_class_specifier" => {
                let txt = node_text(ch, source).trim();
                match txt {
                    "static" => saw_static = true,
                    "extern" => saw_extern = true,
                    "inline" => saw_inline = true,
                    _ => saw_unsupported_storage = true,
                }
            }
            "inline" => saw_inline = true,
            "attribute_specifier"
            | "attribute_declaration"
            | "ms_declspec_modifier"
            | "ms_call_modifier"
            | "gnu_asm_expression" => {
                saw_unsupported_attr = true;
            }
            _ => {}
        }
    }
    // Check direct child attributes inside function_declarator / attributed_declarator too
    if has_nested_attr_or_asm(node) {
        saw_unsupported_attr = true;
    }

    let storage = if saw_unsupported_storage || (saw_static && saw_extern) {
        CStorageSpec::Unsupported
    } else if saw_static && saw_inline {
        CStorageSpec::StaticInline
    } else if saw_extern && saw_inline {
        CStorageSpec::ExternInline
    } else if saw_inline {
        CStorageSpec::BareInline
    } else if saw_static {
        CStorageSpec::Static
    } else if saw_extern {
        CStorageSpec::Extern
    } else {
        CStorageSpec::Default
    };
    (storage, saw_unsupported_attr)
}

fn has_nested_attr_or_asm(root: Node<'_>) -> bool {
    let mut stack = Vec::new();
    let mut cur = root.walk();
    for ch in root.children(&mut cur) {
        if !matches!(ch.kind(), "compound_statement" | "parameter_list") {
            stack.push(ch);
        }
    }
    while let Some(n) = stack.pop() {
        if matches!(
            n.kind(),
            "attribute_specifier"
                | "attribute_declaration"
                | "attributed_declarator"
                | "ms_declspec_modifier"
                | "ms_call_modifier"
                | "gnu_asm_expression"
        ) {
            return true;
        }
        let mut c2 = n.walk();
        for ch in n.children(&mut c2) {
            if !matches!(ch.kind(), "compound_statement" | "parameter_list") {
                stack.push(ch);
            }
        }
    }
    false
}

fn collect_qualifiers(node: Node<'_>, source: &[u8]) -> (bool, bool, bool) {
    let mut c = false;
    let mut v = false;
    let mut r = false;
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "type_qualifier" {
            match node_text(ch, source).trim() {
                "const" => c = true,
                "volatile" => v = true,
                "restrict" | "__restrict" | "__restrict__" => r = true,
                _ => {}
            }
        }
    }
    (c, v, r)
}

fn parse_simple_base_type(type_node: Node<'_>, parent_node: Node<'_>, source: &[u8]) -> Option<CSimpleType> {
    let (mut base_const, mut base_volatile, _) = collect_qualifiers(parent_node, source);
    let mut tokens: Vec<&str> = Vec::new();
    match type_node.kind() {
        "primitive_type" => {
            tokens.push(node_text(type_node, source).trim());
        }
        "sized_type_specifier" => {
            let mut cur = type_node.walk();
            for ch in type_node.children(&mut cur) {
                match ch.kind() {
                    "type_qualifier" => match node_text(ch, source).trim() {
                        "const" => base_const = true,
                        "volatile" => base_volatile = true,
                        _ => return None,
                    },
                    "primitive_type" | "signed" | "unsigned" | "short" | "long" => {
                        tokens.push(node_text(ch, source).trim());
                    }
                    "type_identifier" => return None,
                    _ => {
                        let t = node_text(ch, source).trim();
                        if matches!(t, "signed" | "unsigned" | "short" | "long") {
                            tokens.push(t);
                        } else if !t.is_empty() {
                            return None;
                        }
                    }
                }
            }
        }
        _ => return None,
    }
    if tokens.is_empty() {
        return None;
    }

    let mut signed_cnt = 0u8;
    let mut unsigned_cnt = 0u8;
    let mut short_cnt = 0u8;
    let mut long_cnt = 0u8;
    let mut int_cnt = 0u8;
    let mut char_cnt = 0u8;
    let mut void_cnt = 0u8;
    let mut bool_cnt = 0u8;
    let mut float_cnt = 0u8;
    let mut double_cnt = 0u8;

    for t in tokens {
        match t {
            "signed" => signed_cnt += 1,
            "unsigned" => unsigned_cnt += 1,
            "short" => short_cnt += 1,
            "long" => long_cnt += 1,
            "int" => int_cnt += 1,
            "char" => char_cnt += 1,
            "void" => void_cnt += 1,
            "_Bool" | "bool" => bool_cnt += 1,
            "float" => float_cnt += 1,
            "double" => double_cnt += 1,
            _ => return None,
        }
    }

    if signed_cnt > 1 || unsigned_cnt > 1 || (signed_cnt > 0 && unsigned_cnt > 0) {
        return None;
    }

    let base = if void_cnt == 1
        && signed_cnt + unsigned_cnt + short_cnt + long_cnt + int_cnt + char_cnt + bool_cnt + float_cnt + double_cnt == 0
    {
        CSimpleBaseType::Void
    } else if bool_cnt == 1
        && signed_cnt + unsigned_cnt + short_cnt + long_cnt + int_cnt + char_cnt + void_cnt + float_cnt + double_cnt == 0
    {
        CSimpleBaseType::Bool
    } else if float_cnt == 1
        && signed_cnt + unsigned_cnt + short_cnt + long_cnt + int_cnt + char_cnt + void_cnt + bool_cnt + double_cnt == 0
    {
        CSimpleBaseType::Float
    } else if double_cnt == 1
        && signed_cnt + unsigned_cnt + short_cnt + int_cnt + char_cnt + void_cnt + bool_cnt + float_cnt == 0
    {
        match long_cnt {
            0 => CSimpleBaseType::Double,
            1 => CSimpleBaseType::LongDouble,
            _ => return None,
        }
    } else if char_cnt == 1
        && short_cnt + long_cnt + int_cnt + void_cnt + bool_cnt + float_cnt + double_cnt == 0
    {
        if signed_cnt == 1 {
            CSimpleBaseType::SignedChar
        } else if unsigned_cnt == 1 {
            CSimpleBaseType::UnsignedChar
        } else {
            CSimpleBaseType::Char
        }
    } else if short_cnt == 1
        && long_cnt + char_cnt + void_cnt + bool_cnt + float_cnt + double_cnt == 0
    {
        if unsigned_cnt == 1 {
            CSimpleBaseType::UnsignedShort
        } else {
            CSimpleBaseType::Short
        }
    } else if long_cnt == 2
        && short_cnt + char_cnt + void_cnt + bool_cnt + float_cnt + double_cnt == 0
    {
        if unsigned_cnt == 1 {
            CSimpleBaseType::UnsignedLongLong
        } else {
            CSimpleBaseType::LongLong
        }
    } else if long_cnt == 1
        && short_cnt + char_cnt + void_cnt + bool_cnt + float_cnt + double_cnt == 0
    {
        if unsigned_cnt == 1 {
            CSimpleBaseType::UnsignedLong
        } else {
            CSimpleBaseType::Long
        }
    } else if (int_cnt == 1 || signed_cnt == 1 || unsigned_cnt == 1)
        && short_cnt + long_cnt + char_cnt + void_cnt + bool_cnt + float_cnt + double_cnt == 0
    {
        if unsigned_cnt == 1 {
            CSimpleBaseType::UnsignedInt
        } else {
            CSimpleBaseType::Int
        }
    } else {
        return None;
    };

    Some(CSimpleType {
        base,
        base_const,
        base_volatile,
        ptr_quals: Vec::new(),
    })
}

fn parse_param_list_sig(
    ret_type_node: Node<'_>,
    ret_parent: Node<'_>,
    ret_ptr_quals: Vec<u8>,
    param_list: Node<'_>,
    source: &[u8],
) -> CSigStatus {
    let Some(mut ret) = parse_simple_base_type(ret_type_node, ret_parent, source) else {
        return CSigStatus::Unsupported {
            reason: "unsupported return type".to_string(),
        };
    };
    ret.ptr_quals = ret_ptr_quals;
    if ret.ptr_quals.is_empty() {
        // Top-level qualifiers on non-pointer return type do not affect C call compatibility.
        ret.base_const = false;
        ret.base_volatile = false;
    }

    let mut params = Vec::new();
    let mut is_variadic = false;
    let mut saw_void_param = false;
    let mut cur = param_list.walk();
    for ch in param_list.named_children(&mut cur) {
        match ch.kind() {
            "variadic_parameter" => {
                is_variadic = true;
            }
            "identifier" => {
                return CSigStatus::Unsupported {
                    reason: "K&R parameter identifier list".to_string(),
                };
            }
            "parameter_declaration" => {
                if has_nested_attr_or_asm(ch) {
                    return CSigStatus::Unsupported {
                        reason: "parameter attribute unsupported".to_string(),
                    };
                }
                let Some(ptype_node) = ch.child_by_field_name("type") else {
                    return CSigStatus::Unsupported {
                        reason: "missing parameter type".to_string(),
                    };
                };
                let Some(mut ptype) = parse_simple_base_type(ptype_node, ch, source) else {
                    return CSigStatus::Unsupported {
                        reason: "unsupported parameter type".to_string(),
                    };
                };
                let mut ptr_quals = Vec::new();
                let mut decl_opt = ch.child_by_field_name("declarator");
                while let Some(d) = decl_opt {
                    match d.kind() {
                        "pointer_declarator" | "abstract_pointer_declarator" => {
                            let (c, v, r) = collect_qualifiers(d, source);
                            let mask = (u8::from(c)) | (u8::from(v) << 1) | (u8::from(r) << 2);
                            ptr_quals.push(mask);
                            decl_opt = d.child_by_field_name("declarator");
                        }
                        "identifier" => {
                            decl_opt = None;
                        }
                        _ => {
                            return CSigStatus::Unsupported {
                                reason: format!("unsupported parameter declarator '{}'", d.kind()),
                            };
                        }
                    }
                }
                if ptr_quals.is_empty() && ptype.base == CSimpleBaseType::Void {
                    if !params.is_empty() || is_variadic {
                        return CSigStatus::Unsupported {
                            reason: "invalid void parameter".to_string(),
                        };
                    }
                    saw_void_param = true;
                    continue;
                }
                if saw_void_param {
                    return CSigStatus::Unsupported {
                        reason: "invalid parameter after void".to_string(),
                    };
                }
                if ptr_quals.is_empty() {
                    // ISO C 6.7.6.3p15: top-level qualifiers on by-value param do not affect type.
                    ptype.base_const = false;
                    ptype.base_volatile = false;
                } else {
                    // Top-level qualifier on the outermost pointer itself (e.g. `int * const p`)
                    // does not affect compatibility; pointee qualifiers (`const int *p`) DO.
                    if let Some(outer) = ptr_quals.first_mut() {
                        *outer = 0;
                    }
                }
                ptype.ptr_quals = ptr_quals;
                params.push(ptype);
            }
            other => {
                return CSigStatus::Unsupported {
                    reason: format!("unsupported parameter node '{other}'"),
                };
            }
        }
    }

    if params.is_empty() && !saw_void_param && !is_variadic {
        return CSigStatus::Unsupported {
            reason: "unprototyped empty parameter list".to_string(),
        };
    }

    CSigStatus::Supported {
        ret,
        params,
        is_variadic,
    }
}

struct ExtractedFuncDeclarator<'a> {
    name: String,
    name_node: Node<'a>,
    sig: CSigStatus,
}

fn unwrap_func_declarator<'a>(
    decl_root: Node<'a>,
    ret_type_node: Node<'a>,
    ret_parent: Node<'a>,
    has_kr_decls: bool,
    source: &'a [u8],
) -> Option<ExtractedFuncDeclarator<'a>> {
    let mut ret_ptr_quals = Vec::new();
    let mut cur = decl_root;
    while cur.kind() == "pointer_declarator" {
        let (c, v, r) = collect_qualifiers(cur, source);
        let mask = (u8::from(c)) | (u8::from(v) << 1) | (u8::from(r) << 2);
        ret_ptr_quals.push(mask);
        cur = cur.child_by_field_name("declarator")?;
    }
    if cur.kind() != "function_declarator" {
        return None;
    }
    let inner_decl = cur.child_by_field_name("declarator")?;
    if inner_decl.kind() != "identifier" {
        // e.g. `int (*fp)(int)` or `int (*f(int))(int)` -> not a plain named function declarator
        return None;
    }
    let name = node_text(inner_decl, source).trim().to_string();
    if name.is_empty() {
        return None;
    }
    let sig = if has_kr_decls {
        CSigStatus::Unsupported {
            reason: "K&R parameter declaration list".to_string(),
        }
    } else if let Some(plist) = cur.child_by_field_name("parameters") {
        parse_param_list_sig(ret_type_node, ret_parent, ret_ptr_quals, plist, source)
    } else {
        CSigStatus::Unsupported {
            reason: "missing parameter list".to_string(),
        }
    };
    Some(ExtractedFuncDeclarator {
        name,
        name_node: inner_decl,
        sig,
    })
}

fn collect_ordinary_declarator_names(node: Node<'_>, source: &[u8], out: &mut Vec<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "identifier" | "type_identifier" => {
                let s = node_text(n, source).trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
            "parameter_list" | "argument_list" | "compound_statement" => {}
            _ => {
                let mut cur = n.walk();
                for ch in n.children(&mut cur) {
                    stack.push(ch);
                }
            }
        }
    }
}

fn collect_conditional_macro_and_decl_names(
    node: Node<'_>,
    source: &[u8],
    macro_names: &mut BTreeSet<String>,
    decl_names: &mut BTreeSet<String>,
) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "preproc_def" | "preproc_function_def" => {
                if let Some(nn) = n.child_by_field_name("name") {
                    let s = node_text(nn, source).trim();
                    if !s.is_empty() {
                        macro_names.insert(s.to_string());
                    }
                }
            }
            "preproc_call" => {
                if let Some(dir) = n.child_by_field_name("directive") {
                    if node_text(dir, source).trim() == "#undef" {
                        if let Some(arg) = n.child_by_field_name("argument") {
                            let first = node_text(arg, source)
                                .split_ascii_whitespace()
                                .next()
                                .unwrap_or("");
                            if !first.is_empty() {
                                macro_names.insert(first.to_string());
                            }
                        }
                    }
                }
            }
            "function_definition" | "declaration" => {
                let mut cur = n.walk();
                for ch in n.children(&mut cur) {
                    if ch.kind() != "compound_statement" {
                        if let Some(fn_id) = ch.child_by_field_name("declarator") {
                            let mut names = Vec::new();
                            collect_ordinary_declarator_names(fn_id, source, &mut names);
                            decl_names.extend(names);
                        }
                    }
                }
                if let Some(d) = n.child_by_field_name("declarator") {
                    let mut names = Vec::new();
                    collect_ordinary_declarator_names(d, source, &mut names);
                    decl_names.extend(names);
                }
            }
            _ => {}
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            if ch.kind() != "compound_statement" {
                stack.push(ch);
            }
        }
    }
}

fn extract_tag_or_typedef_symbols(
    node: Node<'_>,
    source: &[u8],
    is_conditional: bool,
    raw_syms: &mut Vec<RawCSymbol>,
    ordinary_shadows: &mut Vec<(String, usize)>,
) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "struct_specifier" | "union_specifier" | "enum_specifier" => {
                let kind_str = match n.kind() {
                    "struct_specifier" => "struct",
                    "union_specifier" => "union",
                    _ => "enum",
                };
                if let (Some(name_node), Some(_body)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("body"),
                ) {
                    let name = node_text(name_node, source).trim().to_string();
                    if !name.is_empty() {
                        raw_syms.push(RawCSymbol {
                            name: name.clone(),
                            kind: kind_str.to_string(),
                            start_line: (n.start_position().row as u32) + 1,
                            end_line: (n.end_position().row as u32) + 1,
                            header_start_byte: n.start_byte(),
                            decl_start_byte: n.start_byte(),
                            decl_end_byte: n.end_byte(),
                            stmt_end_byte: n.end_byte(),
                            name_start_byte: name_node.start_byte(),
                            name_end_byte: name_node.end_byte(),
                            has_parse_error: has_subtree_error(n),
                            is_conditional,
                            walk_node_start: n.start_byte(),
                            walk_node_end: n.end_byte(),
                        });
                    }
                }
                if n.kind() == "enum_specifier" {
                    if let Some(body) = n.child_by_field_name("body") {
                        let mut cur = body.walk();
                        for ch in body.named_children(&mut cur) {
                            if ch.kind() == "enumerator" {
                                if let Some(en) = ch.child_by_field_name("name") {
                                    let s = node_text(en, source).trim();
                                    if !s.is_empty() {
                                        ordinary_shadows.push((s.to_string(), en.start_byte()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "type_definition" => {
                // Walk declarator(s) for typedef alias name
                let mut cur = n.walk();
                for ch in n.children_by_field_name("declarator", &mut cur) {
                    let mut names = Vec::new();
                    collect_ordinary_declarator_names(ch, source, &mut names);
                    for name in names {
                        ordinary_shadows.push((name.clone(), n.start_byte()));
                        raw_syms.push(RawCSymbol {
                            name,
                            kind: "typedef".to_string(),
                            start_line: (n.start_position().row as u32) + 1,
                            end_line: (n.end_position().row as u32) + 1,
                            header_start_byte: n.start_byte(),
                            decl_start_byte: n.start_byte(),
                            decl_end_byte: n.end_byte(),
                            stmt_end_byte: n.end_byte(),
                            name_start_byte: ch.start_byte(),
                            name_end_byte: ch.end_byte(),
                            has_parse_error: has_subtree_error(n),
                            is_conditional,
                            walk_node_start: n.start_byte(),
                            walk_node_end: n.end_byte(),
                        });
                    }
                }
                if let Some(ty) = n.child_by_field_name("type") {
                    stack.push(ty);
                }
            }
            "compound_statement" => {}
            _ => {
                let mut cur = n.walk();
                for ch in n.children(&mut cur) {
                    stack.push(ch);
                }
            }
        }
    }
}

struct RawCSymbol {
    name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: usize,
    decl_start_byte: usize,
    decl_end_byte: usize,
    stmt_end_byte: usize,
    name_start_byte: usize,
    name_end_byte: usize,
    has_parse_error: bool,
    is_conditional: bool,
    walk_node_start: usize,
    walk_node_end: usize,
}

#[derive(Default)]
struct BodyWalkScope {
    ordinary_shadows: BTreeSet<String>,
    block_func_decls: BTreeSet<String>,
    local_var_types: BTreeMap<String, Option<CSimpleType>>,
}

fn subtree_has_preproc_hazard(node: Node<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if k.starts_with("preproc_") || k == "macro_type_specifier" {
            return true;
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

fn extract_simple_var_type_from_decl(
    base_ty: &CSimpleType,
    decl_node: Node<'_>,
    source: &[u8],
) -> Option<(String, CSimpleType)> {
    let mut ptr_quals = Vec::new();
    let mut cur = decl_node;
    while cur.kind() == "pointer_declarator" || cur.kind() == "abstract_pointer_declarator" {
        let (c, v, r) = collect_qualifiers(cur, source);
        let mask = (u8::from(c)) | (u8::from(v) << 1) | (u8::from(r) << 2);
        ptr_quals.push(mask);
        cur = cur.child_by_field_name("declarator")?;
    }
    if cur.kind() != "identifier" {
        return None;
    }
    let name = node_text(cur, source).trim();
    if name.is_empty() {
        return None;
    }
    if ptr_quals.is_empty() && base_ty.base == CSimpleBaseType::Void {
        return None;
    }
    let mut ty = base_ty.clone();
    if ptr_quals.is_empty() {
        ty.base_const = false;
        ty.base_volatile = false;
    } else if let Some(outer) = ptr_quals.first_mut() {
        *outer = 0;
    }
    ty.ptr_quals = ptr_quals;
    Some((name.to_string(), ty))
}

fn decl_has_unsupported_storage_for_local_type(decl_node: Node<'_>, source: &[u8]) -> bool {
    let mut cur = decl_node.walk();
    for ch in decl_node.children(&mut cur) {
        if ch.kind() == "storage_class_specifier" {
            let t = node_text(ch, source).trim();
            if matches!(t, "extern" | "typedef" | "_Thread_local" | "__thread") {
                return true;
            }
        }
    }
    false
}

fn classify_char_literal(raw: &str) -> CCallArg {
    // Ordinary character constant only (no L', u', U', u8' prefixes); C int type (ISO C 6.4.4.4p10).
    let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) else {
        return CCallArg::Unsupported;
    };
    if inner.is_empty() {
        return CCallArg::Unsupported;
    }
    let mut chars = inner.chars();
    let first = chars.next().unwrap();
    let valid = if first == '\\' {
        let Some(esc) = chars.next() else {
            return CCallArg::Unsupported;
        };
        match esc {
            'n' | 't' | 'r' | '\\' | '\'' | '"' | '?' | 'a' | 'b' | 'f' | 'v' => {
                chars.next().is_none()
            }
            '0'..='7' => {
                let mut val = esc.to_digit(8).unwrap();
                let mut ok = true;
                for (cnt, c) in (1usize..).zip(chars) {
                    if !('0'..='7').contains(&c) || cnt >= 3 {
                        ok = false;
                        break;
                    }
                    val = val * 8 + c.to_digit(8).unwrap();
                }
                ok && val <= 127
            }
            'x' => {
                let rest: String = chars.collect();
                !rest.is_empty()
                    && rest.len() <= 2
                    && rest.chars().all(|c| c.is_ascii_hexdigit())
                    && u8::from_str_radix(&rest, 16).is_ok_and(|v| v <= 127)
            }
            _ => false,
        }
    } else {
        first.is_ascii() && first != '\n' && first != '\r' && chars.next().is_none()
    };
    if valid {
        CCallArg::ExactScalarType(CSimpleType {
            base: CSimpleBaseType::Int,
            base_const: false,
            base_volatile: false,
            ptr_quals: Vec::new(),
        })
    } else {
        CCallArg::Unsupported
    }
}

fn classify_number_literal(raw: &str, neg: bool) -> CCallArg {
    let s = raw.trim();
    if s.is_empty()
        || s.contains('\'')
        || s.contains('_')
        || s.starts_with("0b")
        || s.starts_with("0B")
        || s.contains('p')
        || s.contains('P')
        || s.ends_with('i')
        || s.ends_with('I')
        || s.ends_with('j')
        || s.ends_with('J')
    {
        return CCallArg::Unsupported;
    }

    let is_hex = s.starts_with("0x") || s.starts_with("0X");
    let is_float = !is_hex && (s.contains('.') || s.contains('e') || s.contains('E'));

    if is_float {
        let (body, base) = if let Some(b) = s.strip_suffix(['f', 'F']) {
            (b, CSimpleBaseType::Float)
        } else if let Some(b) = s.strip_suffix(['l', 'L']) {
            (b, CSimpleBaseType::LongDouble)
        } else {
            (s, CSimpleBaseType::Double)
        };
        if body.is_empty() {
            return CCallArg::Unsupported;
        }
        if body.ends_with(['f', 'F', 'l', 'L', 'd', 'D']) {
            return CCallArg::Unsupported;
        }
        let Ok(val) = body.parse::<f64>() else {
            return CCallArg::Unsupported;
        };
        if !val.is_finite() {
            return CCallArg::Unsupported;
        }
        if base == CSimpleBaseType::Float && !(val as f32).is_finite() {
            return CCallArg::Unsupported;
        }
        return CCallArg::ExactScalarType(CSimpleType {
            base,
            base_const: false,
            base_volatile: false,
            ptr_quals: Vec::new(),
        });
    }

    // Integer literal path: parse suffix strictly (ISO C 6.4.4.1)
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'u' | b'U' | b'l' | b'L') {
        end -= 1;
    }
    let digits_str = &s[..end];
    let suffix = &s[end..];
    if digits_str.is_empty() {
        return CCallArg::Unsupported;
    }

    enum IntSuffix {
        None,
        U,
        L,
        Ul,
        Ll,
        Ull,
    }
    let parsed_suffix = match suffix {
        "" => IntSuffix::None,
        "u" | "U" => IntSuffix::U,
        "l" | "L" => IntSuffix::L,
        "ul" | "uL" | "Ul" | "UL" | "lu" | "lU" | "Lu" | "LU" => IntSuffix::Ul,
        "ll" | "LL" => IntSuffix::Ll,
        "ull" | "uLL" | "Ull" | "ULL" | "llu" | "llU" | "LLu" | "LLU" => IntSuffix::Ull,
        _ => return CCallArg::Unsupported,
    };

    if neg && matches!(parsed_suffix, IntSuffix::U | IntSuffix::Ul | IntSuffix::Ull) {
        return CCallArg::Unsupported;
    }

    let val: u128 = if is_hex {
        let hex_digits = &digits_str[2..];
        if hex_digits.is_empty() || !hex_digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return CCallArg::Unsupported;
        }
        let Ok(v) = u128::from_str_radix(hex_digits, 16) else {
            return CCallArg::Unsupported;
        };
        v
    } else if digits_str.starts_with('0') && digits_str.len() > 1 {
        let oct_digits = &digits_str[1..];
        if !oct_digits.chars().all(|c| ('0'..='7').contains(&c)) {
            return CCallArg::Unsupported;
        }
        let Ok(v) = u128::from_str_radix(oct_digits, 8) else {
            return CCallArg::Unsupported;
        };
        v
    } else {
        if !digits_str.chars().all(|c| c.is_ascii_digit()) {
            return CCallArg::Unsupported;
        }
        let Ok(v) = digits_str.parse::<u128>() else {
            return CCallArg::Unsupported;
        };
        v
    };

    // Portable ISO C minimum-width ranges (do not assume host ABI == target ABI).
    let base = match parsed_suffix {
        IntSuffix::None if val <= 32_767 => CSimpleBaseType::Int,
        IntSuffix::U if val <= 65_535 => CSimpleBaseType::UnsignedInt,
        IntSuffix::L if val <= 2_147_483_647 => CSimpleBaseType::Long,
        IntSuffix::Ul if val <= 4_294_967_295 => CSimpleBaseType::UnsignedLong,
        IntSuffix::Ll if val <= 9_223_372_036_854_775_807 => CSimpleBaseType::LongLong,
        IntSuffix::Ull if val <= u64::MAX as u128 => CSimpleBaseType::UnsignedLongLong,
        _ => return CCallArg::Unsupported,
    };

    CCallArg::ExactScalarType(CSimpleType {
        base,
        base_const: false,
        base_volatile: false,
        ptr_quals: Vec::new(),
    })
}

fn classify_call_arg(arg_node: Node<'_>, source: &[u8], scopes: &[BodyWalkScope]) -> CCallArg {
    if has_subtree_error(arg_node) {
        return CCallArg::Unsupported;
    }
    match arg_node.kind() {
        "string_literal" => {
            let raw = node_text(arg_node, source).trim();
            if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
                CCallArg::OrdinaryStringLiteral
            } else {
                CCallArg::Unsupported
            }
        }
        "char_literal" => classify_char_literal(node_text(arg_node, source).trim()),
        "number_literal" => classify_number_literal(node_text(arg_node, source), false),
        "unary_expression" => {
            let op = arg_node
                .child_by_field_name("operator")
                .map(|o| node_text(o, source).trim())
                .unwrap_or("");
            let arg = arg_node.child_by_field_name("argument");
            match (op, arg) {
                ("+", Some(n)) if n.kind() == "number_literal" => {
                    classify_number_literal(node_text(n, source), false)
                }
                ("-", Some(n)) if n.kind() == "number_literal" => {
                    classify_number_literal(node_text(n, source), true)
                }
                _ => CCallArg::Unsupported,
            }
        }
        "identifier" => {
            let name = node_text(arg_node, source).trim();
            if name.is_empty() {
                return CCallArg::Unsupported;
            }
            for scope in scopes.iter().rev() {
                if scope.block_func_decls.contains(name) {
                    return CCallArg::Unsupported;
                }
                if let Some(ty_opt) = scope.local_var_types.get(name) {
                    return match ty_opt {
                        Some(ty) => CCallArg::ExactScalarType(ty.clone()),
                        None => CCallArg::Unsupported,
                    };
                }
                if scope.ordinary_shadows.contains(name) {
                    return CCallArg::Unsupported;
                }
            }
            CCallArg::Unsupported
        }
        // Defer all other forms including unary &id (pointer_expression), casts, calls, binary ops.
        _ => CCallArg::Unsupported,
    }
}

fn collect_body_calls(
    func_node: Node<'_>,
    func_def_idx: usize,
    symbol_idx: usize,
    source: &[u8],
    out_calls: &mut Vec<CCallSite>,
    has_body_preproc_hazard: &mut bool,
) {
    let mut scopes: Vec<BodyWalkScope> = vec![BodyWalkScope::default()];
    // Add function parameter names (and positively established simple types) to initial function scope
    if let Some(decl_root) = func_node.child_by_field_name("declarator") {
        let mut cur = decl_root;
        while cur.kind() == "pointer_declarator" {
            if let Some(next) = cur.child_by_field_name("declarator") {
                cur = next;
            } else {
                break;
            }
        }
        if cur.kind() == "function_declarator" {
            if let Some(plist) = cur.child_by_field_name("parameters") {
                let mut pcur = plist.walk();
                for ch in plist.named_children(&mut pcur) {
                    if ch.kind() == "parameter_declaration" {
                        let typed_param = if !has_nested_attr_or_asm(ch) && !has_subtree_error(ch) {
                            ch.child_by_field_name("type")
                                .and_then(|pt| parse_simple_base_type(pt, ch, source))
                                .and_then(|base_ty| {
                                    ch.child_by_field_name("declarator").and_then(|pd| {
                                        extract_simple_var_type_from_decl(&base_ty, pd, source)
                                    })
                                })
                        } else {
                            None
                        };
                        if let Some(pd) = ch.child_by_field_name("declarator") {
                            let mut names = Vec::new();
                            collect_ordinary_declarator_names(pd, source, &mut names);
                            for name in &names {
                                scopes[0].ordinary_shadows.insert(name.clone());
                            }
                            if let Some((tname, tty)) = typed_param {
                                if names.len() == 1 && names[0] == tname {
                                    match scopes[0].local_var_types.entry(tname) {
                                        std::collections::btree_map::Entry::Occupied(mut e) => {
                                            e.insert(None);
                                        }
                                        std::collections::btree_map::Entry::Vacant(e) => {
                                            e.insert(Some(tty));
                                        }
                                    }
                                } else {
                                    for name in names {
                                        scopes[0].local_var_types.insert(name, None);
                                    }
                                }
                            } else {
                                for name in names {
                                    scopes[0].local_var_types.insert(name, None);
                                }
                            }
                        }
                    } else if ch.kind() == "identifier" {
                        let s = node_text(ch, source).trim();
                        if !s.is_empty() {
                            scopes[0].ordinary_shadows.insert(s.to_string());
                            scopes[0].local_var_types.insert(s.to_string(), None);
                        }
                    }
                }
            }
        }
    }

    let Some(body) = func_node.child_by_field_name("body") else {
        return;
    };
    let mut enclosing_calls = Vec::new();
    walk_stmt_for_calls(
        body,
        func_def_idx,
        symbol_idx,
        source,
        &mut scopes,
        &mut enclosing_calls,
        out_calls,
        has_body_preproc_hazard,
    );
}

fn is_shadowed_ordinary(scopes: &[BodyWalkScope], name: &str) -> bool {
    scopes.iter().any(|s| s.ordinary_shadows.contains(name))
}

fn is_shadowed_block_func(scopes: &[BodyWalkScope], name: &str) -> bool {
    scopes.iter().any(|s| s.block_func_decls.contains(name))
}

#[allow(clippy::too_many_arguments)]
fn walk_stmt_for_calls(
    node: Node<'_>,
    func_def_idx: usize,
    symbol_idx: usize,
    source: &[u8],
    scopes: &mut Vec<BodyWalkScope>,
    enclosing_calls: &mut Vec<String>,
    out_calls: &mut Vec<CCallSite>,
    has_body_preproc_hazard: &mut bool,
) {
    match node.kind() {
        "compound_statement" | "for_statement" => {
            scopes.push(BodyWalkScope::default());
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                walk_stmt_for_calls(
                    ch,
                    func_def_idx,
                    symbol_idx,
                    source,
                    scopes,
                    enclosing_calls,
                    out_calls,
                    has_body_preproc_hazard,
                );
            }
            scopes.pop();
            return;
        }
        k if k.starts_with("preproc_") || k == "macro_type_specifier" => {
            *has_body_preproc_hazard = true;
        }
        "declaration" | "type_definition" => {
            if subtree_has_preproc_hazard(node) {
                *has_body_preproc_hazard = true;
            }
            // Local enum constants in source order (walk enumerator value before registering name).
            let mut cur_e = node.walk();
            for ch in node.children(&mut cur_e) {
                if ch.kind() == "enum_specifier" {
                    if let Some(body) = ch.child_by_field_name("body") {
                        let mut ecur = body.walk();
                        for ech in body.named_children(&mut ecur) {
                            if ech.kind() == "enumerator" {
                                if let Some(ev) = ech.child_by_field_name("value") {
                                    walk_stmt_for_calls(
                                        ev,
                                        func_def_idx,
                                        symbol_idx,
                                        source,
                                        scopes,
                                        enclosing_calls,
                                        out_calls,
                                        has_body_preproc_hazard,
                                    );
                                }
                                if let Some(en) = ech.child_by_field_name("name") {
                                    let s = node_text(en, source).trim();
                                    if !s.is_empty() {
                                        if let Some(top) = scopes.last_mut() {
                                            top.ordinary_shadows.insert(s.to_string());
                                            top.local_var_types.insert(s.to_string(), None);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let simple_base_ty = if node.kind() == "declaration"
                && !has_nested_attr_or_asm(node)
                && !has_subtree_error(node)
                && !decl_has_unsupported_storage_for_local_type(node, source)
            {
                node.child_by_field_name("type")
                    .and_then(|tn| parse_simple_base_type(tn, node, source))
            } else {
                None
            };

            // Sequential ISO C point-of-declaration ordering: register each declarator before its
            // own initializer and before any subsequent declarator's initializer.
            let mut cur2 = node.walk();
            for ch in node.children_by_field_name("declarator", &mut cur2) {
                let (d, init_val) = if ch.kind() == "init_declarator" {
                    (
                        ch.child_by_field_name("declarator").unwrap_or(ch),
                        ch.child_by_field_name("value"),
                    )
                } else {
                    (ch, None)
                };
                let mut is_block_func = false;
                let mut check = d;
                while check.kind() == "pointer_declarator" {
                    if let Some(next) = check.child_by_field_name("declarator") {
                        check = next;
                    } else {
                        break;
                    }
                }
                if check.kind() == "function_declarator"
                    && check
                        .child_by_field_name("declarator")
                        .is_some_and(|x| x.kind() == "identifier")
                    && node.kind() == "declaration"
                {
                    is_block_func = true;
                }
                let typed_var = if !is_block_func {
                    simple_base_ty
                        .as_ref()
                        .and_then(|bt| extract_simple_var_type_from_decl(bt, d, source))
                } else {
                    None
                };
                let mut names = Vec::new();
                collect_ordinary_declarator_names(d, source, &mut names);
                if let Some(top) = scopes.last_mut() {
                    if is_block_func {
                        for name in &names {
                            top.block_func_decls.insert(name.clone());
                            top.local_var_types.insert(name.clone(), None);
                        }
                    } else {
                        for name in &names {
                            top.ordinary_shadows.insert(name.clone());
                        }
                        if let Some((tname, tty)) = typed_var {
                            if names.len() == 1 && names[0] == tname {
                                match top.local_var_types.entry(tname) {
                                    std::collections::btree_map::Entry::Occupied(mut e) => {
                                        e.insert(None);
                                    }
                                    std::collections::btree_map::Entry::Vacant(e) => {
                                        e.insert(Some(tty));
                                    }
                                }
                            } else {
                                for name in names {
                                    top.local_var_types.insert(name, None);
                                }
                            }
                        } else {
                            for name in names {
                                top.local_var_types.insert(name, None);
                            }
                        }
                    }
                }
                if let Some(val) = init_val {
                    walk_stmt_for_calls(
                        val,
                        func_def_idx,
                        symbol_idx,
                        source,
                        scopes,
                        enclosing_calls,
                        out_calls,
                        has_body_preproc_hazard,
                    );
                }
            }
            return;
        }
        "call_expression" => {
            let line = (node.start_position().row as u32) + 1;
            let has_err = has_subtree_error(node);
            let has_gen = subtree_has_generic(node);
            if let Some(fn_node) = node.child_by_field_name("function") {
                let raw_target = node_text(fn_node, source).trim().to_string();
                let args_classified: Vec<CCallArg> = node
                    .child_by_field_name("arguments")
                    .map(|args| {
                        let mut ac = args.walk();
                        args.named_children(&mut ac)
                            .filter(|c| c.kind() != "comment")
                            .map(|c| classify_call_arg(c, source, scopes))
                            .collect()
                    })
                    .unwrap_or_default();
                let arg_count = args_classified.len();
                let kind = if fn_node.kind() == "identifier" && !raw_target.is_empty() {
                    CCallKind::DirectIdent(raw_target.clone())
                } else {
                    CCallKind::DynamicIndirect(raw_target.clone())
                };
                let (shadowed_local, shadowed_bfunc) = match &kind {
                    CCallKind::DirectIdent(name) => (
                        is_shadowed_ordinary(scopes, name),
                        is_shadowed_block_func(scopes, name),
                    ),
                    CCallKind::DynamicIndirect(_) => (false, false),
                };
                out_calls.push(CCallSite {
                    func_def_idx,
                    enclosing_symbol_idx: symbol_idx,
                    kind,
                    raw_target: raw_target.clone(),
                    arg_count,
                    args: args_classified,
                    line,
                    byte_offset: node.start_byte(),
                    shadowed_by_local: shadowed_local,
                    shadowed_by_block_func_decl: shadowed_bfunc,
                    has_prior_body_preproc_hazard: *has_body_preproc_hazard,
                    has_generic_in_expr: has_gen,
                    has_parse_error: has_err,
                    enclosing_call_targets: enclosing_calls.clone(),
                });
                let pushed = if fn_node.kind() == "identifier" && !raw_target.is_empty() {
                    enclosing_calls.push(raw_target);
                    true
                } else {
                    walk_stmt_for_calls(
                        fn_node,
                        func_def_idx,
                        symbol_idx,
                        source,
                        scopes,
                        enclosing_calls,
                        out_calls,
                        has_body_preproc_hazard,
                    );
                    false
                };
                if let Some(args) = node.child_by_field_name("arguments") {
                    walk_stmt_for_calls(
                        args,
                        func_def_idx,
                        symbol_idx,
                        source,
                        scopes,
                        enclosing_calls,
                        out_calls,
                        has_body_preproc_hazard,
                    );
                }
                if pushed {
                    enclosing_calls.pop();
                }
                return;
            }
        }
        _ => {}
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        walk_stmt_for_calls(
            ch,
            func_def_idx,
            symbol_idx,
            source,
            scopes,
            enclosing_calls,
            out_calls,
            has_body_preproc_hazard,
        );
    }
}

fn subtree_has_generic(root: Node<'_>) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "generic_expression" {
            return true;
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

pub fn extract_c_file(rel_path: &str, source_bytes: &[u8]) -> CFileExtraction {
    let mut parser = new_c_parser();
    extract_c_file_with_parser(parser.as_mut(), rel_path, source_bytes)
}

pub fn extract_c_file_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> CFileExtraction {
    extract_c_file_with_syntax(parser_opt, rel_path, source_bytes, None, |_, _| Ok(()))
        .unwrap_or_else(|never| unreachable!("ordinary C extraction has no governor: {never}"))
}

pub(crate) fn extract_c_file_with_syntax(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
    mut scratch: Option<&mut RustBatchScratch>,
    admit_syntax: impl FnOnce(&mut RustBatchScratch, &Tree) -> Result<(), ResourceBudgetError>,
) -> Result<CFileExtraction, ResourceBudgetError> {
    let norm_path = normalize_cc_rel_path(rel_path);
    let module_name = c_module_name_from_path(&norm_path);
    let is_header = is_c_header_path(&norm_path);
    let body_fp = blake3::hash(source_bytes).to_hex().to_string();

    let lex = screen_c_lexical(source_bytes);
    let is_admitted = is_c_source_admitted(&norm_path, source_bytes);
    if !is_admitted {
        let mut ext = CFileExtraction {
            rel_path: norm_path,
            module_name,
            admission_rule_ver: C_ADMISSION_RULE_VER,
            is_header,
            is_admitted: false,
            parse_status: CParseStatus::Failed,
            parse_error_count: 0,
            has_top_level_parse_error: true,
            has_unsupported_lexing: true,
            has_pragma_once: false,
            canonical_include_guard: None,
            symbols: Vec::new(),
            func_defs: Vec::new(),
            top_level_items: Vec::new(),
            call_sites: Vec::new(),
            referenced_idents: Vec::new(),
            body_fp,
            provider_fp: String::new(),
            resolution_fp: String::new(),
        };
        recompute_c_fps(&mut ext);
        return Ok(ext);
    }

    let has_unsupported_lexing = lex.is_none_or(|l| {
        l.has_line_continuation || l.has_trigraph_or_digraph || l.has_unterminated_literal_or_comment
    });

    let Some(tree) = parse_c_tree(parser_opt, source_bytes) else {
        let mut ext = CFileExtraction {
            rel_path: norm_path,
            module_name,
            admission_rule_ver: C_ADMISSION_RULE_VER,
            is_header,
            is_admitted: true,
            parse_status: CParseStatus::Failed,
            parse_error_count: 1,
            has_top_level_parse_error: true,
            has_unsupported_lexing,
            has_pragma_once: false,
            canonical_include_guard: None,
            symbols: Vec::new(),
            func_defs: Vec::new(),
            top_level_items: Vec::new(),
            call_sites: Vec::new(),
            referenced_idents: Vec::new(),
            body_fp,
            provider_fp: String::new(),
            resolution_fp: String::new(),
        };
        recompute_c_fps(&mut ext);
        return Ok(ext);
    };

    if let Some(scratch) = scratch.as_deref_mut() {
        admit_syntax(scratch, &tree)?;
    }
    extract_c_file_from_tree_inner(
        &norm_path,
        &module_name,
        is_header,
        has_unsupported_lexing,
        source_bytes,
        &tree,
        body_fp,
        scratch,
    )
}

fn extract_c_file_from_tree_inner(
    norm_path: &str,
    module_name: &str,
    is_header: bool,
    has_unsupported_lexing: bool,
    source_bytes: &[u8],
    tree: &Tree,
    body_fp: String,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<CFileExtraction, ResourceBudgetError> {
    let root = tree.root_node();
    let (parse_error_count, has_top_level_parse_error) = count_parse_errors(root);
    let parse_status = if parse_error_count == 0 {
        CParseStatus::Ok
    } else {
        CParseStatus::PartialError
    };

    let canonical_include_guard = if is_header {
        detect_canonical_include_guard(root, source_bytes)
    } else {
        None
    };

    // Determine ordered top-level AST nodes to process (unwrap canonical guard body if present),
    // and record ONLY the exact byte spans of the validated canonical guard directives.
    let guard_node = canonical_include_guard.as_ref().and_then(|_| {
        let mut cursor = root.walk();
        let guard = root.children(&mut cursor)
            .find(|child| child.kind() == "preproc_ifdef");
        guard
    });
    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let top_count = if exact { guard_node.unwrap_or(root).named_child_count() } else { 0 };
    let mut top_nodes = reserve_extraction_rows(scratch.as_deref_mut(), top_count, "c-extraction-top-nodes")?;
    // The validated guard contributes its opening name, definition and closing directive.
    let mut excluded_guard_spans = reserve_extraction_rows(
        scratch.as_deref_mut(), if guard_node.is_some() && exact { 3 } else { 0 }, "c-extraction-guard-spans",
    )?;
    if let Some(ref guard_name) = canonical_include_guard {
        if let Some(ifdef_node) = guard_node {
            if let Some(name_node) = ifdef_node.child_by_field_name("name") {
                excluded_guard_spans.push((ifdef_node.start_byte(), name_node.end_byte()));
            }
            let name_id = ifdef_node.child_by_field_name("name").map(|n| n.id());
            let mut skipped_guard_def = false;
            let mut icur = ifdef_node.walk();
            for ch in ifdef_node.named_children(&mut icur) {
                if Some(ch.id()) == name_id || ch.kind() == "comment" {
                    continue;
                }
                if !skipped_guard_def
                    && ch.kind() == "preproc_def"
                    && ch
                        .child_by_field_name("name")
                        .is_some_and(|n| node_text(n, source_bytes).trim() == guard_name)
                {
                    skipped_guard_def = true;
                    excluded_guard_spans.push((ch.start_byte(), ch.end_byte()));
                    continue;
                }
                top_nodes.push(ch);
            }
            let mut all_cur = ifdef_node.walk();
            if let Some(last_ch) = ifdef_node.children(&mut all_cur).last() {
                if last_ch.kind() == "#endif" {
                    excluded_guard_spans.push((last_ch.start_byte(), last_ch.end_byte()));
                }
            }
        }
    } else {
        let mut rcur = root.walk();
        for ch in root.named_children(&mut rcur) {
            if ch.kind() != "comment" {
                top_nodes.push(ch);
            }
        }
    }

    let (referenced_idents, ident_lex_incomplete) =
        collect_c_referenced_idents(source_bytes, &excluded_guard_spans);
    let has_unsupported_lexing = has_unsupported_lexing || ident_lex_incomplete;

    let mut has_pragma_once = false;
    let mut raw_syms: Vec<RawCSymbol> = Vec::new();
    let mut top_level_items: Vec<CTopLevelItem> = Vec::new();
    let (function_sites, call_expressions) = if exact {
        const CENSUS: &str = "c-extraction-census";
        (
            count_extraction_sites(root, |kind| kind == "function_definition", CENSUS)?,
            count_extraction_sites(root, |kind| kind == "call_expression", CENSUS)?,
        )
    } else {
        (0, 0)
    };
    let mut func_defs = reserve_extraction_rows(scratch.as_deref_mut(), function_sites, "c-extraction-bodies")?;
    let mut call_sites = reserve_extraction_rows(scratch.as_deref_mut(), call_expressions, "c-extraction-calls")?;

    for node in top_nodes {
        process_top_level_node(
            node,
            norm_path,
            source_bytes,
            false,
            &mut has_pragma_once,
            &mut raw_syms,
            &mut top_level_items,
            &mut func_defs,
            &mut call_sites,
        );
    }

    // Assign canonical SymbolKeys and AST-v2 fingerprints (reusing the same single-parse Tree!).
    let mut sig_candidates = reserve_extraction_rows(
        scratch.as_deref_mut(), raw_syms.len(), "c-extraction-signatures",
    )?;
    sig_candidates.extend(raw_syms.iter().map(|rs| SigCandidate {
        group_key: (None, rs.name.clone(), rs.kind.clone()),
        always_hash: rs.is_conditional,
        full_sig: format!("{}:{}", rs.kind, rs.name),
    }));
    let assigned = assign_sig_hashes_admitted(&sig_candidates, scratch.as_deref_mut())?;

    let mut symbols = reserve_extraction_rows(
        scratch.as_deref_mut(), raw_syms.len(), "c-extraction-symbols",
    )?;
    let mut cursor = root.walk();
    let mut hash_buf = reserve_extraction_rows(
        scratch.as_deref_mut(), crate::ast_v2::BOUNDED_HASH_BUF_CAP, "c-extraction-hash",
    )?;

    for (idx, rs) in raw_syms.into_iter().enumerate() {
        let (mut sig_hash, mut is_ordinal) = assigned[idx].clone();
        if rs.is_conditional && !is_ordinal {
            // Conditional singletons must still carry an ordinal discriminator so they are never DurableCanonical.
            sig_hash = sig_hash.map(|h| format!("{h}_1"));
            is_ordinal = true;
        }
        let identity_stability = if is_ordinal {
            IrIdentityStability::SnapshotOrdinalOnly
        } else {
            IrIdentityStability::DurableCanonical
        };
        let key = SymbolKey {
            rel_path: norm_path.to_string(),
            container: None,
            name: rs.name.clone(),
            kind: rs.kind.clone(),
            sig_hash,
        };
        let fingerprint = if !rs.has_parse_error {
            find_node_by_span(root, rs.walk_node_start, rs.walk_node_end).and_then(|wn| {
                compute_c_ast_v2_reusing(wn, source_bytes, &mut cursor, &mut hash_buf).ok()
            })
        } else {
            None
        };
        symbols.push(CSymbol {
            key,
            name: rs.name.clone(),
            qualified_name: rs.name,
            kind: rs.kind,
            start_line: rs.start_line,
            end_line: rs.end_line,
            header_start_byte: rs.header_start_byte,
            decl_start_byte: rs.decl_start_byte,
            decl_end_byte: rs.decl_end_byte,
            stmt_end_byte: rs.stmt_end_byte,
            name_start_byte: rs.name_start_byte,
            name_end_byte: rs.name_end_byte,
            identity_stability,
            has_parse_error: rs.has_parse_error,
            fingerprint,
            is_conditional: rs.is_conditional,
        });
    }

    let mut ext = CFileExtraction {
        rel_path: norm_path.to_string(),
        module_name: module_name.to_string(),
        admission_rule_ver: C_ADMISSION_RULE_VER,
        is_header,
        is_admitted: true,
        parse_status,
        parse_error_count,
        has_top_level_parse_error,
        has_unsupported_lexing,
        has_pragma_once,
        canonical_include_guard,
        symbols,
        func_defs,
        top_level_items,
        call_sites,
        referenced_idents,
        body_fp,
        provider_fp: String::new(),
        resolution_fp: String::new(),
    };
    recompute_c_fps(&mut ext);
    Ok(ext)
}

fn collect_c_referenced_idents(
    source: &[u8],
    excluded_spans: &[(usize, usize)],
) -> (Vec<String>, bool) {
    let mut idents = BTreeSet::new();
    let mut lex_incomplete = false;
    let n = source.len();
    let mut i = 0usize;

    let in_excluded = |pos: usize| -> Option<usize> {
        for &(s, e) in excluded_spans {
            if pos >= s && pos < e {
                return Some(e);
            }
        }
        None
    };

    while i < n {
        if let Some(end) = in_excluded(i) {
            i = end;
            continue;
        }
        let b = source[i];
        if b == 0 || b >= 0x80 {
            lex_incomplete = true;
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < n && (source[i + 1] == b'\n' || (source[i + 1] == b'\r' && i + 2 < n && source[i + 2] == b'\n')) {
            lex_incomplete = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < n && source[i + 1] == b'/' {
            i += 2;
            while i < n && source[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && source[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < n {
                if source[i] == b'*' && source[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                lex_incomplete = true;
                break;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let mut closed = false;
            while i < n {
                let c = source[i];
                if c == b'\\' {
                    if i + 1 < n {
                        i += 2;
                        continue;
                    }
                    lex_incomplete = true;
                    break;
                }
                if c == b'\n' {
                    lex_incomplete = true;
                    break;
                }
                if c == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                lex_incomplete = true;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (source[i].is_ascii_alphanumeric() || source[i] == b'_') && in_excluded(i).is_none() {
                i += 1;
            }
            if let Ok(tok) = std::str::from_utf8(&source[start..i]) {
                idents.insert(tok.to_string());
            }
            continue;
        }
        if b.is_ascii_digit() {
            i += 1;
            while i < n && (source[i].is_ascii_alphanumeric() || source[i] == b'_' || source[i] == b'.') {
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    (idents.into_iter().collect(), lex_incomplete)
}

fn find_node_by_span<'a>(root: Node<'a>, start: usize, end: usize) -> Option<Node<'a>> {
    let mut cur = root;
    loop {
        if cur.start_byte() == start && cur.end_byte() == end {
            return Some(cur);
        }
        let mut w = cur.walk();
        let mut next = None;
        for ch in cur.children(&mut w) {
            if ch.start_byte() <= start && ch.end_byte() >= end {
                next = Some(ch);
                break;
            }
        }
        cur = next?;
    }
}

#[allow(clippy::too_many_arguments)]
fn process_top_level_node(
    node: Node<'_>,
    norm_path: &str,
    source_bytes: &[u8],
    is_conditional: bool,
    has_pragma_once: &mut bool,
    raw_syms: &mut Vec<RawCSymbol>,
    top_level_items: &mut Vec<CTopLevelItem>,
    func_defs: &mut Vec<CFuncDefInfo>,
    call_sites: &mut Vec<CCallSite>,
) {
    let line = (node.start_position().row as u32) + 1;
    let start_byte = node.start_byte();

    match node.kind() {
        "preproc_include" => {
            let path_node = node.child_by_field_name("path");
            let kind = match path_node {
                Some(pn) if pn.kind() == "string_literal" => {
                    let raw_lit = node_text(pn, source_bytes);
                    if let Some(raw_inner) = parse_quoted_include_literal(raw_lit) {
                        let resolved_rel = resolve_relative_include_path(norm_path, &raw_inner);
                        CIncludeKind::Quoted {
                            raw: raw_inner,
                            resolved_rel,
                        }
                    } else {
                        CIncludeKind::MacroGenerated {
                            raw: raw_lit.trim().to_string(),
                        }
                    }
                }
                Some(pn) if pn.kind() == "system_lib_string" => {
                    let raw = node_text(pn, source_bytes).trim().to_string();
                    CIncludeKind::AngleBracket { raw }
                }
                Some(pn) => CIncludeKind::MacroGenerated {
                    raw: node_text(pn, source_bytes).trim().to_string(),
                },
                None => CIncludeKind::MacroGenerated {
                    raw: node_text(node, source_bytes).trim().to_string(),
                },
            };
            top_level_items.push(CTopLevelItem::Include(CIncludeSite {
                kind,
                line,
                start_byte,
                is_conditional,
            }));
        }
        "preproc_def" | "preproc_function_def" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, source_bytes).trim().to_string())
                .unwrap_or_default();
            if !name.is_empty() {
                top_level_items.push(CTopLevelItem::NonGuardMacroDef {
                    name,
                    is_function_like: node.kind() == "preproc_function_def",
                    line,
                    start_byte,
                });
            }
        }
        "preproc_call" => {
            let dir = node
                .child_by_field_name("directive")
                .map(|n| node_text(n, source_bytes).trim())
                .unwrap_or("");
            let arg = node
                .child_by_field_name("argument")
                .map(|n| node_text(n, source_bytes).trim())
                .unwrap_or("");
            if !is_conditional && is_pragma_once(dir, arg) {
                *has_pragma_once = true;
            } else if dir == "#undef" {
                let target = arg.split_ascii_whitespace().next().unwrap_or("").to_string();
                top_level_items.push(CTopLevelItem::Undef {
                    name: target,
                    line,
                    start_byte,
                });
            } else {
                top_level_items.push(CTopLevelItem::UnknownDirective {
                    raw: node_text(node, source_bytes).trim().to_string(),
                    line,
                    start_byte,
                });
            }
        }
        "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else" => {
            let mut macro_names = BTreeSet::new();
            let mut decl_names = BTreeSet::new();
            collect_conditional_macro_and_decl_names(
                node,
                source_bytes,
                &mut macro_names,
                &mut decl_names,
            );
            top_level_items.push(CTopLevelItem::NonGuardConditional {
                start_byte,
                end_byte: node.end_byte(),
                line,
                macro_names: macro_names.into_iter().collect(),
                decl_names: decl_names.into_iter().collect(),
            });
            // Also extract physical symbols inside conditional branches marked `is_conditional = true`
            // (so physical symbols exist with SnapshotOrdinalOnly, never DurableCanonical).
            extract_conditional_descendants(
                node,
                norm_path,
                source_bytes,
                has_pragma_once,
                raw_syms,
                top_level_items,
                func_defs,
                call_sites,
            );
        }
        "function_definition" => {
            let (storage, has_unsupported_attr) = extract_storage_and_attrs(node, source_bytes);
            let mut has_kr_decls = false;
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "declaration" {
                    has_kr_decls = true;
                    break;
                }
            }
            let has_err = has_subtree_error(node);
            if let (Some(ret_type_node), Some(decl_root)) = (
                node.child_by_field_name("type"),
                node.child_by_field_name("declarator"),
            ) {
                let mut shadows = Vec::new();
                extract_tag_or_typedef_symbols(
                    ret_type_node,
                    source_bytes,
                    is_conditional,
                    raw_syms,
                    &mut shadows,
                );
                for (sname, sbyte) in shadows {
                    top_level_items.push(CTopLevelItem::OrdinaryShadow {
                        name: sname,
                        start_byte: sbyte,
                    });
                }
                if let Some(ext_decl) = unwrap_func_declarator(
                    decl_root,
                    ret_type_node,
                    node,
                    has_kr_decls,
                    source_bytes,
                ) {
                    let symbol_idx = raw_syms.len();
                    let func_def_idx = func_defs.len();
                    let end_line = (node.end_position().row as u32) + 1;
                    let decl_end_byte = decl_root.end_byte();
                    raw_syms.push(RawCSymbol {
                        name: ext_decl.name.clone(),
                        kind: "function".to_string(),
                        start_line: line,
                        end_line,
                        header_start_byte: start_byte,
                        decl_start_byte: start_byte,
                        decl_end_byte,
                        stmt_end_byte: node.end_byte(),
                        name_start_byte: ext_decl.name_node.start_byte(),
                        name_end_byte: ext_decl.name_node.end_byte(),
                        has_parse_error: has_err,
                        is_conditional,
                        walk_node_start: node.start_byte(),
                        walk_node_end: node.end_byte(),
                    });
                    let mut has_body_preproc_hazard = subtree_has_preproc_hazard(node);
                    collect_body_calls(
                        node,
                        func_def_idx,
                        symbol_idx,
                        source_bytes,
                        call_sites,
                        &mut has_body_preproc_hazard,
                    );
                    func_defs.push(CFuncDefInfo {
                        symbol_idx,
                        name: ext_decl.name,
                        storage,
                        sig: ext_decl.sig,
                        has_unsupported_attr,
                        start_byte,
                        end_byte: node.end_byte(),
                        line,
                        is_conditional,
                        has_parse_error: has_err,
                        has_body_preproc_hazard,
                    });
                    top_level_items.push(CTopLevelItem::FuncDef(func_def_idx));
                    return;
                }
            }
            top_level_items.push(CTopLevelItem::UnsupportedTopLevel { line, start_byte });
        }
        "declaration" => {
            let (storage, has_unsupported_attr) = extract_storage_and_attrs(node, source_bytes);
            let has_err = has_subtree_error(node);
            if let Some(ret_type_node) = node.child_by_field_name("type") {
                let mut shadows = Vec::new();
                extract_tag_or_typedef_symbols(
                    ret_type_node,
                    source_bytes,
                    is_conditional,
                    raw_syms,
                    &mut shadows,
                );
                for (sname, sbyte) in shadows {
                    top_level_items.push(CTopLevelItem::OrdinaryShadow {
                        name: sname,
                        start_byte: sbyte,
                    });
                }
                let mut dcur = node.walk();
                let decls: Vec<Node<'_>> =
                    node.children_by_field_name("declarator", &mut dcur).collect();
                for d in decls {
                    if d.kind() == "init_declarator" {
                        if let Some(inner) = d.child_by_field_name("declarator") {
                            let mut names = Vec::new();
                            collect_ordinary_declarator_names(inner, source_bytes, &mut names);
                            for name in names {
                                top_level_items.push(CTopLevelItem::OrdinaryShadow {
                                    name,
                                    start_byte: d.start_byte(),
                                });
                            }
                        }
                        continue;
                    }
                    if let Some(ext_decl) =
                        unwrap_func_declarator(d, ret_type_node, node, false, source_bytes)
                    {
                        top_level_items.push(CTopLevelItem::FuncDecl(CFuncDeclInfo {
                            name: ext_decl.name,
                            storage,
                            sig: ext_decl.sig,
                            has_unsupported_attr,
                            line,
                            start_byte: d.start_byte(),
                            is_conditional,
                            has_parse_error: has_err,
                        }));
                    } else {
                        let mut names = Vec::new();
                        collect_ordinary_declarator_names(d, source_bytes, &mut names);
                        for name in names {
                            top_level_items.push(CTopLevelItem::OrdinaryShadow {
                                name,
                                start_byte: d.start_byte(),
                            });
                        }
                    }
                }
                if subtree_has_preproc_hazard(node) {
                    top_level_items.push(CTopLevelItem::UnsupportedTopLevel { line, start_byte });
                }
            } else {
                top_level_items.push(CTopLevelItem::UnsupportedTopLevel { line, start_byte });
            }
        }
        "type_definition" | "struct_specifier" | "union_specifier" | "enum_specifier" => {
            let mut shadows = Vec::new();
            extract_tag_or_typedef_symbols(
                node,
                source_bytes,
                is_conditional,
                raw_syms,
                &mut shadows,
            );
            for (sname, sbyte) in shadows {
                top_level_items.push(CTopLevelItem::OrdinaryShadow {
                    name: sname,
                    start_byte: sbyte,
                });
            }
            if subtree_has_preproc_hazard(node) {
                top_level_items.push(CTopLevelItem::UnsupportedTopLevel { line, start_byte });
            }
        }
        "ERROR" | "MISSING" | "linkage_specification" | "expression_statement" => {
            top_level_items.push(CTopLevelItem::UnsupportedTopLevel { line, start_byte });
        }
        _ => {
            top_level_items.push(CTopLevelItem::UnsupportedTopLevel { line, start_byte });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_conditional_descendants(
    cond_node: Node<'_>,
    norm_path: &str,
    source_bytes: &[u8],
    has_pragma_once: &mut bool,
    raw_syms: &mut Vec<RawCSymbol>,
    top_level_items: &mut Vec<CTopLevelItem>,
    func_defs: &mut Vec<CFuncDefInfo>,
    call_sites: &mut Vec<CCallSite>,
) {
    let name_id = cond_node.child_by_field_name("name").map(|n| n.id());
    let cond_id = cond_node.child_by_field_name("condition").map(|n| n.id());
    let mut cur = cond_node.walk();
    for ch in cond_node.named_children(&mut cur) {
        if Some(ch.id()) == name_id || Some(ch.id()) == cond_id || ch.kind() == "comment" {
            continue;
        }
        if matches!(
            ch.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        ) {
            extract_conditional_descendants(
                ch,
                norm_path,
                source_bytes,
                has_pragma_once,
                raw_syms,
                top_level_items,
                func_defs,
                call_sites,
            );
        } else {
            process_top_level_node(
                ch,
                norm_path,
                source_bytes,
                true,
                has_pragma_once,
                raw_syms,
                top_level_items,
                func_defs,
                call_sites,
            );
        }
    }
}

fn hash_simple_type(h: &mut blake3::Hasher, ty: &CSimpleType) {
    h.update(&[ty.base as u8, u8::from(ty.base_const), u8::from(ty.base_volatile)]);
    h.update(&(ty.ptr_quals.len() as u32).to_le_bytes());
    h.update(&ty.ptr_quals);
}

fn hash_sig_status(h: &mut blake3::Hasher, sig: &CSigStatus) {
    match sig {
        CSigStatus::Supported {
            ret,
            params,
            is_variadic,
        } => {
            h.update(&[1]);
            hash_simple_type(h, ret);
            h.update(&[u8::from(*is_variadic)]);
            h.update(&(params.len() as u32).to_le_bytes());
            for p in params {
                hash_simple_type(h, p);
            }
        }
        CSigStatus::Unsupported { reason } => {
            h.update(&[0]);
            h.update(&(reason.len() as u32).to_le_bytes());
            h.update(reason.as_bytes());
        }
    }
}

pub fn recompute_c_provider_fp(ext: &CFileExtraction) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"c-prov-fp-v3\0");
    h.update(&(ext.rel_path.len() as u32).to_le_bytes());
    h.update(ext.rel_path.as_bytes());
    h.update(&ext.admission_rule_ver.to_le_bytes());
    h.update(&[
        u8::from(ext.is_header),
        u8::from(ext.is_admitted),
        ext.parse_status as u8,
        u8::from(ext.has_top_level_parse_error),
        u8::from(ext.has_unsupported_lexing),
        u8::from(ext.has_pragma_once),
    ]);
    if let Some(g) = &ext.canonical_include_guard {
        h.update(&[1]);
        h.update(&(g.len() as u32).to_le_bytes());
        h.update(g.as_bytes());
    } else {
        h.update(&[0]);
    }
    h.update(&(ext.symbols.len() as u32).to_le_bytes());
    for s in &ext.symbols {
        let ck = s.key.to_canonical_string();
        h.update(&(ck.len() as u32).to_le_bytes());
        h.update(ck.as_bytes());
        h.update(&[
            u8::from(s.identity_stability == IrIdentityStability::DurableCanonical),
            u8::from(s.has_parse_error),
            u8::from(s.is_conditional),
        ]);
    }
    h.update(&(ext.top_level_items.len() as u32).to_le_bytes());
    for item in &ext.top_level_items {
        match item {
            CTopLevelItem::Include(inc) => {
                h.update(&[1, u8::from(inc.is_conditional)]);
                match &inc.kind {
                    CIncludeKind::Quoted { raw, resolved_rel } => {
                        h.update(&[1]);
                        h.update(&(raw.len() as u32).to_le_bytes());
                        h.update(raw.as_bytes());
                        if let Some(r) = resolved_rel {
                            h.update(&[1]);
                            h.update(&(r.len() as u32).to_le_bytes());
                            h.update(r.as_bytes());
                        } else {
                            h.update(&[0]);
                        }
                    }
                    CIncludeKind::AngleBracket { raw } => {
                        h.update(&[2]);
                        h.update(&(raw.len() as u32).to_le_bytes());
                        h.update(raw.as_bytes());
                    }
                    CIncludeKind::MacroGenerated { raw } => {
                        h.update(&[3]);
                        h.update(&(raw.len() as u32).to_le_bytes());
                        h.update(raw.as_bytes());
                    }
                }
            }
            CTopLevelItem::NonGuardMacroDef {
                name,
                is_function_like,
                ..
            } => {
                h.update(&[2, u8::from(*is_function_like)]);
                h.update(&(name.len() as u32).to_le_bytes());
                h.update(name.as_bytes());
            }
            CTopLevelItem::Undef { name, .. } => {
                h.update(&[3]);
                h.update(&(name.len() as u32).to_le_bytes());
                h.update(name.as_bytes());
            }
            CTopLevelItem::UnknownDirective { raw, .. } => {
                h.update(&[4]);
                h.update(&(raw.len() as u32).to_le_bytes());
                h.update(raw.as_bytes());
            }
            CTopLevelItem::NonGuardConditional {
                macro_names,
                decl_names,
                ..
            } => {
                h.update(&[5]);
                h.update(&(macro_names.len() as u32).to_le_bytes());
                for m in macro_names {
                    h.update(&(m.len() as u32).to_le_bytes());
                    h.update(m.as_bytes());
                }
                h.update(&(decl_names.len() as u32).to_le_bytes());
                for d in decl_names {
                    h.update(&(d.len() as u32).to_le_bytes());
                    h.update(d.as_bytes());
                }
            }
            CTopLevelItem::FuncDecl(fd) => {
                h.update(&[
                    6,
                    fd.storage as u8,
                    u8::from(fd.has_unsupported_attr),
                    u8::from(fd.is_conditional),
                    u8::from(fd.has_parse_error),
                ]);
                h.update(&(fd.name.len() as u32).to_le_bytes());
                h.update(fd.name.as_bytes());
                hash_sig_status(&mut h, &fd.sig);
            }
            CTopLevelItem::FuncDef(idx) => {
                h.update(&[7]);
                if let Some(fd) = ext.func_defs.get(*idx) {
                    h.update(&[
                        fd.storage as u8,
                        u8::from(fd.has_unsupported_attr),
                        u8::from(fd.is_conditional),
                        u8::from(fd.has_parse_error),
                        u8::from(fd.has_body_preproc_hazard),
                    ]);
                    h.update(&(fd.name.len() as u32).to_le_bytes());
                    h.update(fd.name.as_bytes());
                    hash_sig_status(&mut h, &fd.sig);
                }
            }
            CTopLevelItem::OrdinaryShadow { name, .. } => {
                h.update(&[8]);
                h.update(&(name.len() as u32).to_le_bytes());
                h.update(name.as_bytes());
            }
            CTopLevelItem::UnsupportedTopLevel { .. } => {
                h.update(&[9]);
            }
        }
    }
    h.update(&(ext.referenced_idents.len() as u32).to_le_bytes());
    for id in &ext.referenced_idents {
        h.update(&(id.len() as u32).to_le_bytes());
        h.update(id.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

pub fn recompute_c_resolution_fp(ext: &CFileExtraction) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"c-res-fp-v3\0");
    h.update(ext.provider_fp.as_bytes());
    h.update(ext.body_fp.as_bytes());
    h.update(&(ext.call_sites.len() as u32).to_le_bytes());
    for cs in &ext.call_sites {
        h.update(&[
            u8::from(matches!(cs.kind, CCallKind::DirectIdent(_))),
            u8::from(cs.shadowed_by_local),
            u8::from(cs.shadowed_by_block_func_decl),
            u8::from(cs.has_prior_body_preproc_hazard),
            u8::from(cs.has_generic_in_expr),
            u8::from(cs.has_parse_error),
        ]);
        h.update(&(cs.arg_count as u32).to_le_bytes());
        h.update(&(cs.args.len() as u32).to_le_bytes());
        for arg in &cs.args {
            match arg {
                CCallArg::ExactScalarType(ty) => {
                    h.update(&[1]);
                    hash_simple_type(&mut h, ty);
                }
                CCallArg::OrdinaryStringLiteral => {
                    h.update(&[2]);
                }
                CCallArg::Unsupported => {
                    h.update(&[0]);
                }
            }
        }
        h.update(&(cs.raw_target.len() as u32).to_le_bytes());
        h.update(cs.raw_target.as_bytes());
        h.update(&cs.line.to_le_bytes());
        h.update(&(cs.enclosing_call_targets.len() as u32).to_le_bytes());
        for enc in &cs.enclosing_call_targets {
            h.update(&(enc.len() as u32).to_le_bytes());
            h.update(enc.as_bytes());
        }
    }
    for s in &ext.symbols {
        if let Some(fp) = &s.fingerprint {
            let fs = fp.as_storage_string();
            h.update(&(fs.len() as u32).to_le_bytes());
            h.update(fs.as_bytes());
        } else {
            h.update(&0u32.to_le_bytes());
        }
    }
    h.finalize().to_hex().to_string()
}

pub fn recompute_c_fps(ext: &mut CFileExtraction) {
    ext.provider_fp = recompute_c_provider_fp(ext);
    ext.resolution_fp = recompute_c_resolution_fp(ext);
}
