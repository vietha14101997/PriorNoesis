//! Bounded Phase 2B.3 Checkpoint CS-B: C# Graph IR builder, project topology,
//! cross-file resolution, incremental updates, and CSIRV v2 rkyv cache codec.
//!
//! Workspace-root trust boundary (CS-B-C01 / D-CS-B3):
//! Static analysis inspects manifests only within the analyzed workspace root.
//! Ancestor `Directory.Build.props` / `Directory.Build.targets` outside the
//! analyzed workspace root lie outside the trust boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tree_sitter::{Node, Parser, Tree};

use crate::resource::ResourceBudgetError;
use crate::csharp_lang::{
    CSharpFileExtraction, CsPassMode, CsSymbol, CsTypeDeclConflict, CsTypeKind, CsVisibility,
    extract_csharp_file_from_tree, new_csharp_parser, normalize_csharp_rel_path, parse_csharp_tree,
};
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrIdentityStability, IrInvariantError, IrNode,
    IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference, framed_blake3_128_pair,
    verify_p1_ir_01_postcondition,
};
use crate::ir_cache::{
    ExportedPartitionFile, HydratedPartitionFile, IrCacheError, decode_rkyv, encode_rkyv,
};
use crate::scanner::CSHARP_SEMANTICS_COMPAT_VER;
use crate::{FileCapability, RelationKind};

const CSHARP_IR_CACHE_MAGIC: &[u8; 8] = b"CSIRV\0\0\0";
const CSHARP_IR_CACHE_FORMAT_VER: u32 = 2;
const CSHARP_IR_CACHE_HEADER_LEN: usize = 12;

// ============================================================================
// Single-parse auxiliary extraction (D-CS-B1 Option B1)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrNamespaceBlock {
    pub fqn: String,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrUsingEntry {
    pub raw_target: String,
    pub alias: Option<String>,
    pub is_static: bool,
    pub is_global: bool,
    pub scope_start_byte: usize,
    pub scope_end_byte: usize,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrLocalBarrier {
    pub name: String,
    pub decl_byte: usize,
    pub scope_start_byte: usize,
    pub scope_end_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrVarBinding {
    pub owner_type_fqn: Option<String>,
    pub name: String,
    pub raw_type: String,
    pub decl_byte: usize,
    pub scope_start_byte: usize,
    pub scope_end_byte: usize,
    pub is_member: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrTypeRefEvent {
    pub enclosing_symbol: Option<String>,
    pub raw_type: String,
    pub base_name: String,
    pub qualifier: Option<String>,
    pub generic_arity: usize,
    pub is_global_qualified: bool,
    pub line: u32,
    pub byte_offset: usize,
    pub isolated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CsIrArgKind {
    IntLitDecimal(i128),
    LongLit(i128),
    UIntLit(u64),
    ULongLit(u64),
    BoolLit,
    StringLit,
    CharLit,
    FloatLit,
    DoubleLit,
    DecimalLit,
    NullLit,
    Ident(String),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum CsIrReceiverKind {
    Unqualified,
    This,
    Base,
    GlobalQualified,
    Ident(String),
    Chain(Vec<String>),
    ObjectCreation(String),
    Complex,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrCallEvent {
    pub enclosing_symbol: Option<String>,
    pub receiver: CsIrReceiverKind,
    pub method_name: String,
    pub type_arg_count: usize,
    pub arg_modes: Vec<u8>,
    pub arg_kinds: Vec<CsIrArgKind>,
    pub has_named_arg: bool,
    pub is_object_creation: bool,
    pub raw_target: String,
    pub line: u32,
    pub byte_offset: usize,
    pub isolated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CsIrAuxExtraction {
    pub namespace_blocks: Vec<CsIrNamespaceBlock>,
    pub usings: Vec<CsIrUsingEntry>,
    pub barriers: Vec<CsIrLocalBarrier>,
    pub var_bindings: Vec<CsIrVarBinding>,
    pub type_refs: Vec<CsIrTypeRefEvent>,
    pub calls: Vec<CsIrCallEvent>,
    pub isolated_ranges: Vec<(usize, usize)>,
    pub incomplete_using_context: bool,
    pub has_incomplete_global_using: bool,
    pub has_conditional_or_malformed_types: bool,
    pub csb_provider_fp: String,
    pub csb_file_resolution_fp: String,
}

fn decode_pass_mode(v: u8) -> CsPassMode {
    match v {
        1 => CsPassMode::Ref,
        2 => CsPassMode::Out,
        3 => CsPassMode::In,
        4 => CsPassMode::RefReadonly,
        _ => CsPassMode::Value,
    }
}

#[allow(dead_code)]
pub(crate) fn parse_csharp_file_for_ir(
    rel_path: &str,
    source_bytes: &[u8],
) -> (CSharpFileExtraction, CsIrAuxExtraction) {
    let mut parser = new_csharp_parser();
    parse_csharp_file_for_ir_with_parser(parser.as_mut(), rel_path, source_bytes)
}

fn parse_csharp_file_for_ir_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> (CSharpFileExtraction, CsIrAuxExtraction) {
    let tree = parse_csharp_tree(parser_opt, source_bytes);
    let extract = extract_csharp_file_from_tree(rel_path, source_bytes, tree.as_ref());
    let aux = extract_csb_aux(&extract, source_bytes, tree.as_ref());
    (extract, aux)
}

fn node_text(node: Node<'_>, src: &[u8]) -> String {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .trim_start_matches('\u{FEFF}')
        .trim()
        .to_string()
}

fn is_isolated_byte(byte_pos: usize, isolated_ranges: &[(usize, usize)]) -> bool {
    isolated_ranges
        .iter()
        .any(|(s, e)| byte_pos >= *s && byte_pos < *e)
}

fn collect_isolated_ranges(node: Node<'_>, out: &mut Vec<(usize, usize)>) {
    let kind = node.kind();
    if kind == "preproc_if"
        || kind == "preproc_elif"
        || kind == "preproc_else"
        || kind == "ERROR"
        || node.is_error()
        || node.is_missing()
    {
        out.push((node.start_byte(), node.end_byte()));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_isolated_ranges(child, out);
    }
}

fn sym_canonical_key(sym: &CsSymbol) -> String {
    sym.key.to_canonical_string()
}

fn find_enclosing_symbol(extract: &CSharpFileExtraction, byte_pos: usize) -> Option<String> {
    let mut best: Option<(&CsSymbol, usize)> = None;
    for sym in &extract.symbols {
        if byte_pos >= sym.decl_start_byte && byte_pos <= sym.stmt_end_byte {
            let span = sym.stmt_end_byte.saturating_sub(sym.decl_start_byte);
            if best.is_none_or(|(_, bspan)| span < bspan) {
                best = Some((sym, span));
            }
        }
    }
    best.map(|(s, _)| sym_canonical_key(s))
}

fn enclosing_type_fqn_at_byte(extract: &CSharpFileExtraction, byte_pos: usize) -> Option<String> {
    let mut best: Option<(&CsSymbol, usize)> = None;
    for sym in &extract.symbols {
        if sym.type_meta.is_some()
            && byte_pos >= sym.decl_start_byte
            && byte_pos <= sym.stmt_end_byte
        {
            let span = sym.stmt_end_byte - sym.decl_start_byte;
            if best.is_none_or(|(_, bspan)| span < bspan) {
                best = Some((sym, span));
            }
        }
    }
    best.map(|(s, _)| s.qualified_name.clone())
}

fn extract_name_and_arity(raw: &str) -> (Option<String>, String, usize, bool) {
    let mut s = raw.trim();
    let mut is_global = false;
    if let Some(rest) = s.strip_prefix("global::") {
        is_global = true;
        s = rest.trim();
    }
    while let Some(rest) = s.strip_suffix('?') {
        s = rest.trim();
    }
    while let Some(rest) = s.strip_suffix(']') {
        if let Some(idx) = rest.rfind('[') {
            s = rest[..idx].trim();
        } else {
            break;
        }
    }
    let mut arity = 0usize;
    let base_full = if s.ends_with('>') {
        if let Some(open_idx) = find_matching_angle_open(s) {
            let inner = &s[open_idx + 1..s.len() - 1];
            arity = count_top_level_commas(inner) + 1;
            s[..open_idx].trim()
        } else {
            s
        }
    } else {
        s
    };
    if let Some(dot_idx) = base_full.rfind('.') {
        let qual = base_full[..dot_idx].trim().to_string();
        let name = base_full[dot_idx + 1..].trim().to_string();
        (Some(qual), name, arity, is_global)
    } else {
        (None, base_full.to_string(), arity, is_global)
    }
}

fn find_matching_angle_open(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    for i in (0..bytes.len()).rev() {
        match bytes[i] {
            b'>' => depth += 1,
            b'<' => {
                if depth == 1 {
                    return Some(i);
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    None
}

fn count_top_level_commas(s: &str) -> usize {
    let mut depth = 0usize;
    let mut count = 0usize;
    for b in s.bytes() {
        match b {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' | b')' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => count += 1,
            _ => {}
        }
    }
    count
}

fn parse_receiver_chain(node: Node<'_>, src: &[u8]) -> CsIrReceiverKind {
    match node.kind() {
        "this_expression" | "this" => CsIrReceiverKind::This,
        "base_expression" | "base" => CsIrReceiverKind::Base,
        "identifier" => CsIrReceiverKind::Ident(node_text(node, src)),
        "alias_qualified_name" => CsIrReceiverKind::GlobalQualified,
        "object_creation_expression" => {
            if let Some(ty) = node.child_by_field_name("type") {
                CsIrReceiverKind::ObjectCreation(node_text(ty, src))
            } else {
                CsIrReceiverKind::Complex
            }
        }
        "parenthesized_expression" => {
            if let Some(inner) = node.named_child(0) {
                parse_receiver_chain(inner, src)
            } else {
                CsIrReceiverKind::Complex
            }
        }
        "member_access_expression" => {
            let mut parts = Vec::new();
            let mut cur = node;
            loop {
                if cur.kind() == "member_access_expression" {
                    if let Some(name) = cur.child_by_field_name("name") {
                        parts.push(node_text(name, src));
                    }
                    if let Some(expr) = cur.child_by_field_name("expression") {
                        cur = expr;
                        continue;
                    }
                } else if cur.kind() == "identifier" {
                    parts.push(node_text(cur, src));
                } else {
                    return CsIrReceiverKind::Complex;
                }
                break;
            }
            parts.reverse();
            if parts.len() == 1 {
                CsIrReceiverKind::Ident(parts.remove(0))
            } else if !parts.is_empty() {
                CsIrReceiverKind::Chain(parts)
            } else {
                CsIrReceiverKind::Complex
            }
        }
        _ => CsIrReceiverKind::Complex,
    }
}

fn parse_decimal_int_literal(raw: &str) -> Option<(u128, bool, bool)> {
    let s = raw.trim();
    if s.starts_with("0x") || s.starts_with("0X") || s.starts_with("0b") || s.starts_with("0B") {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let (digits, has_u, has_l) =
        if let Some(d) = lower.strip_suffix("ul").or_else(|| lower.strip_suffix("lu")) {
            (d, true, true)
        } else if let Some(d) = lower.strip_suffix('u') {
            (d, true, false)
        } else if let Some(d) = lower.strip_suffix('l') {
            (d, false, true)
        } else {
            (lower.as_str(), false, false)
        };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let clean = digits.replace('_', "");
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = clean.parse::<u128>().ok()?;
    Some((val, has_u, has_l))
}

fn classify_arg_expr(node: Node<'_>, src: &[u8]) -> CsIrArgKind {
    if node.has_error() || node.is_missing() {
        return CsIrArgKind::Unknown;
    }
    let k = node.kind();
    let txt = node_text(node, src);
    match k {
        "integer_literal" => match parse_decimal_int_literal(&txt) {
            Some((v, false, false)) => {
                if v <= i32::MAX as u128 {
                    CsIrArgKind::IntLitDecimal(v as i128)
                } else if v <= u32::MAX as u128 {
                    CsIrArgKind::UIntLit(v as u64)
                } else if v <= i64::MAX as u128 {
                    CsIrArgKind::LongLit(v as i128)
                } else if v <= u64::MAX as u128 {
                    CsIrArgKind::ULongLit(v as u64)
                } else {
                    CsIrArgKind::Unknown
                }
            }
            Some((v, true, false)) => {
                if v <= u32::MAX as u128 {
                    CsIrArgKind::UIntLit(v as u64)
                } else if v <= u64::MAX as u128 {
                    CsIrArgKind::ULongLit(v as u64)
                } else {
                    CsIrArgKind::Unknown
                }
            }
            Some((v, false, true)) => {
                if v <= i64::MAX as u128 {
                    CsIrArgKind::LongLit(v as i128)
                } else if v <= u64::MAX as u128 {
                    CsIrArgKind::ULongLit(v as u64)
                } else {
                    CsIrArgKind::Unknown
                }
            }
            Some((v, true, true)) => {
                if v <= u64::MAX as u128 {
                    CsIrArgKind::ULongLit(v as u64)
                } else {
                    CsIrArgKind::Unknown
                }
            }
            None => CsIrArgKind::Unknown,
        },
        "prefix_unary_expression" => {
            // Inspect AST operator '-' and direct integer_literal child rather than raw text slicing.
            let is_minus = node.child(0).is_some_and(|op| op.kind() == "-");
            let operand = if is_minus && node.named_child_count() == 1 {
                node.named_child(0)
            } else {
                None
            };
            let Some(op_node) = operand else {
                return CsIrArgKind::Unknown;
            };
            if op_node.kind() != "integer_literal" || op_node.has_error() || op_node.is_missing() {
                return CsIrArgKind::Unknown;
            }
            let op_txt = node_text(op_node, src);
            match parse_decimal_int_literal(&op_txt) {
                Some((v, false, false)) => {
                    if v <= i32::MIN.unsigned_abs() as u128 {
                        CsIrArgKind::IntLitDecimal(-(v as i128))
                    } else if v <= i64::MIN.unsigned_abs() as u128 {
                        CsIrArgKind::LongLit(-(v as i128))
                    } else {
                        CsIrArgKind::Unknown
                    }
                }
                Some((v, false, true)) => {
                    if v <= i64::MIN.unsigned_abs() as u128 {
                        CsIrArgKind::LongLit(-(v as i128))
                    } else {
                        CsIrArgKind::Unknown
                    }
                }
                _ => CsIrArgKind::Unknown,
            }
        }
        "real_literal" => {
            let lower = txt.trim().to_ascii_lowercase();
            if lower.ends_with('f') {
                CsIrArgKind::FloatLit
            } else if lower.ends_with('m') {
                CsIrArgKind::DecimalLit
            } else {
                CsIrArgKind::DoubleLit
            }
        }
        "boolean_literal" => CsIrArgKind::BoolLit,
        "string_literal" | "interpolated_string_expression" | "verbatim_string_literal" => {
            CsIrArgKind::StringLit
        }
        "character_literal" => CsIrArgKind::CharLit,
        "null_literal" => CsIrArgKind::NullLit,
        "identifier" => CsIrArgKind::Ident(txt),
        _ => CsIrArgKind::Unknown,
    }
}

fn parse_arguments(arg_list: Node<'_>, src: &[u8]) -> (Vec<u8>, Vec<CsIrArgKind>, bool) {
    let mut modes = Vec::new();
    let mut kinds = Vec::new();
    let mut has_named = false;
    let mut cursor = arg_list.walk();
    for child in arg_list.children(&mut cursor) {
        if child.kind() == "argument" {
            if child.child_by_field_name("name").is_some() {
                has_named = true;
            }
            let mut mode = 0u8;
            let mut expr_kind = CsIrArgKind::Unknown;
            let mut acur = child.walk();
            for sub in child.children(&mut acur) {
                match sub.kind() {
                    "ref" => mode = 1,
                    "out" => mode = 2,
                    "in" => mode = 3,
                    ":" => {}
                    "identifier" if node_text(sub, src) == "ref" => mode = 1,
                    _ => {
                        let t = node_text(sub, src);
                        if t == "ref" {
                            mode = 1;
                        } else if t == "out" {
                            mode = 2;
                        } else if t == "in" {
                            mode = 3;
                        } else if sub.is_named()
                            && child.child_by_field_name("name").is_none_or(|n| n.id() != sub.id())
                        {
                            expr_kind = classify_arg_expr(sub, src);
                        }
                    }
                }
            }
            modes.push(mode);
            kinds.push(expr_kind);
        }
    }
    (modes, kinds, has_named)
}

fn walk_aux(
    node: Node<'_>,
    src: &[u8],
    extract: &CSharpFileExtraction,
    isolated_ranges: &[(usize, usize)],
    ns_stack: &mut Vec<String>,
    active_file_scoped_ns_start: &mut Option<usize>,
    aux: &mut CsIrAuxExtraction,
) {
    let kind = node.kind();
    let start_b = node.start_byte();
    let end_b = node.end_byte();
    let isolated = is_isolated_byte(start_b, isolated_ranges);

    match kind {
        "namespace_declaration" | "file_scoped_namespace_declaration" => {
            if isolated || node.has_error() {
                aux.has_conditional_or_malformed_types = true;
                aux.incomplete_using_context = true;
            }
            if kind == "file_scoped_namespace_declaration" {
                if active_file_scoped_ns_start.is_some() {
                    aux.has_conditional_or_malformed_types = true;
                    aux.incomplete_using_context = true;
                } else {
                    *active_file_scoped_ns_start = Some(start_b);
                }
            } else if active_file_scoped_ns_start.is_some() {
                aux.has_conditional_or_malformed_types = true;
                aux.incomplete_using_context = true;
            }
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src))
                .unwrap_or_default();
            let fqn = if ns_stack.is_empty() {
                name.clone()
            } else {
                format!("{}.{}", ns_stack.join("."), name)
            };
            if !fqn.is_empty() {
                let effective_end = if kind == "file_scoped_namespace_declaration" {
                    src.len()
                } else {
                    end_b
                };
                aux.namespace_blocks.push(CsIrNamespaceBlock {
                    fqn: fqn.clone(),
                    start_byte: start_b,
                    end_byte: effective_end,
                });
                ns_stack.push(name);
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_aux(
                    child,
                    src,
                    extract,
                    isolated_ranges,
                    ns_stack,
                    active_file_scoped_ns_start,
                    aux,
                );
            }
            if !fqn.is_empty() && kind != "file_scoped_namespace_declaration" {
                ns_stack.pop();
            }
            return;
        }
        "class_declaration"
        | "struct_declaration"
        | "interface_declaration"
        | "record_declaration"
        | "enum_declaration"
        | "delegate_declaration" => {
            if isolated || node.has_error() {
                aux.has_conditional_or_malformed_types = true;
            }
        }
        "using_directive" => {
            if isolated || node.has_error() {
                aux.incomplete_using_context = true;
                let text = node_text(node, src);
                if text.starts_with("global") || text.contains("global ") {
                    aux.has_incomplete_global_using = true;
                }
            } else {
                let mut is_global = false;
                let mut is_static = false;
                let mut is_unsafe = false;
                let mut has_equals = false;
                let mut alias = node.child_by_field_name("name").map(|n| node_text(n, src));
                let mut target_node: Option<Node<'_>> = None;
                let mut ucur = node.walk();
                for ch in node.children(&mut ucur) {
                    let ck = ch.kind();
                    if !ch.is_named() {
                        match ck {
                            "global" => is_global = true,
                            "static" => is_static = true,
                            "unsafe" => is_unsafe = true,
                            "=" => has_equals = true,
                            _ => {}
                        }
                    } else if ck != "comment"
                        && Some(ch.id()) != node.child_by_field_name("name").map(|n| n.id())
                    {
                        target_node = Some(ch);
                    }
                }
                if has_equals && alias.is_none() {
                    let mut c2 = node.walk();
                    alias = node
                        .children(&mut c2)
                        .find(|c| c.kind() == "identifier")
                        .map(|c| node_text(c, src));
                } else if !has_equals {
                    alias = None;
                }
                if is_unsafe
                    || (is_global && (!ns_stack.is_empty() || active_file_scoped_ns_start.is_some()))
                {
                    aux.incomplete_using_context = true;
                    if is_global {
                        aux.has_incomplete_global_using = true;
                    }
                }
                let raw_target = target_node
                    .map(|t| node_text(t, src))
                    .unwrap_or_default();
                let (scope_start_byte, scope_end_byte) = if is_global {
                    (0, src.len())
                } else if node.parent().is_some_and(|p| p.kind() == "compilation_unit") {
                    if let Some(fs_start) = *active_file_scoped_ns_start {
                        if start_b >= fs_start {
                            (fs_start, src.len())
                        } else {
                            (0, src.len())
                        }
                    } else {
                        (0, src.len())
                    }
                } else if let Some(p) = node.parent() {
                    (p.start_byte(), p.end_byte())
                } else {
                    (0, src.len())
                };
                aux.usings.push(CsIrUsingEntry {
                    raw_target,
                    alias,
                    is_static,
                    is_global,
                    scope_start_byte,
                    scope_end_byte,
                    line: node.start_position().row as u32 + 1,
                });
            }
        }
        "parameter" => {
            let ty_raw = node
                .child_by_field_name("type")
                .map(|t| node_text(t, src))
                .unwrap_or_default();
            if let Some(name_node) = node.child_by_field_name("name") {
                let pname = node_text(name_node, src);
                let mut scope_node = node.parent();
                while let Some(p) = scope_node {
                    if matches!(
                        p.kind(),
                        "method_declaration"
                            | "constructor_declaration"
                            | "local_function_statement"
                            | "lambda_expression"
                            | "class_declaration"
                            | "struct_declaration"
                            | "record_declaration"
                    ) {
                        aux.barriers.push(CsIrLocalBarrier {
                            name: pname.clone(),
                            decl_byte: start_b,
                            scope_start_byte: p.start_byte(),
                            scope_end_byte: p.end_byte(),
                        });
                        if !ty_raw.is_empty() {
                            aux.var_bindings.push(CsIrVarBinding {
                                owner_type_fqn: enclosing_type_fqn_at_byte(extract, start_b),
                                name: pname.clone(),
                                raw_type: ty_raw.clone(),
                                decl_byte: start_b,
                                scope_start_byte: p.start_byte(),
                                scope_end_byte: p.end_byte(),
                                is_member: false,
                            });
                        }
                        break;
                    }
                    scope_node = p.parent();
                }
            }
            if let Some(ty_node) = node.child_by_field_name("type") {
                let raw = node_text(ty_node, src);
                let (qualifier, base_name, generic_arity, is_global_qualified) =
                    extract_name_and_arity(&raw);
                aux.type_refs.push(CsIrTypeRefEvent {
                    enclosing_symbol: find_enclosing_symbol(extract, start_b),
                    raw_type: raw,
                    base_name,
                    qualifier,
                    generic_arity,
                    is_global_qualified,
                    line: ty_node.start_position().row as u32 + 1,
                    byte_offset: ty_node.start_byte(),
                    isolated,
                });
            }
        }
        "lambda_expression" => {
            if let Some(pnode) = node.child_by_field_name("parameters") {
                if pnode.kind() == "identifier" {
                    aux.barriers.push(CsIrLocalBarrier {
                        name: node_text(pnode, src),
                        decl_byte: pnode.start_byte(),
                        scope_start_byte: start_b,
                        scope_end_byte: end_b,
                    });
                }
            }
        }
        "local_function_statement" => {
            if let Some(id) = node.child_by_field_name("name") {
                let block_scope = node
                    .parent()
                    .map(|p| (p.start_byte(), p.end_byte()))
                    .unwrap_or((start_b, src.len()));
                aux.barriers.push(CsIrLocalBarrier {
                    name: node_text(id, src),
                    decl_byte: start_b,
                    scope_start_byte: block_scope.0,
                    scope_end_byte: block_scope.1,
                });
            }
        }
        "local_declaration_statement" | "for_statement" | "using_statement" => {
            let block_scope = if kind == "local_declaration_statement" {
                node.parent()
                    .map(|p| (p.start_byte(), p.end_byte()))
                    .unwrap_or((start_b, src.len()))
            } else {
                (start_b, end_b)
            };
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "variable_declaration" {
                    let mut raw_ty = child
                        .child_by_field_name("type")
                        .map(|t| node_text(t, src))
                        .unwrap_or_default();
                    if let Some(ty_node) = child.child_by_field_name("type") {
                        if raw_ty != "var" && !raw_ty.is_empty() {
                            let (qualifier, base_name, generic_arity, is_global_qualified) =
                                extract_name_and_arity(&raw_ty);
                            aux.type_refs.push(CsIrTypeRefEvent {
                                enclosing_symbol: find_enclosing_symbol(extract, start_b),
                                raw_type: raw_ty.clone(),
                                base_name,
                                qualifier,
                                generic_arity,
                                is_global_qualified,
                                line: ty_node.start_position().row as u32 + 1,
                                byte_offset: ty_node.start_byte(),
                                isolated,
                            });
                        }
                    }
                    let mut vcur = child.walk();
                    for vsub in child.children(&mut vcur) {
                        if vsub.kind() == "variable_declarator" {
                            if raw_ty == "var" {
                                // Check for `var x = new Type(...)`
                                let mut icur = vsub.walk();
                                for ich in vsub.children(&mut icur) {
                                    if ich.kind() == "equals_value_clause" {
                                        if let Some(obj) = ich.named_child(0) {
                                            if obj.kind() == "object_creation_expression" {
                                                if let Some(tn) = obj.child_by_field_name("type") {
                                                    raw_ty = node_text(tn, src);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(id) = vsub.child_by_field_name("name") {
                                let vname = node_text(id, src);
                                aux.barriers.push(CsIrLocalBarrier {
                                    name: vname.clone(),
                                    decl_byte: vsub.start_byte(),
                                    scope_start_byte: block_scope.0,
                                    scope_end_byte: block_scope.1,
                                });
                                if raw_ty != "var" && !raw_ty.is_empty() {
                                    aux.var_bindings.push(CsIrVarBinding {
                                        owner_type_fqn: enclosing_type_fqn_at_byte(extract, start_b),
                                        name: vname,
                                        raw_type: raw_ty.clone(),
                                        decl_byte: vsub.start_byte(),
                                        scope_start_byte: block_scope.0,
                                        scope_end_byte: block_scope.1,
                                        is_member: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        "declaration_expression" | "declaration_pattern" => {
            if let Some(id) = node.child_by_field_name("name") {
                let scope = node
                    .parent()
                    .and_then(|p| p.parent())
                    .map(|p| (p.start_byte(), p.end_byte()))
                    .unwrap_or((start_b, src.len()));
                aux.barriers.push(CsIrLocalBarrier {
                    name: node_text(id, src),
                    decl_byte: start_b,
                    scope_start_byte: scope.0,
                    scope_end_byte: scope.1,
                });
            }
        }
        "foreach_statement" => {
            if let Some(left) = node.child_by_field_name("left") {
                aux.barriers.push(CsIrLocalBarrier {
                    name: node_text(left, src),
                    decl_byte: left.start_byte(),
                    scope_start_byte: start_b,
                    scope_end_byte: end_b,
                });
            }
        }
        "catch_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                if let Some(catch_clause) = node.parent() {
                    aux.barriers.push(CsIrLocalBarrier {
                        name: node_text(name_node, src),
                        decl_byte: name_node.start_byte(),
                        scope_start_byte: catch_clause.start_byte(),
                        scope_end_byte: catch_clause.end_byte(),
                    });
                }
            }
        }
        "field_declaration" => {
            let owner_fqn = enclosing_type_fqn_at_byte(extract, start_b);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "variable_declaration" {
                    if let Some(ty_node) = child.child_by_field_name("type") {
                        let raw = node_text(ty_node, src);
                        if raw != "void" && raw != "var" && !raw.is_empty() {
                            let (qualifier, base_name, generic_arity, is_global_qualified) =
                                extract_name_and_arity(&raw);
                            aux.type_refs.push(CsIrTypeRefEvent {
                                enclosing_symbol: find_enclosing_symbol(extract, start_b),
                                raw_type: raw.clone(),
                                base_name,
                                qualifier,
                                generic_arity,
                                is_global_qualified,
                                line: ty_node.start_position().row as u32 + 1,
                                byte_offset: ty_node.start_byte(),
                                isolated,
                            });
                            let mut vcur = child.walk();
                            for vsub in child.children(&mut vcur) {
                                if vsub.kind() == "variable_declarator" {
                                    if let Some(id) = vsub.child_by_field_name("name") {
                                        aux.var_bindings.push(CsIrVarBinding {
                                            owner_type_fqn: owner_fqn.clone(),
                                            name: node_text(id, src),
                                            raw_type: raw.clone(),
                                            decl_byte: start_b,
                                            scope_start_byte: 0,
                                            scope_end_byte: src.len(),
                                            is_member: true,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "property_declaration" => {
            if let Some(ty_node) = node.child_by_field_name("type") {
                let raw = node_text(ty_node, src);
                if raw != "void" && raw != "var" && !raw.is_empty() {
                    let (qualifier, base_name, generic_arity, is_global_qualified) =
                        extract_name_and_arity(&raw);
                    aux.type_refs.push(CsIrTypeRefEvent {
                        enclosing_symbol: find_enclosing_symbol(extract, start_b),
                        raw_type: raw.clone(),
                        base_name,
                        qualifier,
                        generic_arity,
                        is_global_qualified,
                        line: ty_node.start_position().row as u32 + 1,
                        byte_offset: ty_node.start_byte(),
                        isolated,
                    });
                    if let Some(id) = node.child_by_field_name("name") {
                        aux.var_bindings.push(CsIrVarBinding {
                            owner_type_fqn: enclosing_type_fqn_at_byte(extract, start_b),
                            name: node_text(id, src),
                            raw_type: raw,
                            decl_byte: start_b,
                            scope_start_byte: 0,
                            scope_end_byte: src.len(),
                            is_member: true,
                        });
                    }
                }
            }
        }
        "method_declaration" => {
            if let Some(ty_node) = node.child_by_field_name("returns") {
                let raw = node_text(ty_node, src);
                if raw != "void" && raw != "var" && !raw.is_empty() {
                    let (qualifier, base_name, generic_arity, is_global_qualified) =
                        extract_name_and_arity(&raw);
                    aux.type_refs.push(CsIrTypeRefEvent {
                        enclosing_symbol: find_enclosing_symbol(extract, start_b),
                        raw_type: raw,
                        base_name,
                        qualifier,
                        generic_arity,
                        is_global_qualified,
                        line: ty_node.start_position().row as u32 + 1,
                        byte_offset: ty_node.start_byte(),
                        isolated,
                    });
                }
            }
        }
        "invocation_expression" => {
            let enclosing = find_enclosing_symbol(extract, start_b);
            let func_node = node.child_by_field_name("function");
            let args_node = node.child_by_field_name("arguments");
            let (arg_modes, arg_kinds, has_named_arg) = args_node
                .map(|a| parse_arguments(a, src))
                .unwrap_or_default();
            if let Some(fnode) = func_node {
                let raw_target = node_text(fnode, src);
                let (receiver, method_name, type_arg_count) = match fnode.kind() {
                    "identifier" => (CsIrReceiverKind::Unqualified, node_text(fnode, src), 0),
                    "generic_name" => {
                        let name = fnode
                            .child_by_field_name("name")
                            .or_else(|| fnode.named_child(0))
                            .map(|n| node_text(n, src))
                            .unwrap_or_else(|| raw_target.clone());
                        let (_, _, arity, _) = extract_name_and_arity(&raw_target);
                        (CsIrReceiverKind::Unqualified, name, arity)
                    }
                    "member_access_expression" => {
                        let recv = fnode
                            .child_by_field_name("expression")
                            .map(|e| parse_receiver_chain(e, src))
                            .unwrap_or(CsIrReceiverKind::Complex);
                        let mnode = fnode.child_by_field_name("name");
                        let (mname, arity) = if let Some(mn) = mnode {
                            let mraw = node_text(mn, src);
                            let (_, base, arity, _) = extract_name_and_arity(&mraw);
                            (base, arity)
                        } else {
                            (raw_target.clone(), 0)
                        };
                        (recv, mname, arity)
                    }
                    _ => (CsIrReceiverKind::Complex, raw_target.clone(), 0),
                };
                aux.calls.push(CsIrCallEvent {
                    enclosing_symbol: enclosing,
                    receiver,
                    method_name,
                    type_arg_count,
                    arg_modes,
                    arg_kinds,
                    has_named_arg,
                    is_object_creation: false,
                    raw_target,
                    line: node.start_position().row as u32 + 1,
                    byte_offset: start_b,
                    isolated,
                });
            }
        }
        "object_creation_expression" => {
            if let Some(ty_node) = node.child_by_field_name("type") {
                let raw = node_text(ty_node, src);
                let (qualifier, base_name, generic_arity, is_global_qualified) =
                    extract_name_and_arity(&raw);
                let enclosing = find_enclosing_symbol(extract, start_b);
                aux.type_refs.push(CsIrTypeRefEvent {
                    enclosing_symbol: enclosing.clone(),
                    raw_type: raw.clone(),
                    base_name: base_name.clone(),
                    qualifier: qualifier.clone(),
                    generic_arity,
                    is_global_qualified,
                    line: ty_node.start_position().row as u32 + 1,
                    byte_offset: ty_node.start_byte(),
                    isolated,
                });
                let (arg_modes, arg_kinds, has_named_arg) = node
                    .child_by_field_name("arguments")
                    .map(|a| parse_arguments(a, src))
                    .unwrap_or_default();
                let recv = if is_global_qualified {
                    CsIrReceiverKind::GlobalQualified
                } else if let Some(q) = qualifier {
                    CsIrReceiverKind::Ident(q)
                } else {
                    CsIrReceiverKind::Unqualified
                };
                aux.calls.push(CsIrCallEvent {
                    enclosing_symbol: enclosing,
                    receiver: recv,
                    method_name: base_name,
                    type_arg_count: generic_arity,
                    arg_modes,
                    arg_kinds,
                    has_named_arg,
                    is_object_creation: true,
                    raw_target: raw,
                    line: node.start_position().row as u32 + 1,
                    byte_offset: start_b,
                    isolated,
                });
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_aux(
            child,
            src,
            extract,
            isolated_ranges,
            ns_stack,
            active_file_scoped_ns_start,
            aux,
        );
    }
}

fn extract_csb_aux(
    extract: &CSharpFileExtraction,
    source_bytes: &[u8],
    tree: Option<&Tree>,
) -> CsIrAuxExtraction {
    let mut aux = CsIrAuxExtraction::default();
    let mut isolated_ranges = Vec::new();
    if let Some(t) = tree {
        let root = t.root_node();
        collect_isolated_ranges(root, &mut isolated_ranges);
        let mut ns_stack = Vec::new();
        let mut active_file_scoped_ns_start = None;
        walk_aux(
            root,
            source_bytes,
            extract,
            &isolated_ranges,
            &mut ns_stack,
            &mut active_file_scoped_ns_start,
            &mut aux,
        );
    }
    aux.isolated_ranges = isolated_ranges;

    if extract.has_extern_alias
        || extract.usings.iter().any(|u| u.is_unsupported_alias)
        || tree.is_none()
    {
        aux.incomplete_using_context = true;
    }

    // Provider surface fingerprint (excludes method body calls/local barriers so body-only edits
    // trigger 0 dependent reresolves).
    let mut ph = blake3::Hasher::new();
    ph.update(b"csb-prov-fp-v1\0");
    ph.update(extract.resolution_fp.as_bytes());
    ph.update(&[
        aux.incomplete_using_context as u8,
        aux.has_incomplete_global_using as u8,
        aux.has_conditional_or_malformed_types as u8,
    ]);
    for u in &aux.usings {
        if u.is_global {
            ph.update(b"gu:");
            ph.update(u.raw_target.as_bytes());
            if let Some(a) = &u.alias {
                ph.update(a.as_bytes());
            }
        }
    }
    for b in &aux.var_bindings {
        if b.is_member {
            ph.update(b"mv:");
            ph.update(b.name.as_bytes());
            ph.update(b.raw_type.as_bytes());
        }
    }
    aux.csb_provider_fp = ph.finalize().to_hex().to_string();

    // Complete file resolution fingerprint (all consumer-relevant metadata).
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"csb-res-fp-v1\0");
    hasher.update(aux.csb_provider_fp.as_bytes());
    hasher.update(extract.body_fp.as_bytes());
    hasher.update(&(aux.namespace_blocks.len() as u64).to_le_bytes());
    for nb in &aux.namespace_blocks {
        hasher.update(nb.fqn.as_bytes());
        hasher.update(&nb.start_byte.to_le_bytes());
        hasher.update(&nb.end_byte.to_le_bytes());
    }
    hasher.update(&(aux.usings.len() as u64).to_le_bytes());
    for u in &aux.usings {
        hasher.update(u.raw_target.as_bytes());
        hasher.update(&[u.is_static as u8, u.is_global as u8]);
        hasher.update(&u.scope_start_byte.to_le_bytes());
        hasher.update(&u.scope_end_byte.to_le_bytes());
        if let Some(a) = &u.alias {
            hasher.update(a.as_bytes());
        }
    }
    hasher.update(&(aux.barriers.len() as u64).to_le_bytes());
    for b in &aux.barriers {
        hasher.update(b.name.as_bytes());
        hasher.update(&b.decl_byte.to_le_bytes());
    }
    hasher.update(&(aux.var_bindings.len() as u64).to_le_bytes());
    for vb in &aux.var_bindings {
        hasher.update(vb.name.as_bytes());
        hasher.update(vb.raw_type.as_bytes());
        hasher.update(&[vb.is_member as u8]);
    }
    hasher.update(&(aux.type_refs.len() as u64).to_le_bytes());
    for tr in &aux.type_refs {
        hasher.update(tr.raw_type.as_bytes());
        hasher.update(&[tr.isolated as u8]);
    }
    hasher.update(&(aux.calls.len() as u64).to_le_bytes());
    for c in &aux.calls {
        hasher.update(c.raw_target.as_bytes());
        hasher.update(&c.arg_modes);
        hasher.update(&[c.has_named_arg as u8, c.is_object_creation as u8, c.isolated as u8]);
    }
    aux.csb_file_resolution_fp = hasher.finalize().to_hex().to_string();
    aux
}

// ============================================================================
// Project Topology & Fail-Closed XML Parser (CS-B-C01, D-CS-1, D-CS-4, D-CS-B3)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
enum CsProjectStatus {
    Valid,
    UnsupportedUnbounded(String),
    FailClosedDirectoryBuild(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsProjectInfo {
    csproj_path: String,
    project_dir: String,
    status: CsProjectStatus,
    enable_default_compile_items: bool,
    compile_includes: Vec<String>,
    compile_removes: Vec<String>,
    project_references: Vec<String>,
    manifest_fp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CsProjectTopology {
    projects: BTreeMap<String, CsProjectInfo>,
    file_to_project: BTreeMap<String, String>,
    file_block_reason: BTreeMap<String, String>,
    workspace_has_unbounded: bool,
    topology_fp: String,
}

#[inline]
fn has_csproj_filename(fname: &str) -> bool {
    let b = fname.as_bytes();
    b.len() > 7 && b[b.len() - 7..].eq_ignore_ascii_case(b".csproj")
}

pub(crate) fn is_csharp_manifest_rel_path(rel_path: &str) -> bool {
    let norm = normalize_csharp_rel_path(rel_path);
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    file_name.eq_ignore_ascii_case("Directory.Build.props")
        || file_name.eq_ignore_ascii_case("Directory.Build.targets")
        || has_csproj_filename(file_name)
}

pub(crate) fn is_csharp_bin_or_obj_rel_path(
    rel_path: &str,
    all_manifests: &BTreeMap<String, Vec<u8>>,
) -> bool {
    let norm = normalize_csharp_rel_path(rel_path);
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    for (idx, seg) in parts.iter().enumerate().take(parts.len() - 1) {
        if *seg == "bin" || *seg == "obj" {
            let parent_dir = if idx == 0 {
                String::new()
            } else {
                parts[..idx].join("/")
            };
            let has_csproj = all_manifests.keys().any(|m| {
                let mn = normalize_csharp_rel_path(m);
                let m_fname = Path::new(&mn)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if !has_csproj_filename(m_fname) {
                    return false;
                }
                let mdir = Path::new(&mn)
                    .parent()
                    .and_then(|p| p.to_str())
                    .unwrap_or("");
                mdir == parent_dir
            });
            if has_csproj {
                return true;
            }
        }
    }
    false
}

fn has_msbuild_wildcards_or_vars(s: &str) -> bool {
    s.contains('*')
        || s.contains('?')
        || s.contains("$(")
        || s.contains("@(")
        || s.contains("%(")
}

fn is_valid_xml_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn parse_xml_attributes(mut s: &str) -> Result<Vec<(String, String)>, String> {
    let mut attrs = Vec::new();
    let mut seen_lower = BTreeSet::new();
    loop {
        s = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if s.is_empty() {
            break;
        }
        let name_end = s
            .find(|c: char| c.is_ascii_whitespace() || c == '=')
            .ok_or_else(|| "malformed XML attribute without '='".to_string())?;
        let attr_name = &s[..name_end];
        if !is_valid_xml_name(attr_name) {
            return Err(format!("invalid XML attribute name `{attr_name}`"));
        }
        let lower_name = attr_name.to_ascii_lowercase();
        if !seen_lower.insert(lower_name) {
            return Err(format!("duplicate XML attribute `{attr_name}`"));
        }
        s = s[name_end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
        if !s.starts_with('=') {
            return Err(format!("expected '=' after XML attribute `{attr_name}`"));
        }
        s = s[1..].trim_start_matches(|c: char| c.is_ascii_whitespace());
        let quote = s
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| format!("expected quoted value for XML attribute `{attr_name}`"))?;
        s = &s[1..];
        let end_q = s
            .find(quote)
            .ok_or_else(|| format!("unterminated XML attribute `{attr_name}`"))?;
        let val = &s[..end_q];
        if val.contains('<') || val.contains('&') {
            return Err(format!("unsupported '<' or '&' in XML attribute `{attr_name}`"));
        }
        attrs.push((attr_name.to_string(), val.to_string()));
        s = &s[end_q + 1..];
        if !s.is_empty() && !s.chars().next().is_some_and(|c| c.is_ascii_whitespace()) {
            return Err(format!("missing whitespace after XML attribute `{attr_name}`"));
        }
    }
    Ok(attrs)
}

type ParsedXmlStartTag = (String, Vec<(String, String)>, bool);

fn parse_xml_start_tag_body(body: &str) -> Result<ParsedXmlStartTag, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("empty XML tag".to_string());
    }
    let (self_closing, core) = if let Some(c) = trimmed.strip_suffix('/') {
        (true, c.trim_end())
    } else {
        (false, trimmed)
    };
    let (name, attrs_str) = match core.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&core[..idx], &core[idx..]),
        None => (core, ""),
    };
    if !is_valid_xml_name(name) {
        return Err(format!("invalid XML tag name `{name}`"));
    }
    let attrs = parse_xml_attributes(attrs_str)?;
    Ok((name.to_string(), attrs, self_closing))
}

fn find_tag_close_outside_quotes(rest: &str) -> Result<usize, String> {
    let bytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'<' => {
                return Err("unexpected '<' inside XML tag".to_string());
            }
            None if b == b'>' => return Ok(i),
            None => {}
        }
    }
    Err("unclosed XML tag".to_string())
}

fn normalize_joined_rel_path(base_dir: &str, rel_ref: &str) -> Option<String> {
    let trimmed = rel_ref.trim();
    if trimmed.is_empty()
        || trimmed.contains(';')
        || trimmed.contains('\0')
        || trimmed.contains(':')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || has_msbuild_wildcards_or_vars(trimmed)
    {
        return None;
    }
    let cleaned = trimmed.replace('\\', "/");
    let mut stack: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in cleaned.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return None;
    }
    Some(stack.join("/"))
}

fn fail_proj(
    norm_csproj: String,
    project_dir: String,
    status: CsProjectStatus,
    manifest_fp: String,
) -> CsProjectInfo {
    CsProjectInfo {
        csproj_path: norm_csproj,
        project_dir,
        status,
        enable_default_compile_items: false,
        compile_includes: Vec::new(),
        compile_removes: Vec::new(),
        project_references: Vec::new(),
        manifest_fp,
    }
}

fn is_allowed_csproj_sdk(sdk: &str) -> bool {
    matches!(
        sdk.trim().to_ascii_lowercase().as_str(),
        "microsoft.net.sdk"
            | "microsoft.net.sdk.web"
            | "microsoft.net.sdk.worker"
            | "microsoft.net.sdk.razor"
            | "microsoft.net.sdk.blazorwebassembly"
    )
}

#[derive(Debug, Clone)]
enum XmlCtx {
    Project,
    PropertyGroup,
    PropertyLeaf(String, String),
    ItemGroup,
    ItemLeaf(String),
}

fn parse_csproj_manifest(
    csproj_path: &str,
    bytes: &[u8],
    all_csproj_paths: &BTreeSet<String>,
    dir_build_dirs: &BTreeSet<String>,
    all_manifests: &BTreeMap<String, Vec<u8>>,
    source_paths: &BTreeSet<String>,
) -> CsProjectInfo {
    let norm_csproj = normalize_csharp_rel_path(csproj_path);
    let project_dir = Path::new(&norm_csproj)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .to_string();
    let manifest_fp = blake3::hash(bytes).to_hex().to_string();

    if let Some(reason) = check_dir_build_ancestry(&project_dir, dir_build_dirs) {
        return fail_proj(
            norm_csproj,
            project_dir,
            CsProjectStatus::FailClosedDirectoryBuild(reason),
            manifest_fp,
        );
    }

    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        return fail_proj(
            norm_csproj,
            project_dir,
            CsProjectStatus::UnsupportedUnbounded("non-UTF8 .csproj".to_string()),
            manifest_fp,
        );
    };

    let mut rest = raw_text.strip_prefix('\u{FEFF}').unwrap_or(raw_text);
    let mut saw_root = false;
    let mut finished_root = false;
    let mut saw_xml_decl = false;
    let mut enable_default_compile_items: Option<bool> = None;
    let mut compile_includes: Vec<String> = Vec::new();
    let mut compile_removes: Vec<String> = Vec::new();
    let mut seen_includes: BTreeSet<String> = BTreeSet::new();
    let mut seen_removes: BTreeSet<String> = BTreeSet::new();
    let mut project_references: Vec<String> = Vec::new();
    let mut seen_proj_refs: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<XmlCtx> = Vec::new();

    let fail = |msg: String| {
        fail_proj(
            norm_csproj.clone(),
            project_dir.clone(),
            CsProjectStatus::UnsupportedUnbounded(msg),
            manifest_fp.clone(),
        )
    };

    while !rest.is_empty() {
        if let Some(lt) = rest.find('<') {
            let text_seg = &rest[..lt];
            if text_seg.contains('&') {
                return fail("XML entity references unsupported in .csproj".to_string());
            }
            if !text_seg.trim().is_empty() {
                match stack.last_mut() {
                    Some(XmlCtx::PropertyLeaf(_, buf)) => buf.push_str(text_seg),
                    _ => {
                        return fail(
                            "unexpected non-whitespace XML text outside allowed property element"
                                .to_string(),
                        );
                    }
                }
            }
            rest = &rest[lt + 1..];
            if rest.starts_with("!--") {
                let comment_body = &rest[3..];
                let Some(end_c) = comment_body.find("-->") else {
                    return fail("unclosed XML comment in .csproj".to_string());
                };
                if comment_body[..end_c].contains("--") {
                    return fail("invalid '--' inside XML comment in .csproj".to_string());
                }
                rest = &comment_body[end_c + 3..];
                continue;
            }
            if rest.starts_with("![CDATA[") || rest.starts_with('!') {
                return fail("unsupported XML CDATA/DOCTYPE/declaration in .csproj".to_string());
            }
            if rest.starts_with('?') {
                let Some(end_pi) = rest[1..].find("?>") else {
                    return fail("unclosed XML processing instruction in .csproj".to_string());
                };
                let pi_body = rest[1..1 + end_pi].trim();
                if saw_root || saw_xml_decl || !pi_body.starts_with("xml") {
                    return fail("unsupported XML processing instruction in .csproj".to_string());
                }
                saw_xml_decl = true;
                rest = &rest[1 + end_pi + 2..];
                continue;
            }
            if rest.starts_with('/') {
                let Some(gt) = rest[1..].find('>') else {
                    return fail("unclosed XML closing tag in .csproj".to_string());
                };
                let close_name = rest[1..1 + gt].trim();
                rest = &rest[1 + gt + 1..];
                let Some(ctx) = stack.pop() else {
                    return fail(format!("unexpected closing tag </{close_name}>"));
                };
                let expected_name = match &ctx {
                    XmlCtx::Project => "Project",
                    XmlCtx::PropertyGroup => "PropertyGroup",
                    XmlCtx::PropertyLeaf(n, _) => n.as_str(),
                    XmlCtx::ItemGroup => "ItemGroup",
                    XmlCtx::ItemLeaf(n) => n.as_str(),
                };
                if close_name != expected_name {
                    return fail(format!(
                        "mismatched XML closing tag </{close_name}> (expected </{expected_name}>)"
                    ));
                }
                match ctx {
                    XmlCtx::Project => finished_root = true,
                    XmlCtx::PropertyLeaf(prop_name, buf) => {
                        let val = buf.trim();
                        if val.is_empty() || has_msbuild_wildcards_or_vars(val) {
                            return fail(format!(
                                "empty or dynamic <{prop_name}> value unsupported"
                            ));
                        }
                        match prop_name.as_str() {
                            "EnableDefaultCompileItems" | "EnableDefaultItems" => {
                                let b = if val.eq_ignore_ascii_case("true") {
                                    true
                                } else if val.eq_ignore_ascii_case("false") {
                                    false
                                } else {
                                    return fail(format!(
                                        "unsupported {prop_name} value: {val}"
                                    ));
                                };
                                if let Some(prev) = enable_default_compile_items {
                                    if prev != b {
                                        return fail(format!(
                                            "conflicting {prop_name} values in .csproj"
                                        ));
                                    }
                                }
                                enable_default_compile_items = Some(b);
                            }
                            "TargetFramework" => {
                                if val.contains(';') {
                                    return fail("multi-TargetFramework unsupported".to_string());
                                }
                            }
                            "ImplicitUsings" => {
                                if !(val.eq_ignore_ascii_case("disable")
                                    || val.eq_ignore_ascii_case("false"))
                                {
                                    return fail(format!(
                                        "ImplicitUsings={val} unsupported (only disable/false allowed)"
                                    ));
                                }
                            }
                            "OutputType" | "AssemblyName" | "RootNamespace" | "LangVersion"
                            | "Nullable" => {}
                            _ => {
                                return fail(format!(
                                    "unsupported MSBuild property <{prop_name}>"
                                ));
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            }

            // Opening or self-closing tag
            let gt = match find_tag_close_outside_quotes(rest) {
                Ok(i) => i,
                Err(e) => return fail(e),
            };
            let tag_body = &rest[..gt];
            rest = &rest[gt + 1..];
            let (tag_name, attrs, self_closing) = match parse_xml_start_tag_body(tag_body) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };

            if finished_root {
                return fail(format!("unexpected content after </Project>: <{tag_name}>"));
            }

            if stack.is_empty() {
                if saw_root || tag_name != "Project" {
                    return fail(format!("expected root <Project> element, got <{tag_name}>"));
                }
                saw_root = true;
                if attrs.len() != 1 || !attrs[0].0.eq_ignore_ascii_case("Sdk") {
                    return fail("Project must have only a single Sdk attribute".to_string());
                }
                if !is_allowed_csproj_sdk(&attrs[0].1) {
                    return fail(format!("unsupported Project Sdk=\"{}\"", attrs[0].1));
                }
                if self_closing {
                    finished_root = true;
                } else {
                    stack.push(XmlCtx::Project);
                }
                continue;
            }

            match stack.last() {
                Some(XmlCtx::Project) => {
                    if !attrs.is_empty() {
                        return fail(format!(
                            "attributes on <{tag_name}> unsupported (e.g. Condition)"
                        ));
                    }
                    match tag_name.as_str() {
                        "PropertyGroup" => {
                            if !self_closing {
                                stack.push(XmlCtx::PropertyGroup);
                            }
                        }
                        "ItemGroup" => {
                            if !self_closing {
                                stack.push(XmlCtx::ItemGroup);
                            }
                        }
                        other => {
                            return fail(format!("unsupported MSBuild element <{other}>"));
                        }
                    }
                }
                Some(XmlCtx::PropertyGroup) => {
                    if !attrs.is_empty() {
                        return fail(format!(
                            "attributes on property <{tag_name}> unsupported"
                        ));
                    }
                    if self_closing {
                        return fail(format!("empty <{tag_name}/> unsupported"));
                    }
                    if !matches!(
                        tag_name.as_str(),
                        "EnableDefaultCompileItems"
                            | "EnableDefaultItems"
                            | "TargetFramework"
                            | "ImplicitUsings"
                            | "OutputType"
                            | "AssemblyName"
                            | "RootNamespace"
                            | "LangVersion"
                            | "Nullable"
                    ) {
                        return fail(format!("unsupported MSBuild property <{tag_name}>"));
                    }
                    stack.push(XmlCtx::PropertyLeaf(tag_name, String::new()));
                }
                Some(XmlCtx::ItemGroup) => match tag_name.as_str() {
                    "Compile" => {
                        if attrs.len() != 1 {
                            return fail("<Compile> must have exactly one Include or Remove attribute".to_string());
                        }
                        let (aname, aval) = &attrs[0];
                        if aname.eq_ignore_ascii_case("Include") {
                            let Some(resolved) = normalize_joined_rel_path(&project_dir, aval) else {
                                return fail(format!("unsupported <Compile Include=\"{aval}\">"));
                            };
                            if !dir_is_ancestor(&project_dir, &resolved)
                                || !resolved.ends_with(".cs")
                                || is_csharp_bin_or_obj_rel_path(&resolved, all_manifests)
                                || !source_paths.contains(&resolved)
                            {
                                return fail(format!(
                                    "<Compile Include=\"{aval}\"> outside project, suppressed, or missing"
                                ));
                            }
                            if !seen_includes.insert(resolved.clone()) {
                                return fail(format!("duplicate <Compile Include=\"{aval}\">"));
                            }
                            compile_includes.push(resolved);
                        } else if aname.eq_ignore_ascii_case("Remove") {
                            let Some(resolved) = normalize_joined_rel_path(&project_dir, aval) else {
                                return fail(format!("unsupported <Compile Remove=\"{aval}\">"));
                            };
                            if !dir_is_ancestor(&project_dir, &resolved) {
                                return fail(format!(
                                    "<Compile Remove=\"{aval}\"> outside project directory"
                                ));
                            }
                            if seen_removes.insert(resolved.clone()) {
                                compile_removes.push(resolved);
                            }
                        } else {
                            return fail(format!("unsupported <Compile {aname}=...> attribute"));
                        }
                        if !self_closing {
                            stack.push(XmlCtx::ItemLeaf(tag_name));
                        }
                    }
                    "ProjectReference" => {
                        if attrs.len() != 1 || !attrs[0].0.eq_ignore_ascii_case("Include") {
                            return fail(
                                "<ProjectReference> must have only a single Include attribute"
                                    .to_string(),
                            );
                        }
                        let inc = &attrs[0].1;
                        let Some(target_csproj) = normalize_joined_rel_path(&project_dir, inc) else {
                            return fail(format!(
                                "unsupported ProjectReference Include=\"{inc}\""
                            ));
                        };
                        if target_csproj == norm_csproj || !all_csproj_paths.contains(&target_csproj) {
                            return fail(format!(
                                "missing or invalid ProjectReference target: {target_csproj}"
                            ));
                        }
                        if seen_proj_refs.insert(target_csproj.clone()) {
                            project_references.push(target_csproj);
                        }
                        if !self_closing {
                            stack.push(XmlCtx::ItemLeaf(tag_name));
                        }
                    }
                    other => {
                        return fail(format!("unsupported MSBuild item <{other}>"));
                    }
                },
                Some(XmlCtx::PropertyLeaf(parent, _)) | Some(XmlCtx::ItemLeaf(parent)) => {
                    return fail(format!(
                        "unsupported child element <{tag_name}> inside <{parent}>"
                    ));
                }
                None => unreachable!(),
            }
        } else {
            if rest.contains('&') {
                return fail("XML entity references unsupported in .csproj".to_string());
            }
            if !rest.trim().is_empty() {
                return fail("unexpected trailing non-whitespace text in .csproj".to_string());
            }
            break;
        }
    }

    if !saw_root || !finished_root || !stack.is_empty() {
        return fail("incomplete or unclosed XML in .csproj".to_string());
    }

    let enable_default = enable_default_compile_items.unwrap_or(true);
    if (enable_default && !compile_includes.is_empty())
        || (!enable_default && !compile_removes.is_empty())
    {
        return fail("mixed Compile Include and Remove/DefaultCompileItems unsupported".to_string());
    }

    CsProjectInfo {
        csproj_path: norm_csproj,
        project_dir,
        status: CsProjectStatus::Valid,
        enable_default_compile_items: enable_default,
        compile_includes,
        compile_removes,
        project_references,
        manifest_fp,
    }
}

fn dir_is_ancestor(ancestor_dir: &str, child_rel_path: &str) -> bool {
    if ancestor_dir.is_empty() {
        return true;
    }
    child_rel_path == ancestor_dir || child_rel_path.starts_with(&format!("{ancestor_dir}/"))
}

fn check_dir_build_ancestry(dir_or_file: &str, dir_build_dirs: &BTreeSet<String>) -> Option<String> {
    for db_dir in dir_build_dirs {
        if dir_is_ancestor(db_dir, dir_or_file) {
            return Some(format!(
                "Directory.Build.props/targets in ancestry `{db_dir}` fails closed (D-CS-B3)"
            ));
        }
    }
    None
}

fn build_project_topology(
    manifests: &BTreeMap<String, Vec<u8>>,
    source_paths: &BTreeSet<String>,
) -> CsProjectTopology {
    let mut topo = CsProjectTopology::default();
    let mut dir_build_dirs = BTreeSet::new();
    let mut csproj_paths = BTreeSet::new();

    for mpath in manifests.keys() {
        let norm = normalize_csharp_rel_path(mpath);
        let fname = Path::new(&norm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if fname.eq_ignore_ascii_case("Directory.Build.props")
            || fname.eq_ignore_ascii_case("Directory.Build.targets")
        {
            let dir = Path::new(&norm)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("")
                .to_string();
            dir_build_dirs.insert(dir);
        } else if has_csproj_filename(fname) {
            csproj_paths.insert(norm);
        }
    }

    for cpath in &csproj_paths {
        if let Some(bytes) = manifests.get(cpath) {
            let info = parse_csproj_manifest(
                cpath,
                bytes,
                &csproj_paths,
                &dir_build_dirs,
                manifests,
                source_paths,
            );
            if !matches!(info.status, CsProjectStatus::Valid) {
                topo.workspace_has_unbounded = true;
            }
            topo.projects.insert(cpath.clone(), info);
        }
    }
    if !dir_build_dirs.is_empty() {
        topo.workspace_has_unbounded = true;
    }

    let mut csproj_by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (cpath, info) in &topo.projects {
        csproj_by_dir
            .entry(info.project_dir.clone())
            .or_default()
            .push(cpath.clone());
    }

    for spath in source_paths {
        let norm = normalize_csharp_rel_path(spath);
        if is_csharp_bin_or_obj_rel_path(&norm, manifests) {
            topo.file_block_reason.insert(
                norm,
                "excluded under bin/ or obj/ adjacent to .csproj (CS-B-C06)".to_string(),
            );
            continue;
        }
        let file_dir = Path::new(&norm)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        if let Some(reason) = check_dir_build_ancestry(file_dir, &dir_build_dirs) {
            topo.file_block_reason.insert(norm, reason);
            continue;
        }

        let mut claimants: Vec<&CsProjectInfo> = Vec::new();
        for info in topo.projects.values() {
            let explicit_inc = info.compile_includes.iter().any(|p| p == &norm);
            let explicit_rem = info.compile_removes.iter().any(|p| p == &norm);
            let default_claim = info.enable_default_compile_items
                && dir_is_ancestor(&info.project_dir, &norm)
                && !explicit_rem;
            if explicit_inc || default_claim {
                claimants.push(info);
            }
        }

        if claimants.len() > 1 {
            topo.file_block_reason.insert(
                norm,
                format!(
                    "ambiguous multi-.csproj ownership ({} claimants)",
                    claimants.len()
                ),
            );
        } else if let Some(proj) = claimants.first() {
            match &proj.status {
                CsProjectStatus::Valid => {
                    if csproj_by_dir
                        .get(&proj.project_dir)
                        .is_some_and(|v| v.len() > 1)
                    {
                        topo.file_block_reason.insert(
                            norm,
                            "multiple .csproj files in same directory".to_string(),
                        );
                    } else {
                        topo.file_to_project.insert(norm, proj.csproj_path.clone());
                    }
                }
                CsProjectStatus::UnsupportedUnbounded(r)
                | CsProjectStatus::FailClosedDirectoryBuild(r) => {
                    topo.file_block_reason.insert(norm, r.clone());
                }
            }
        }
    }

    // Fix 1 (CS-B-C01): Conservative broader admission fallback when ANY project in the
    // workspace is unbounded or Directory.Build.* exists — never assert unaffected sibling
    // project isolation without proof.
    if topo.workspace_has_unbounded {
        topo.file_to_project.clear();
        for spath in source_paths {
            let norm = normalize_csharp_rel_path(spath);
            topo.file_block_reason.entry(norm).or_insert_with(|| {
                "conservative broader admission fallback due to unbounded unsupported project / Directory.Build.*".to_string()
            });
        }
    }

    let mut th = blake3::Hasher::new();
    th.update(b"csb-topo-v1\0");
    th.update(&[topo.workspace_has_unbounded as u8]);
    for (k, v) in manifests {
        th.update(k.as_bytes());
        th.update(blake3::hash(v).as_bytes());
    }
    topo.topology_fp = th.finalize().to_hex().to_string();
    topo
}

// ============================================================================
// Cross-File Resolution & Graph IR Construction
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CsTypeScope {
    Project(String),
    FileLocal(String),
    OrphanFile(String),
}

impl CsTypeScope {
    fn key_prefix(&self) -> String {
        match self {
            Self::Project(p) => format!("proj:{p}"),
            Self::FileLocal(f) => format!("filelocal:{f}"),
            Self::OrphanFile(f) => format!("orphan:{f}"),
        }
    }
}

#[derive(Debug, Clone)]
struct CsDeclIndexEntry {
    file: String,
    symbol_idx: usize,
}

#[derive(Debug, Clone)]
struct CsLogicalType {
    scope: CsTypeScope,
    part_entries: Vec<CsDeclIndexEntry>,
    compatible: bool,
    is_multipart: bool,
    has_unresolved_base: bool,
    has_incomplete_members: bool,
    resolved_base_class_keys: Vec<String>,
    resolved_base_interface_keys: Vec<String>,
    colliding_member_keys: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CsResolvedValueType {
    ProvenPredef(&'static str),
    ProvenNominal(String),
    Unknown,
}

fn canonical_predef_keyword(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "int" => Some("int"),
        "long" => Some("long"),
        "short" => Some("short"),
        "sbyte" => Some("sbyte"),
        "byte" => Some("byte"),
        "ushort" => Some("ushort"),
        "uint" => Some("uint"),
        "ulong" => Some("ulong"),
        "float" => Some("float"),
        "double" => Some("double"),
        "decimal" => Some("decimal"),
        "bool" => Some("bool"),
        "char" => Some("char"),
        "string" => Some("string"),
        "object" => Some("object"),
        _ => None,
    }
}

fn is_builtin_constraint_kw(c: &str) -> bool {
    matches!(
        c.trim(),
        "class" | "class?" | "struct" | "notnull" | "unmanaged" | "new()"
    )
}

fn split_top_level_type_args(raw: &str) -> (String, Option<Vec<String>>, bool) {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_suffix('?') {
        s = rest.trim();
    }
    let has_constructed_qual = if s.ends_with('>') {
        if let Some(open_idx) = find_matching_angle_open(s) {
            let prefix = &s[..open_idx];
            if prefix.contains('<') {
                return (s.to_string(), None, true);
            }
            let inner = &s[open_idx + 1..s.len() - 1];
            let mut args = Vec::new();
            let mut depth = 0usize;
            let mut start = 0usize;
            for (idx, b) in inner.bytes().enumerate() {
                match b {
                    b'<' | b'(' | b'[' => depth += 1,
                    b'>' | b')' | b']' => depth = depth.saturating_sub(1),
                    b',' if depth == 0 => {
                        args.push(inner[start..idx].trim().to_string());
                        start = idx + 1;
                    }
                    _ => {}
                }
            }
            args.push(inner[start..].trim().to_string());
            return (s.to_string(), Some(args), false);
        }
        false
    } else {
        s.contains('<')
    };
    (s.to_string(), None, has_constructed_qual)
}

fn has_active_using_static(
    file: &str,
    byte_pos: usize,
    aux: &CsIrAuxExtraction,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
) -> bool {
    if aux.usings.iter().any(|u| {
        !u.is_global
            && u.is_static
            && byte_pos >= u.scope_start_byte
            && byte_pos <= u.scope_end_byte
    }) {
        return true;
    }
    if let Some(proj) = topo.file_to_project.get(file) {
        if let Some(g) = project_global_usings.get(proj) {
            if g.iter().any(|u| u.is_static) {
                return true;
            }
        }
    }
    false
}

fn is_type_param_in_scope(
    ext: &CSharpFileExtraction,
    byte_pos: usize,
    name: &str,
) -> bool {
    for sym in &ext.symbols {
        if byte_pos >= sym.decl_start_byte
            && byte_pos <= sym.stmt_end_byte
            && sym.type_params.iter().any(|tp| tp.name == name)
        {
            return true;
        }
    }
    false
}

fn is_accessible_across_projects(vis: CsVisibility, same_project: bool) -> bool {
    match vis {
        CsVisibility::Public => true,
        CsVisibility::Internal | CsVisibility::ProtectedInternal => same_project,
        CsVisibility::Private
        | CsVisibility::Protected
        | CsVisibility::PrivateProtected
        | CsVisibility::File => false,
    }
}

fn is_member_accessible(
    vis: CsVisibility,
    same_type_or_derived: bool,
    same_type: bool,
    same_project: bool,
) -> bool {
    match vis {
        CsVisibility::Public => true,
        CsVisibility::Internal => same_project,
        CsVisibility::Protected => same_type_or_derived,
        CsVisibility::ProtectedInternal => same_project || same_type_or_derived,
        CsVisibility::PrivateProtected => same_project && same_type_or_derived,
        CsVisibility::Private | CsVisibility::File => same_type,
    }
}

fn visible_projects_for_file(topo: &CsProjectTopology, file: &str) -> Vec<(String, bool)> {
    let Some(proj) = topo.file_to_project.get(file) else {
        return Vec::new();
    };
    let mut out = vec![(proj.clone(), true)];
    if let Some(info) = topo.projects.get(proj) {
        // D-CS-4: Direct unconditional ProjectReference visibility ONLY (non-transitive).
        for ref_proj in &info.project_references {
            if topo
                .projects
                .get(ref_proj)
                .is_some_and(|rp| rp.status == CsProjectStatus::Valid)
                && ref_proj != proj
            {
                out.push((ref_proj.clone(), false));
            }
        }
    }
    out
}

fn is_shadowed_by_barrier(aux: &CsIrAuxExtraction, name: &str, byte_pos: usize) -> bool {
    aux.barriers.iter().any(|b| {
        b.name == name
            && byte_pos >= b.scope_start_byte
            && byte_pos <= b.scope_end_byte
            && b.decl_byte < byte_pos
    })
}

#[derive(Debug, Clone)]
enum TypeLookupResult {
    Unique(String),
    Ambiguous(Vec<String>),
    BlockedIncomplete,
    NotFound,
}

enum TierLookup {
    Unique(String),
    Ambiguous(Vec<String>),
    Blocked,
    None,
}

#[allow(clippy::too_many_arguments)]
fn probe_fqn_tier(
    fqns: &BTreeSet<String>,
    file: &str,
    visible_projs: &[(String, bool)],
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> TierLookup {
    let mut matched_keys: BTreeSet<String> = BTreeSet::new();
    let mut saw_blocker = false;

    for fqn_arity in fqns {
        let fl_key = format!("{}::{fqn_arity}", CsTypeScope::FileLocal(file.to_string()).key_prefix());
        if let Some(lt) = logical_types.get(&fl_key) {
            if !lt.compatible {
                saw_blocker = true;
            } else {
                matched_keys.insert(fl_key);
            }
        }
        if visible_projs.is_empty() {
            let orph_key = format!(
                "{}::{fqn_arity}",
                CsTypeScope::OrphanFile(file.to_string()).key_prefix()
            );
            if let Some(lt) = logical_types.get(&orph_key) {
                if !lt.compatible {
                    saw_blocker = true;
                } else {
                    matched_keys.insert(orph_key);
                }
            }
        } else {
            for (proj, same_proj) in visible_projs {
                let pkey = format!("{}::{fqn_arity}", CsTypeScope::Project(proj.clone()).key_prefix());
                if let Some(lt) = logical_types.get(&pkey) {
                    let any_acc = lt.part_entries.iter().any(|e| {
                        let sym = &extractions[&e.file].0.symbols[e.symbol_idx];
                        is_accessible_across_projects(sym.modifiers.visibility, *same_proj)
                    });
                    if any_acc {
                        if !lt.compatible {
                            saw_blocker = true;
                        } else {
                            matched_keys.insert(pkey);
                        }
                    } else if *same_proj {
                        // Inaccessible private/protected nested type in same project could still shadow/block
                        saw_blocker = true;
                    }
                }
            }
        }
    }

    if saw_blocker {
        TierLookup::Blocked
    } else if matched_keys.len() == 1 {
        TierLookup::Unique(matched_keys.into_iter().next().unwrap())
    } else if matched_keys.len() > 1 {
        let mut cands = BTreeSet::new();
        for lkey in matched_keys {
            if let Some(lt) = logical_types.get(&lkey) {
                for e in &lt.part_entries {
                    cands.insert(sym_canonical_key(&extractions[&e.file].0.symbols[e.symbol_idx]));
                }
            }
        }
        TierLookup::Ambiguous(cands.into_iter().collect())
    } else {
        TierLookup::None
    }
}

fn owning_namespace_block_idx(
    u: &CsIrUsingEntry,
    namespace_blocks: &[CsIrNamespaceBlock],
) -> Option<usize> {
    if u.is_global {
        return None;
    }
    namespace_blocks
        .iter()
        .enumerate()
        .filter(|(_, nb)| u.scope_start_byte >= nb.start_byte && u.scope_end_byte <= nb.end_byte)
        .min_by_key(|(_, nb)| nb.end_byte.saturating_sub(nb.start_byte))
        .map(|(idx, _)| idx)
}

fn parse_using_target(raw_target: &str) -> Option<(&str, bool)> {
    let trimmed = raw_target.trim();
    let (body, is_explicit_global) = if let Some(rest) = trimmed.strip_prefix("global::") {
        (rest.trim(), true)
    } else {
        (trimmed, false)
    };
    if body.is_empty()
        || body.contains("::")
        || body.contains('<')
        || body.contains('>')
        || body.contains('[')
        || body.contains(']')
        || body.contains('(')
        || body.contains(')')
        || body.contains('?')
        || body.contains('*')
        || body.contains(',')
        || body.chars().any(char::is_whitespace)
        || body.split('.').any(str::is_empty)
    {
        return None;
    }
    Some((body, is_explicit_global))
}

#[allow(clippy::too_many_arguments)]
fn resolve_type_name(
    file: &str,
    byte_pos: usize,
    raw_name: &str,
    qualifier: Option<&str>,
    generic_arity: usize,
    is_global: bool,
    aux: &CsIrAuxExtraction,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> TypeLookupResult {
    let caller_proj = topo.file_to_project.get(file);
    if !is_global
        && (aux.incomplete_using_context
            || caller_proj.is_some_and(|p| incomplete_global_using_projects.contains(p)))
    {
        return TypeLookupResult::BlockedIncomplete;
    }
    let visible_projs = visible_projects_for_file(topo, file);
    if visible_projs.is_empty() {
        if aux.has_conditional_or_malformed_types {
            return TypeLookupResult::BlockedIncomplete;
        }
    } else if visible_projs
        .iter()
        .any(|(p, _)| incomplete_type_projects.contains(p))
    {
        return TypeLookupResult::BlockedIncomplete;
    }
    if !is_global
        && qualifier.is_none()
        && extractions
            .get(file)
            .is_some_and(|(ext, _)| is_type_param_in_scope(ext, byte_pos, raw_name))
    {
        return TypeLookupResult::BlockedIncomplete;
    }
    if !is_global
        && qualifier.is_none()
        && has_active_using_static(file, byte_pos, aux, topo, project_global_usings)
    {
        return TypeLookupResult::BlockedIncomplete;
    }

    let full_rel = if let Some(q) = qualifier {
        format!("{q}.{raw_name}")
    } else {
        raw_name.to_string()
    };
    let with_arity = |fqn: &str| -> String {
        if generic_arity == 0 || fqn.contains('`') {
            fqn.to_string()
        } else {
            format!("{fqn}`{generic_arity}")
        }
    };

    if is_global {
        let mut tier = BTreeSet::new();
        tier.insert(with_arity(&full_rel));
        return match probe_fqn_tier(&tier, file, &visible_projs, extractions, logical_types) {
            TierLookup::Unique(k) => TypeLookupResult::Unique(k),
            TierLookup::Ambiguous(c) => TypeLookupResult::Ambiguous(c),
            TierLookup::Blocked => TypeLookupResult::BlockedIncomplete,
            TierLookup::None => TypeLookupResult::NotFound,
        };
    }

    // 1. Enclosing type scopes (innermost to outermost) for nested type lookups
    if let Some((ext, _)) = extractions.get(file) {
        let mut enc_types: Vec<(&CsSymbol, usize)> = ext
            .symbols
            .iter()
            .filter(|s| {
                s.type_meta.is_some()
                    && byte_pos >= s.decl_start_byte
                    && byte_pos <= s.stmt_end_byte
            })
            .map(|s| (s, s.stmt_end_byte.saturating_sub(s.decl_start_byte)))
            .collect();
        enc_types.sort_by_key(|(_, span)| *span);
        for (tsym, _) in enc_types {
            let mut tier = BTreeSet::new();
            tier.insert(with_arity(&format!("{}.{full_rel}", tsym.qualified_name)));
            match probe_fqn_tier(&tier, file, &visible_projs, extractions, logical_types) {
                TierLookup::Unique(k) => return TypeLookupResult::Unique(k),
                TierLookup::Ambiguous(c) => return TypeLookupResult::Ambiguous(c),
                TierLookup::Blocked => return TypeLookupResult::BlockedIncomplete,
                TierLookup::None => {}
            }
        }
    }

    // Helper for checking matching aliases in a set of using entries
    let first_seg = qualifier
        .and_then(|q| q.split('.').next())
        .unwrap_or(raw_name);
    let alias_rest = if let Some(q) = qualifier {
        if let Some(rest) = q.strip_prefix(&format!("{first_seg}.")) {
            Some(format!("{rest}.{raw_name}"))
        } else if q == first_seg {
            Some(raw_name.to_string())
        } else {
            None
        }
    } else {
        None
    };

    // 2. Enclosing namespace blocks (innermost to outermost)
    let mut ns_blocks: Vec<(usize, &CsIrNamespaceBlock, usize)> = aux
        .namespace_blocks
        .iter()
        .enumerate()
        .filter(|(_, nb)| byte_pos >= nb.start_byte && byte_pos <= nb.end_byte)
        .map(|(idx, nb)| (idx, nb, nb.end_byte.saturating_sub(nb.start_byte)))
        .collect();
    ns_blocks.sort_by_key(|(_, _, span)| *span);

    for &(nb_idx, nb, _) in &ns_blocks {
        // 2a. Direct member of enclosing namespace
        let mut direct_tier = BTreeSet::new();
        direct_tier.insert(with_arity(&format!("{}.{full_rel}", nb.fqn)));
        match probe_fqn_tier(&direct_tier, file, &visible_projs, extractions, logical_types) {
            TierLookup::Unique(k) => return TypeLookupResult::Unique(k),
            TierLookup::Ambiguous(c) => return TypeLookupResult::Ambiguous(c),
            TierLookup::Blocked => return TypeLookupResult::BlockedIncomplete,
            TierLookup::None => {}
        }

        // 2b. Aliases declared inside this namespace block (R02 Option 2: only explicit global:: admitted)
        let mut alias_targets = BTreeSet::new();
        let mut matched_alias = false;
        let mut alias_invalid = false;
        for u in &aux.usings {
            if owning_namespace_block_idx(u, &aux.namespace_blocks) == Some(nb_idx)
                && byte_pos >= u.scope_start_byte
                && byte_pos <= u.scope_end_byte
            {
                if let Some(alias) = &u.alias {
                    if alias == first_seg {
                        matched_alias = true;
                        match parse_using_target(&u.raw_target) {
                            Some((target_clean, true)) => {
                                if let Some(rest) = &alias_rest {
                                    alias_targets
                                        .insert(with_arity(&format!("{target_clean}.{rest}")));
                                } else {
                                    alias_targets.insert(with_arity(target_clean));
                                }
                            }
                            Some((_, false)) | None => {
                                alias_invalid = true;
                            }
                        }
                    }
                }
            }
        }
        if matched_alias {
            if alias_invalid || alias_targets.len() != 1 {
                return TypeLookupResult::BlockedIncomplete;
            }
            return match probe_fqn_tier(
                &alias_targets,
                file,
                &visible_projs,
                extractions,
                logical_types,
            ) {
                TierLookup::Unique(k) => TypeLookupResult::Unique(k),
                TierLookup::Ambiguous(c) => TypeLookupResult::Ambiguous(c),
                TierLookup::Blocked | TierLookup::None => TypeLookupResult::BlockedIncomplete,
            };
        }

        // 2c. Non-alias usings declared inside this namespace block (R02 Option 2: any relative using fails closed)
        let mut using_tier = BTreeSet::new();
        let mut has_unsupported_ns_using = false;
        for u in &aux.usings {
            if u.alias.is_none()
                && !u.is_static
                && owning_namespace_block_idx(u, &aux.namespace_blocks) == Some(nb_idx)
                && byte_pos >= u.scope_start_byte
                && byte_pos <= u.scope_end_byte
            {
                match parse_using_target(&u.raw_target) {
                    Some((target_clean, true)) => {
                        using_tier.insert(with_arity(&format!("{target_clean}.{full_rel}")));
                    }
                    Some((_, false)) | None => {
                        has_unsupported_ns_using = true;
                    }
                }
            }
        }
        if has_unsupported_ns_using {
            return TypeLookupResult::BlockedIncomplete;
        }
        if !using_tier.is_empty() {
            match probe_fqn_tier(&using_tier, file, &visible_projs, extractions, logical_types) {
                TierLookup::Unique(k) => return TypeLookupResult::Unique(k),
                TierLookup::Ambiguous(c) => return TypeLookupResult::Ambiguous(c),
                TierLookup::Blocked => return TypeLookupResult::BlockedIncomplete,
                TierLookup::None => {}
            }
        }
    }

    // 3. Compilation-unit (top-level) tier:
    // 3a. Direct FQN
    let mut global_direct = BTreeSet::new();
    global_direct.insert(with_arity(&full_rel));
    match probe_fqn_tier(&global_direct, file, &visible_projs, extractions, logical_types) {
        TierLookup::Unique(k) => return TypeLookupResult::Unique(k),
        TierLookup::Ambiguous(c) => return TypeLookupResult::Ambiguous(c),
        TierLookup::Blocked => return TypeLookupResult::BlockedIncomplete,
        TierLookup::None => {}
    }

    // 3b. Top-level file aliases + own-project global aliases
    let mut top_alias_targets = BTreeSet::new();
    let mut top_matched_alias = false;
    let mut top_alias_invalid = false;
    for u in &aux.usings {
        let is_top_file = !u.is_global
            && owning_namespace_block_idx(u, &aux.namespace_blocks).is_none();
        if is_top_file && byte_pos >= u.scope_start_byte && byte_pos <= u.scope_end_byte {
            if let Some(alias) = &u.alias {
                if alias == first_seg {
                    top_matched_alias = true;
                    match parse_using_target(&u.raw_target) {
                        Some((target_clean, _)) => {
                            if let Some(rest) = &alias_rest {
                                top_alias_targets
                                    .insert(with_arity(&format!("{target_clean}.{rest}")));
                            } else {
                                top_alias_targets.insert(with_arity(target_clean));
                            }
                        }
                        None => {
                            top_alias_invalid = true;
                        }
                    }
                }
            }
        }
    }
    if let Some(cproj) = caller_proj {
        if let Some(g_usings) = project_global_usings.get(cproj) {
            for u in g_usings {
                if let Some(alias) = &u.alias {
                    if alias == first_seg {
                        top_matched_alias = true;
                        match parse_using_target(&u.raw_target) {
                            Some((target_clean, _)) => {
                                if let Some(rest) = &alias_rest {
                                    top_alias_targets
                                        .insert(with_arity(&format!("{target_clean}.{rest}")));
                                } else {
                                    top_alias_targets.insert(with_arity(target_clean));
                                }
                            }
                            None => {
                                top_alias_invalid = true;
                            }
                        }
                    }
                }
            }
        }
    }
    if top_matched_alias {
        if top_alias_invalid || top_alias_targets.len() != 1 {
            return TypeLookupResult::BlockedIncomplete;
        }
        return match probe_fqn_tier(
            &top_alias_targets,
            file,
            &visible_projs,
            extractions,
            logical_types,
        ) {
            TierLookup::Unique(k) => TypeLookupResult::Unique(k),
            TierLookup::Ambiguous(c) => TypeLookupResult::Ambiguous(c),
            TierLookup::Blocked | TierLookup::None => TypeLookupResult::BlockedIncomplete,
        };
    }

    // 3c. Top-level file usings + own-project global usings evaluated TOGETHER (namespace-nested usings excluded!)
    let mut top_using_tier = BTreeSet::new();
    for u in &aux.usings {
        let is_top_file = !u.is_global
            && owning_namespace_block_idx(u, &aux.namespace_blocks).is_none();
        if is_top_file
            && u.alias.is_none()
            && !u.is_static
            && byte_pos >= u.scope_start_byte
            && byte_pos <= u.scope_end_byte
        {
            let Some((target_clean, _)) = parse_using_target(&u.raw_target) else {
                return TypeLookupResult::BlockedIncomplete;
            };
            top_using_tier.insert(with_arity(&format!("{target_clean}.{full_rel}")));
        }
    }
    if let Some(cproj) = caller_proj {
        if let Some(g_usings) = project_global_usings.get(cproj) {
            for u in g_usings {
                if u.alias.is_none() && !u.is_static {
                    let Some((target_clean, _)) = parse_using_target(&u.raw_target) else {
                        return TypeLookupResult::BlockedIncomplete;
                    };
                    top_using_tier.insert(with_arity(&format!("{target_clean}.{full_rel}")));
                }
            }
        }
    }
    if !top_using_tier.is_empty() {
        return match probe_fqn_tier(
            &top_using_tier,
            file,
            &visible_projs,
            extractions,
            logical_types,
        ) {
            TierLookup::Unique(k) => TypeLookupResult::Unique(k),
            TierLookup::Ambiguous(c) => TypeLookupResult::Ambiguous(c),
            TierLookup::Blocked => TypeLookupResult::BlockedIncomplete,
            TierLookup::None => TypeLookupResult::NotFound,
        };
    }

    TypeLookupResult::NotFound
}

fn logical_type_key_for_sym(
    file: &str,
    sym: &CsSymbol,
    topo: &CsProjectTopology,
) -> (CsTypeScope, String, String) {
    let tm = sym.type_meta.as_ref().expect("type_meta");
    let fqn_arity = tm.logical_fqn_with_arity.clone();
    let scope = if tm.is_file_local {
        CsTypeScope::FileLocal(file.to_string())
    } else if let Some(proj) = topo.file_to_project.get(file) {
        CsTypeScope::Project(proj.clone())
    } else {
        CsTypeScope::OrphanFile(file.to_string())
    };
    let full_key = format!("{}::{fqn_arity}", scope.key_prefix());
    (scope, fqn_arity, full_key)
}

#[allow(clippy::too_many_arguments)]
fn resolve_simple_type_ref_in_scope(
    raw: &str,
    file: &str,
    byte_pos: usize,
    aux: &CsIrAuxExtraction,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> CsResolvedValueType {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "var"
        || trimmed == "dynamic"
        || trimmed.contains('<')
        || trimmed.contains('[')
        || trimmed.contains('(')
        || trimmed.contains('?')
        || trimmed.contains('*')
    {
        return CsResolvedValueType::Unknown;
    }
    if let Some(kw) = canonical_predef_keyword(trimmed) {
        return CsResolvedValueType::ProvenPredef(kw);
    }
    if let Some(rest) = trimmed.strip_prefix("global::System.") {
        if let Some(kw) = match rest {
            "Int32" => Some("int"),
            "Int64" => Some("long"),
            "Int16" => Some("short"),
            "SByte" => Some("sbyte"),
            "Byte" => Some("byte"),
            "UInt16" => Some("ushort"),
            "UInt32" => Some("uint"),
            "UInt64" => Some("ulong"),
            "Single" => Some("float"),
            "Double" => Some("double"),
            "Decimal" => Some("decimal"),
            "Boolean" => Some("bool"),
            "Char" => Some("char"),
            "String" => Some("string"),
            "Object" => Some("object"),
            _ => None,
        } {
            if !aux.has_conditional_or_malformed_types {
                return CsResolvedValueType::ProvenPredef(kw);
            }
        }
    }
    let (qual, name, arity, is_global) = extract_name_and_arity(trimmed);
    if arity != 0 {
        return CsResolvedValueType::Unknown;
    }
    match resolve_type_name(
        file,
        byte_pos,
        &name,
        qual.as_deref(),
        0,
        is_global,
        aux,
        topo,
        project_global_usings,
        incomplete_type_projects,
        incomplete_global_using_projects,
        extractions,
        logical_types,
    ) {
        TypeLookupResult::Unique(lkey) if logical_types.get(&lkey).is_some_and(|lt| lt.compatible) => {
            CsResolvedValueType::ProvenNominal(lkey)
        }
        _ => CsResolvedValueType::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_param_type(
    p: &crate::csharp_lang::CsParamSpec,
    callee_file: &str,
    callee_byte: usize,
    aux: &CsIrAuxExtraction,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> CsResolvedValueType {
    if p.ty.contains_dynamic || p.ty.contains_nullable_annotation {
        return CsResolvedValueType::Unknown;
    }
    if p.ty.identity_confidence == crate::csharp_lang::CsTypeIdentityConfidence::Proven {
        if let crate::csharp_lang::CsTypeCollisionShape::Predef(kw) = &p.ty.collision_shape {
            if let Some(ckw) = canonical_predef_keyword(kw) {
                return CsResolvedValueType::ProvenPredef(ckw);
            }
        }
        return CsResolvedValueType::Unknown;
    }
    // UnresolvedContextual: never normalize contextual System.Int32 as predefined;
    // only resolve simple nominal type spellings in callee's own scope.
    if !matches!(
        p.ty.collision_shape,
        crate::csharp_lang::CsTypeCollisionShape::Named { alias: None, .. }
    ) {
        return CsResolvedValueType::Unknown;
    }
    let raw = p.ty.raw_spelling.trim();
    if raw.is_empty()
        || raw.contains('<')
        || raw.contains('[')
        || raw.contains('(')
        || raw.contains('?')
        || raw.contains('*')
        || canonical_predef_keyword(raw).is_some()
    {
        return CsResolvedValueType::Unknown;
    }
    let (qual, name, arity, is_global) = extract_name_and_arity(raw);
    if arity != 0 {
        return CsResolvedValueType::Unknown;
    }
    match resolve_type_name(
        callee_file,
        callee_byte,
        &name,
        qual.as_deref(),
        0,
        is_global,
        aux,
        topo,
        project_global_usings,
        incomplete_type_projects,
        incomplete_global_using_projects,
        extractions,
        logical_types,
    ) {
        TypeLookupResult::Unique(lkey) if logical_types.get(&lkey).is_some_and(|lt| lt.compatible) => {
            CsResolvedValueType::ProvenNominal(lkey)
        }
        _ => CsResolvedValueType::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn callables_may_collide(
    a_sym: &CsSymbol,
    a_file: &str,
    b_sym: &CsSymbol,
    b_file: &str,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> bool {
    let (Some(acm), Some(bcm)) = (&a_sym.callable, &b_sym.callable) else {
        return false;
    };
    let a_is_ctor = a_sym.kind == "constructor";
    let b_is_ctor = b_sym.kind == "constructor";
    if a_is_ctor != b_is_ctor
        || a_sym.name != b_sym.name
        || acm.method_generic_arity != bcm.method_generic_arity
        || acm.params.len() != bcm.params.len()
        || acm.is_static_constructor != bcm.is_static_constructor
    {
        return false;
    }
    let a_aux = &extractions[a_file].1;
    let b_aux = &extractions[b_file].1;
    for (pa, pb) in acm.params.iter().zip(bcm.params.iter()) {
        let a_byref = !matches!(pa.pass_mode, CsPassMode::Value);
        let b_byref = !matches!(pb.pass_mode, CsPassMode::Value);
        if a_byref != b_byref {
            return false;
        }
        // Proven distinct nullable vs non-nullable value types do not collide
        let a_null_predef = matches!(
            pa.ty.collision_shape,
            crate::csharp_lang::CsTypeCollisionShape::NullablePredef(_)
        );
        let b_null_predef = matches!(
            pb.ty.collision_shape,
            crate::csharp_lang::CsTypeCollisionShape::NullablePredef(_)
        );
        if a_null_predef != b_null_predef
            && pa.ty.identity_confidence == crate::csharp_lang::CsTypeIdentityConfidence::Proven
            && pb.ty.identity_confidence == crate::csharp_lang::CsTypeIdentityConfidence::Proven
        {
            return false;
        }
        let ta = resolve_param_type(
            pa,
            a_file,
            a_sym.decl_start_byte,
            a_aux,
            topo,
            project_global_usings,
            incomplete_type_projects,
            incomplete_global_using_projects,
            extractions,
            logical_types,
        );
        let tb = resolve_param_type(
            pb,
            b_file,
            b_sym.decl_start_byte,
            b_aux,
            topo,
            project_global_usings,
            incomplete_type_projects,
            incomplete_global_using_projects,
            extractions,
            logical_types,
        );
        let param_collides = match (&ta, &tb) {
            (CsResolvedValueType::ProvenPredef(ka), CsResolvedValueType::ProvenPredef(kb)) => {
                ka == kb
            }
            (CsResolvedValueType::ProvenNominal(na), CsResolvedValueType::ProvenNominal(nb)) => {
                na == nb
            }
            (CsResolvedValueType::ProvenPredef(k), CsResolvedValueType::ProvenNominal(_))
            | (CsResolvedValueType::ProvenNominal(_), CsResolvedValueType::ProvenPredef(k)) => {
                // object and dynamic collide; distinct predefined value/string vs nominal do not
                *k == "object" && (pa.ty.contains_dynamic || pb.ty.contains_dynamic)
            }
            _ => true, // Any Unknown (including dynamic, contextual System.Int32, unresolved, nullable ref) conservatively collides
        };
        if !param_collides {
            return false;
        }
    }
    true
}

fn build_logical_types(
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    mut admission: Option<&mut compact_driver::ModelAdmission>,
) -> Result<BTreeMap<String, CsLogicalType>, ResourceBudgetError> {
    let mut grouped: BTreeMap<String, (CsTypeScope, String, Vec<CsDeclIndexEntry>)> = BTreeMap::new();

    for (file, (ext, _)) in extractions {
        for (idx, sym) in ext.symbols.iter().enumerate() {
            if sym.type_meta.is_some() {
                let (scope, fqn_arity, full_key) = logical_type_key_for_sym(file, sym, topo);
                grouped
                    .entry(full_key)
                    .or_insert_with(|| (scope, fqn_arity, Vec::new()))
                    .2
                    .push(CsDeclIndexEntry {
                        file: file.clone(),
                        symbol_idx: idx,
                    });
            }
        }
    }

    let mut logical_types = BTreeMap::new();
    for (full_key, (scope, _fqn_arity, entries)) in &grouped {
        let first_sym = &extractions[&entries[0].file].0.symbols[entries[0].symbol_idx];
        let first_tm = first_sym.type_meta.as_ref().unwrap();
        let kind = first_tm.type_kind;

        let compatible = if entries.len() == 1 {
            !first_sym.has_parse_error
                && first_sym.identity_stability == IrIdentityStability::DurableCanonical
                && !first_sym.semantic_collision_detected
                && matches!(
                    first_tm.decl_conflict,
                    CsTypeDeclConflict::Unique | CsTypeDeclConflict::SameFileCompatiblePartial
                )
        } else if matches!(scope, CsTypeScope::FileLocal(_) | CsTypeScope::OrphanFile(_)) {
            entries.iter().all(|e| e.file == entries[0].file)
                && entries.iter().all(|e| {
                    let s = &extractions[&e.file].0.symbols[e.symbol_idx];
                    let tm = s.type_meta.as_ref().unwrap();
                    !s.has_parse_error
                        && !s.semantic_collision_detected
                        && tm.is_partial
                        && !tm.has_primary_constructor
                        && matches!(
                            tm.decl_conflict,
                            CsTypeDeclConflict::Unique | CsTypeDeclConflict::SameFileCompatiblePartial
                        )
                })
        } else {
            let first_static = first_sym.modifiers.is_static;
            let first_abstract = first_sym.modifiers.is_abstract;
            let first_sealed = first_sym.modifiers.is_sealed;
            let first_ref = first_sym.modifiers.is_ref;
            let first_readonly = first_sym.modifiers.is_readonly;
            let first_unsafe = first_sym.modifiers.is_unsafe;
            let first_exp_vis = if first_sym.modifiers.has_explicit_visibility {
                Some(first_sym.modifiers.visibility)
            } else {
                None
            };
            let mut seen_exp_vis = first_exp_vis;
            let mut ok = true;
            for e in entries {
                let s = &extractions[&e.file].0.symbols[e.symbol_idx];
                let Some(tm) = &s.type_meta else {
                    ok = false;
                    break;
                };
                let tparams_ok = s.type_params.len() == first_sym.type_params.len()
                    && s.type_params.iter().zip(first_sym.type_params.iter()).all(|(a, b)| {
                        a.name == b.name
                            && a.variance == b.variance
                            && (a.constraints.is_empty() && b.constraints.is_empty()
                                || (a.constraints == b.constraints
                                    && a.constraints.iter().all(|c| is_builtin_constraint_kw(c))))
                    });
                if s.has_parse_error
                    || s.semantic_collision_detected
                    || !tm.is_partial
                    || tm.is_file_local
                    || tm.has_primary_constructor
                    || tm.type_kind != kind
                    || s.modifiers.is_static != first_static
                    || s.modifiers.is_abstract != first_abstract
                    || s.modifiers.is_sealed != first_sealed
                    || s.modifiers.is_ref != first_ref
                    || s.modifiers.is_readonly != first_readonly
                    || s.modifiers.is_unsafe != first_unsafe
                    || !tparams_ok
                    || !matches!(
                        tm.decl_conflict,
                        CsTypeDeclConflict::Unique | CsTypeDeclConflict::SameFileCompatiblePartial
                    )
                {
                    ok = false;
                    break;
                }
                if s.modifiers.has_explicit_visibility {
                    if s.modifiers.visibility == CsVisibility::File {
                        ok = false;
                        break;
                    }
                    if let Some(prev) = seen_exp_vis {
                        if prev != s.modifiers.visibility {
                            ok = false;
                            break;
                        }
                    } else {
                        seen_exp_vis = Some(s.modifiers.visibility);
                    }
                }
            }
            ok
        };

        let mut has_incomplete_members = false;
        for e in entries {
            let ext = &extractions[&e.file].0;
            let tsym = &ext.symbols[e.symbol_idx];
            if let Some(tm) = &tsym.type_meta {
                if tm.has_conditional_members || tm.has_unsupported_members {
                    has_incomplete_members = true;
                }
            }
        }

        logical_types.insert(
            full_key.clone(),
            CsLogicalType {
                scope: scope.clone(),
                part_entries: entries.clone(),
                compatible,
                is_multipart: entries.len() > 1,
                has_unresolved_base: false,
                has_incomplete_members,
                resolved_base_class_keys: Vec::new(),
                resolved_base_interface_keys: Vec::new(),
                colliding_member_keys: BTreeMap::new(),
            },
        );
    }

    drop(grouped);
    // Second pass: resolve each logical type's base types & constructed type args in each part's own lexical context
    let keys: Vec<String> = logical_types.keys().cloned().collect();
    for lkey in &keys {
        let entries = logical_types[lkey].part_entries.clone();
        let mut resolved_base_classes: BTreeSet<String> = BTreeSet::new();
        let mut resolved_base_interfaces: BTreeSet<String> = BTreeSet::new();
        let mut base_classes_seen: BTreeSet<(String, Option<Vec<CsResolvedValueType>>)> =
            BTreeSet::new();
        let mut has_unresolved_base = false;

        for e in &entries {
            let (ext, aux) = &extractions[&e.file];
            let tsym = &ext.symbols[e.symbol_idx];
            for h in &ext.heritage {
                if h.owner_symbol_idx == e.symbol_idx {
                    let (_, raw_args, has_constructed_qual) =
                        split_top_level_type_args(&h.target_type);
                    if has_constructed_qual {
                        has_unresolved_base = true;
                        continue;
                    }
                    let resolved_args = if let Some(args) = raw_args {
                        let mut r_args = Vec::with_capacity(args.len());
                        let mut all_ok = true;
                        for a in args {
                            let ra = resolve_simple_type_ref_in_scope(
                                &a,
                                &e.file,
                                tsym.decl_start_byte,
                                aux,
                                topo,
                                project_global_usings,
                                incomplete_type_projects,
                                incomplete_global_using_projects,
                                extractions,
                                &logical_types,
                            );
                            if ra == CsResolvedValueType::Unknown {
                                all_ok = false;
                                break;
                            }
                            r_args.push(ra);
                        }
                        if !all_ok {
                            has_unresolved_base = true;
                            continue;
                        }
                        Some(r_args)
                    } else {
                        None
                    };

                    let (qual, name, arity, is_global) = extract_name_and_arity(&h.target_type);
                    match resolve_type_name(
                        &e.file,
                        tsym.decl_start_byte,
                        &name,
                        qual.as_deref(),
                        arity,
                        is_global,
                        aux,
                        topo,
                        project_global_usings,
                        incomplete_type_projects,
                        incomplete_global_using_projects,
                        extractions,
                        &logical_types,
                    ) {
                        TypeLookupResult::Unique(bkey) => {
                            if let Some(blt) = logical_types.get(&bkey) {
                                let bkind = extractions[&blt.part_entries[0].file].0.symbols
                                    [blt.part_entries[0].symbol_idx]
                                    .type_meta
                                    .as_ref()
                                    .map(|m| m.type_kind);
                                if matches!(bkind, Some(CsTypeKind::Class | CsTypeKind::RecordClass)) {
                                    base_classes_seen.insert((bkey.clone(), resolved_args));
                                    resolved_base_classes.insert(bkey);
                                } else if matches!(bkind, Some(CsTypeKind::Interface)) {
                                    resolved_base_interfaces.insert(bkey);
                                }
                            }
                        }
                        TypeLookupResult::Ambiguous(_)
                        | TypeLookupResult::BlockedIncomplete
                        | TypeLookupResult::NotFound => {
                            has_unresolved_base = true;
                        }
                    }
                }
            }
        }
        let base_conflict =
            base_classes_seen.len() > 1 || (entries.len() > 1 && has_unresolved_base);
        if let Some(lt) = logical_types.get_mut(lkey) {
            if base_conflict {
                lt.compatible = false;
            }
            lt.has_unresolved_base = has_unresolved_base;
            lt.resolved_base_class_keys = resolved_base_classes.into_iter().collect();
            lt.resolved_base_interface_keys = resolved_base_interfaces.into_iter().collect();
        }
    }

    // Third pass: semantic member collision re-adjudication using finalized physical ownership
    for lkey in &keys {
        let entries = logical_types[lkey].part_entries.clone();
        let mut owned_callables: Vec<(&str, &CsSymbol)> = Vec::new();
        for e in &entries {
            let ext = &extractions[&e.file].0;
            for sym in &ext.symbols {
                if sym.owner_type_symbol_idx == Some(e.symbol_idx) && sym.callable.is_some() {
                    owned_callables.push((e.file.as_str(), sym));
                }
            }
        }
        let mut colliding_member_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for i in 0..owned_callables.len() {
            for j in (i + 1)..owned_callables.len() {
                let (fa, sa) = owned_callables[i];
                let (fb, sb) = owned_callables[j];
                if callables_may_collide(
                    sa,
                    fa,
                    sb,
                    fb,
                    topo,
                    project_global_usings,
                    incomplete_type_projects,
                    incomplete_global_using_projects,
                    extractions,
                    &logical_types,
                ) {
                    let cka = sym_canonical_key(sa);
                    let ckb = sym_canonical_key(sb);
                    for (owner, peer) in [(&cka, &ckb), (&ckb, &cka)] {
                        if let Some(admission) = admission.as_mut() {
                            admission.admit_collision(&colliding_member_keys, owner, peer)?;
                        }
                        let group = colliding_member_keys.entry(owner.clone()).or_default();
                        if !group.contains(owner) {
                            group.insert(owner.clone());
                        }
                        if !group.contains(peer) {
                            group.insert(peer.clone());
                        }
                    }
                }
            }
        }
        if let Some(lt) = logical_types.get_mut(lkey) {
            lt.colliding_member_keys = colliding_member_keys
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect();
        }
    }

    Ok(logical_types)
}

// ============================================================================
// C# Overload Applicability & Level-by-Level Lookup (CS-B-C03)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgMatch {
    NotApplicable,
    PotentiallyApplicable,
    ImplicitConversion,
    Exact,
}

fn is_closed_predef_type(kw: &str) -> bool {
    matches!(
        kw,
        "sbyte"
            | "byte"
            | "short"
            | "ushort"
            | "int"
            | "uint"
            | "long"
            | "ulong"
            | "char"
            | "float"
            | "double"
            | "decimal"
            | "bool"
            | "string"
            | "object"
    )
}

fn eval_arg_applicability(
    param_ty: &CsResolvedValueType,
    param_is_nullable_predef: bool,
    param_mode: CsPassMode,
    arg_mode: CsPassMode,
    arg_kind: &CsIrArgKind,
    arg_ident_ty: &CsResolvedValueType,
) -> ArgMatch {
    if param_mode != CsPassMode::Value || arg_mode != CsPassMode::Value {
        if (param_mode == CsPassMode::In && arg_mode == CsPassMode::Value)
            || (param_mode == CsPassMode::RefReadonly && arg_mode != CsPassMode::Out)
        {
            return ArgMatch::PotentiallyApplicable;
        }
        if param_mode != arg_mode {
            return ArgMatch::NotApplicable;
        }
        return match (arg_ident_ty, param_ty) {
            (CsResolvedValueType::ProvenPredef(a), CsResolvedValueType::ProvenPredef(p)) => {
                if !is_closed_predef_type(a)
                    || !is_closed_predef_type(p)
                    || param_is_nullable_predef
                {
                    ArgMatch::PotentiallyApplicable
                } else if a == p {
                    ArgMatch::Exact
                } else {
                    ArgMatch::NotApplicable
                }
            }
            (CsResolvedValueType::ProvenNominal(a), CsResolvedValueType::ProvenNominal(p)) => {
                if a == p {
                    ArgMatch::Exact
                } else {
                    ArgMatch::NotApplicable
                }
            }
            (CsResolvedValueType::ProvenPredef(a), CsResolvedValueType::ProvenNominal(_))
            | (CsResolvedValueType::ProvenNominal(_), CsResolvedValueType::ProvenPredef(a)) => {
                if is_closed_predef_type(a) {
                    ArgMatch::NotApplicable
                } else {
                    ArgMatch::PotentiallyApplicable
                }
            }
            _ => ArgMatch::PotentiallyApplicable,
        };
    }

    if param_is_nullable_predef {
        return ArgMatch::PotentiallyApplicable;
    }

    let p_kw = match param_ty {
        CsResolvedValueType::ProvenPredef(kw) if is_closed_predef_type(kw) => Some(*kw),
        _ => None,
    };

    match arg_kind {
        CsIrArgKind::IntLitDecimal(v) => {
            if *v < i32::MIN as i128 || *v > i32::MAX as i128 {
                return ArgMatch::PotentiallyApplicable;
            }
            match p_kw {
                Some("int") => ArgMatch::Exact,
                Some("long" | "float" | "double" | "decimal") => ArgMatch::ImplicitConversion,
                Some("short") => {
                    if *v >= i16::MIN as i128 && *v <= i16::MAX as i128 {
                        ArgMatch::ImplicitConversion
                    } else {
                        ArgMatch::NotApplicable
                    }
                }
                Some("sbyte") => {
                    if *v >= i8::MIN as i128 && *v <= i8::MAX as i128 {
                        ArgMatch::ImplicitConversion
                    } else {
                        ArgMatch::NotApplicable
                    }
                }
                Some("byte") => {
                    if *v >= 0 && *v <= u8::MAX as i128 {
                        ArgMatch::ImplicitConversion
                    } else {
                        ArgMatch::NotApplicable
                    }
                }
                Some("ushort") => {
                    if *v >= 0 && *v <= u16::MAX as i128 {
                        ArgMatch::ImplicitConversion
                    } else {
                        ArgMatch::NotApplicable
                    }
                }
                Some("uint") => {
                    if *v >= 0 && *v <= u32::MAX as i128 {
                        ArgMatch::ImplicitConversion
                    } else {
                        ArgMatch::NotApplicable
                    }
                }
                Some("ulong") => {
                    if *v >= 0 && *v <= u64::MAX as i128 {
                        ArgMatch::ImplicitConversion
                    } else {
                        ArgMatch::NotApplicable
                    }
                }
                Some("object") => ArgMatch::ImplicitConversion,
                Some(_) => ArgMatch::NotApplicable,
                None => ArgMatch::PotentiallyApplicable,
            }
        }
        CsIrArgKind::LongLit(v) => {
            if *v < i64::MIN as i128 || *v > i64::MAX as i128 {
                return ArgMatch::PotentiallyApplicable;
            }
            match p_kw {
                Some("long") => ArgMatch::Exact,
                Some("ulong") if *v >= 0 => ArgMatch::ImplicitConversion,
                Some("float" | "double" | "decimal" | "object") => ArgMatch::ImplicitConversion,
                Some(_) => ArgMatch::NotApplicable,
                None => ArgMatch::PotentiallyApplicable,
            }
        }
        CsIrArgKind::UIntLit(v) => {
            if *v > u32::MAX as u64 {
                return ArgMatch::PotentiallyApplicable;
            }
            match p_kw {
                Some("uint") => ArgMatch::Exact,
                Some("long" | "ulong" | "float" | "double" | "decimal" | "object") => {
                    ArgMatch::ImplicitConversion
                }
                Some(_) => ArgMatch::NotApplicable,
                None => ArgMatch::PotentiallyApplicable,
            }
        }
        CsIrArgKind::ULongLit(_) => match p_kw {
            Some("ulong") => ArgMatch::Exact,
            Some("float" | "double" | "decimal" | "object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::FloatLit => match p_kw {
            Some("float") => ArgMatch::Exact,
            Some("double" | "object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::DoubleLit => match p_kw {
            Some("double") => ArgMatch::Exact,
            Some("object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::DecimalLit => match p_kw {
            Some("decimal") => ArgMatch::Exact,
            Some("object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::BoolLit => match p_kw {
            Some("bool") => ArgMatch::Exact,
            Some("object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::StringLit => match p_kw {
            Some("string") => ArgMatch::Exact,
            Some("object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::CharLit => match p_kw {
            Some("char") => ArgMatch::Exact,
            Some(
                "ushort" | "int" | "uint" | "long" | "ulong" | "float" | "double" | "decimal"
                | "object",
            ) => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::NullLit => match p_kw {
            Some("string" | "object") => ArgMatch::ImplicitConversion,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::Ident(_) => match (arg_ident_ty, param_ty) {
            (CsResolvedValueType::ProvenNominal(a), CsResolvedValueType::ProvenNominal(p)) => {
                if a == p {
                    ArgMatch::Exact
                } else {
                    ArgMatch::PotentiallyApplicable
                }
            }
            (CsResolvedValueType::ProvenPredef(a), CsResolvedValueType::ProvenPredef(p)) => {
                if !is_closed_predef_type(a) || !is_closed_predef_type(p) {
                    return ArgMatch::PotentiallyApplicable;
                }
                if a == p {
                    return ArgMatch::Exact;
                }
                let widens = matches!(
                    (*a, *p),
                    ("sbyte", "short" | "int" | "long" | "float" | "double" | "decimal")
                        | (
                            "byte",
                            "short"
                                | "ushort"
                                | "int"
                                | "uint"
                                | "long"
                                | "ulong"
                                | "float"
                                | "double"
                                | "decimal"
                        )
                        | ("short", "int" | "long" | "float" | "double" | "decimal")
                        | (
                            "ushort",
                            "int" | "uint" | "long" | "ulong" | "float" | "double" | "decimal"
                        )
                        | ("int", "long" | "float" | "double" | "decimal")
                        | ("uint", "long" | "ulong" | "float" | "double" | "decimal")
                        | ("long", "float" | "double" | "decimal")
                        | ("ulong", "float" | "double" | "decimal")
                        | (
                            "char",
                            "ushort"
                                | "int"
                                | "uint"
                                | "long"
                                | "ulong"
                                | "float"
                                | "double"
                                | "decimal"
                        )
                        | ("float", "double")
                        | (_, "object")
                );
                if widens {
                    return ArgMatch::ImplicitConversion;
                }
                if (*a == "int"
                    && matches!(*p, "sbyte" | "byte" | "short" | "ushort" | "uint" | "ulong"))
                    || (*a == "long" && *p == "ulong")
                {
                    return ArgMatch::PotentiallyApplicable;
                }
                ArgMatch::NotApplicable
            }
            _ => ArgMatch::PotentiallyApplicable,
        },
        CsIrArgKind::Unknown => ArgMatch::PotentiallyApplicable,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateApplicability {
    NotApplicable,
    PotentiallyApplicable,
    ProvenImplicit,
    ProvenExact,
}

#[allow(clippy::too_many_arguments)]
fn eval_callable_applicability(
    sym: &CsSymbol,
    callee_file: &str,
    method_name: &str,
    type_arg_count: usize,
    arg_modes: &[u8],
    arg_kinds: &[CsIrArgKind],
    arg_ident_types: &[CsResolvedValueType],
    has_named_arg: bool,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> CandidateApplicability {
    let Some(cm) = &sym.callable else {
        return CandidateApplicability::NotApplicable;
    };
    if sym.name != method_name {
        return CandidateApplicability::NotApplicable;
    }
    if has_named_arg
        || cm.is_params
        || cm.params.iter().any(|p| p.has_default_value)
        || (type_arg_count == 0 && cm.method_generic_arity > 0)
    {
        return CandidateApplicability::PotentiallyApplicable;
    }
    if cm.method_generic_arity as usize != type_arg_count || cm.params.len() != arg_modes.len() {
        return CandidateApplicability::NotApplicable;
    }
    let callee_aux = &extractions[callee_file].1;
    let mut all_exact = true;
    let mut saw_potential = false;
    for (idx, p) in cm.params.iter().enumerate() {
        let am = decode_pass_mode(arg_modes[idx]);
        let ak = arg_kinds.get(idx).unwrap_or(&CsIrArgKind::Unknown);
        let aty = arg_ident_types
            .get(idx)
            .unwrap_or(&CsResolvedValueType::Unknown);
        let p_ty = resolve_param_type(
            p,
            callee_file,
            sym.decl_start_byte,
            callee_aux,
            topo,
            project_global_usings,
            incomplete_type_projects,
            incomplete_global_using_projects,
            extractions,
            logical_types,
        );
        let p_null_predef = matches!(
            p.ty.collision_shape,
            crate::csharp_lang::CsTypeCollisionShape::NullablePredef(_)
        );
        match eval_arg_applicability(&p_ty, p_null_predef, p.pass_mode, am, ak, aty) {
            ArgMatch::NotApplicable => return CandidateApplicability::NotApplicable,
            ArgMatch::PotentiallyApplicable => saw_potential = true,
            ArgMatch::ImplicitConversion => all_exact = false,
            ArgMatch::Exact => {}
        }
    }
    if saw_potential {
        CandidateApplicability::PotentiallyApplicable
    } else if all_exact {
        CandidateApplicability::ProvenExact
    } else {
        CandidateApplicability::ProvenImplicit
    }
}

fn logical_type_derives_from(
    sub_lkey: &str,
    target_lkey: &str,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> bool {
    if sub_lkey == target_lkey {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(sub_lkey.to_string());
    queue.push_back(sub_lkey.to_string());
    while let Some(cur) = queue.pop_front() {
        if visited.len() > 32 {
            break;
        }
        if let Some(lt) = logical_types.get(&cur) {
            for b in &lt.resolved_base_class_keys {
                if b == target_lkey {
                    return true;
                }
                if visited.insert(b.clone()) {
                    queue.push_back(b.clone());
                }
            }
        }
    }
    false
}

fn is_protected_accessible(
    declaring_lkey: &str,
    initial_receiver_lkey: &str,
    caller_logical_keys: &BTreeSet<String>,
    is_direct_self_or_base_or_static: bool,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> bool {
    if caller_logical_keys.contains(declaring_lkey) {
        return true;
    }
    let caller_derives = caller_logical_keys
        .iter()
        .any(|ck| logical_type_derives_from(ck, declaring_lkey, logical_types));
    if !caller_derives {
        return false;
    }
    if is_direct_self_or_base_or_static {
        return true;
    }
    caller_logical_keys
        .iter()
        .any(|ck| logical_type_derives_from(initial_receiver_lkey, ck, logical_types))
}

enum MethodResolutionOutcome {
    Resolved(String, String),
    Ambiguous(Vec<String>),
    BlockedPotentiallyApplicable,
    NotFound,
}

#[allow(clippy::too_many_arguments)]
fn resolve_method_on_logical_type(
    logical_key: &str,
    initial_receiver_key: &str,
    is_direct_self_or_base_or_static: bool,
    caller_proj: Option<&str>,
    caller_file: &str,
    caller_logical_keys: &BTreeSet<String>,
    require_static: Option<bool>,
    method_name: &str,
    type_arg_count: usize,
    arg_modes: &[u8],
    arg_kinds: &[CsIrArgKind],
    arg_ident_types: &[CsResolvedValueType],
    has_named_arg: bool,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
    depth: usize,
) -> MethodResolutionOutcome {
    if depth > 8 {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }
    let Some(lt) = logical_types.get(logical_key) else {
        return MethodResolutionOutcome::NotFound;
    };
    if !lt.compatible {
        let cands = lt
            .part_entries
            .iter()
            .map(|e| sym_canonical_key(&extractions[&e.file].0.symbols[e.symbol_idx]))
            .collect();
        return MethodResolutionOutcome::Ambiguous(cands);
    }
    if lt.has_incomplete_members {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }

    let first_kind = extractions[&lt.part_entries[0].file].0.symbols[lt.part_entries[0].symbol_idx]
        .type_meta
        .as_ref()
        .map(|m| m.type_kind);
    let is_interface_type = matches!(first_kind, Some(CsTypeKind::Interface));

    let same_proj = match &lt.scope {
        CsTypeScope::Project(p) => caller_proj == Some(p.as_str()),
        CsTypeScope::FileLocal(f) | CsTypeScope::OrphanFile(f) => caller_file == f,
    };
    let same_type = caller_logical_keys.contains(logical_key);
    let protected_ok = is_protected_accessible(
        logical_key,
        initial_receiver_key,
        caller_logical_keys,
        is_direct_self_or_base_or_static,
        logical_types,
    );

    let mut exact_matches: Vec<(String, String)> = Vec::new();
    let mut implicit_matches: Vec<(String, String)> = Vec::new();
    let mut has_potential_blocker = false;
    let mut has_non_method_name_collision = false;

    for entry in &lt.part_entries {
        let ext = &extractions[&entry.file].0;
        for sym in &ext.symbols {
            if sym.owner_type_symbol_idx != Some(entry.symbol_idx) {
                continue;
            }
            if sym.callable.is_none() && sym.name == method_name {
                has_non_method_name_collision = true;
                continue;
            }
            if let Some(cm) = &sym.callable {
                if sym.kind == "constructor" || cm.is_static_constructor {
                    continue;
                }
                if sym.explicit_interface.is_some()
                    || sym.explicit_interface_spec.is_some()
                    || cm.explicit_interface.is_some()
                    || cm.explicit_interface_spec.is_some()
                {
                    continue;
                }
                if cm.is_extension_method
                    || cm.params.first().is_some_and(|p| p.is_this_extension)
                {
                    if sym.name == method_name {
                        has_potential_blocker = true;
                    }
                    continue;
                }
                if let Some(req_st) = require_static {
                    if sym.modifiers.is_static != req_st {
                        continue;
                    }
                }
                if !is_member_accessible(
                    sym.modifiers.visibility,
                    protected_ok,
                    same_type,
                    same_proj,
                ) {
                    continue;
                }
                match eval_callable_applicability(
                    sym,
                    &entry.file,
                    method_name,
                    type_arg_count,
                    arg_modes,
                    arg_kinds,
                    arg_ident_types,
                    has_named_arg,
                    topo,
                    project_global_usings,
                    incomplete_type_projects,
                    incomplete_global_using_projects,
                    extractions,
                    logical_types,
                ) {
                    CandidateApplicability::NotApplicable => {}
                    CandidateApplicability::PotentiallyApplicable => {
                        let ck = sym_canonical_key(sym);
                        if let Some(cands) = lt.colliding_member_keys.get(&ck) {
                            return MethodResolutionOutcome::Ambiguous(cands.clone());
                        }
                        has_potential_blocker = true;
                    }
                    CandidateApplicability::ProvenExact => {
                        if sym.has_parse_error
                            || sym.identity_stability != IrIdentityStability::DurableCanonical
                            || sym.semantic_collision_detected
                        {
                            has_potential_blocker = true;
                        } else {
                            exact_matches.push((sym_canonical_key(sym), entry.file.clone()));
                        }
                    }
                    CandidateApplicability::ProvenImplicit => {
                        if sym.has_parse_error
                            || sym.identity_stability != IrIdentityStability::DurableCanonical
                            || sym.semantic_collision_detected
                        {
                            has_potential_blocker = true;
                        } else {
                            implicit_matches.push((sym_canonical_key(sym), entry.file.clone()));
                        }
                    }
                }
            }
        }
    }

    if has_non_method_name_collision || has_potential_blocker {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }

    if exact_matches.len() == 1 {
        let (ck, f) = exact_matches.remove(0);
        if let Some(cands) = lt.colliding_member_keys.get(&ck) {
            return MethodResolutionOutcome::Ambiguous(cands.clone());
        }
        return MethodResolutionOutcome::Resolved(ck, f);
    } else if exact_matches.len() > 1 {
        return MethodResolutionOutcome::Ambiguous(
            exact_matches.into_iter().map(|(ck, _)| ck).collect(),
        );
    }

    if implicit_matches.len() == 1 {
        let (ck, f) = implicit_matches.remove(0);
        if let Some(cands) = lt.colliding_member_keys.get(&ck) {
            return MethodResolutionOutcome::Ambiguous(cands.clone());
        }
        return MethodResolutionOutcome::Resolved(ck, f);
    } else if implicit_matches.len() > 1 {
        return MethodResolutionOutcome::Ambiguous(
            implicit_matches.into_iter().map(|(ck, _)| ck).collect(),
        );
    }

    if lt.has_unresolved_base {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }

    let base_keys = if is_interface_type {
        &lt.resolved_base_interface_keys
    } else {
        &lt.resolved_base_class_keys
    };

    let mut base_winners: Vec<(String, String)> = Vec::new();
    for bkey in base_keys {
        match resolve_method_on_logical_type(
            bkey,
            initial_receiver_key,
            is_direct_self_or_base_or_static,
            caller_proj,
            caller_file,
            caller_logical_keys,
            require_static,
            method_name,
            type_arg_count,
            arg_modes,
            arg_kinds,
            arg_ident_types,
            has_named_arg,
            topo,
            project_global_usings,
            incomplete_type_projects,
            incomplete_global_using_projects,
            extractions,
            logical_types,
            depth + 1,
        ) {
            MethodResolutionOutcome::Resolved(ck, f) => base_winners.push((ck, f)),
            MethodResolutionOutcome::Ambiguous(cands) => {
                return MethodResolutionOutcome::Ambiguous(cands);
            }
            MethodResolutionOutcome::BlockedPotentiallyApplicable => {
                return MethodResolutionOutcome::BlockedPotentiallyApplicable;
            }
            MethodResolutionOutcome::NotFound => {}
        }
    }

    if base_winners.len() == 1 {
        let (ck, f) = base_winners.remove(0);
        MethodResolutionOutcome::Resolved(ck, f)
    } else if base_winners.len() > 1 {
        MethodResolutionOutcome::Ambiguous(base_winners.into_iter().map(|(ck, _)| ck).collect())
    } else {
        MethodResolutionOutcome::NotFound
    }
}

fn lookup_var_type_checked(
    ident: &str,
    byte_pos: usize,
    aux: &CsIrAuxExtraction,
    enclosing_type_fqn: Option<&str>,
) -> Option<String> {
    let mut best_local: Option<&CsIrVarBinding> = None;
    for vb in &aux.var_bindings {
        if !vb.is_member
            && vb.name == ident
            && byte_pos >= vb.scope_start_byte
            && byte_pos <= vb.scope_end_byte
            && vb.decl_byte < byte_pos
            && best_local.is_none_or(|b| {
                (vb.scope_end_byte - vb.scope_start_byte)
                    <= (b.scope_end_byte - b.scope_start_byte)
            })
        {
            best_local = Some(vb);
        }
    }
    if let Some(bl) = best_local {
        return Some(bl.raw_type.clone());
    }
    if is_shadowed_by_barrier(aux, ident, byte_pos) {
        return None;
    }
    if let Some(tfqn) = enclosing_type_fqn {
        for vb in &aux.var_bindings {
            if vb.is_member && vb.name == ident && vb.owner_type_fqn.as_deref() == Some(tfqn) {
                return Some(vb.raw_type.clone());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_arg_ident_type(
    ident: &str,
    byte_pos: usize,
    caller_file: &str,
    aux: &CsIrAuxExtraction,
    enclosing_type_fqn: Option<&str>,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
    incomplete_global_using_projects: &BTreeSet<String>,
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> CsResolvedValueType {
    let mut best_local: Option<&CsIrVarBinding> = None;
    for vb in &aux.var_bindings {
        if !vb.is_member
            && vb.name == ident
            && byte_pos >= vb.scope_start_byte
            && byte_pos <= vb.scope_end_byte
            && vb.decl_byte < byte_pos
            && best_local.is_none_or(|b| {
                (vb.scope_end_byte - vb.scope_start_byte)
                    <= (b.scope_end_byte - b.scope_start_byte)
            })
        {
            best_local = Some(vb);
        }
    }
    let chosen = if let Some(bl) = best_local {
        Some(bl)
    } else if is_shadowed_by_barrier(aux, ident, byte_pos) {
        None
    } else if let Some(tfqn) = enclosing_type_fqn {
        aux.var_bindings
            .iter()
            .find(|vb| vb.is_member && vb.name == ident && vb.owner_type_fqn.as_deref() == Some(tfqn))
    } else {
        None
    };
    let Some(vb) = chosen else {
        return CsResolvedValueType::Unknown;
    };
    resolve_simple_type_ref_in_scope(
        &vb.raw_type,
        caller_file,
        vb.decl_byte,
        aux,
        topo,
        project_global_usings,
        incomplete_type_projects,
        incomplete_global_using_projects,
        extractions,
        logical_types,
    )
}

fn csharp_ir_node_kind(sym: &CsSymbol) -> &'static str {
    if let Some(tm) = &sym.type_meta {
        match tm.type_kind {
            CsTypeKind::Class | CsTypeKind::RecordClass => "class",
            CsTypeKind::Struct | CsTypeKind::RecordStruct => "struct",
            CsTypeKind::Interface => "interface",
            CsTypeKind::Enum => "enum",
            CsTypeKind::Delegate => "delegate",
        }
    } else if sym.callable.is_some() {
        if sym.kind == "constructor" {
            "constructor"
        } else {
            "method"
        }
    } else {
        "field"
    }
}

fn fp_to_opt_string(fp: Option<&priornoesis_symbol::Fingerprint>) -> Option<String> {
    fp.map(|f| match f {
        priornoesis_symbol::Fingerprint::AstV2 { blake3_128, .. } => hex::encode(blake3_128),
        other => format!("{other:?}"),
    })
}

// ============================================================================
// CSharpResolvedFile & CSharpGraphBuilder
// ============================================================================

#[derive(Debug, Clone)]
struct CSharpResolvedFile {
    rel_path: String,
    source_bytes: Vec<u8>,
    content_blake3: String,
    extract: CSharpFileExtraction,
    aux: CsIrAuxExtraction,
    summary: FileIrSummary,
    nodes: BTreeMap<String, IrNode>,
    edges: Vec<IrEdge>,
    unresolved: Vec<UnresolvedReference>,
    forward_file_deps: BTreeSet<String>,
    unresolved_waiters: BTreeSet<String>,
}

type CsExtractionMap = BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>;

struct CsResolutionContext {
    project_global_usings: BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: BTreeSet<String>,
    incomplete_global_using_projects: BTreeSet<String>,
    workspace_incomplete_types: bool,
    logical_types: BTreeMap<String, CsLogicalType>,
}

impl CsResolutionContext {
    fn build(
        extractions: &CsExtractionMap, topology: &CsProjectTopology,
        admission: Option<&mut compact_driver::ModelAdmission>,
    ) -> Result<Self, ResourceBudgetError> {
        // Collect project-scoped global usings ONLY for their own admitted project (CS-B-C02).
        let mut project_global_usings: BTreeMap<String, Vec<CsIrUsingEntry>> = BTreeMap::new();
        let mut incomplete_type_projects: BTreeSet<String> = BTreeSet::new();
        let mut incomplete_global_using_projects: BTreeSet<String> = BTreeSet::new();
        let mut workspace_incomplete_types = false;
        for (f, (_, aux)) in extractions {
            if aux.has_conditional_or_malformed_types {
                workspace_incomplete_types = true;
                if let Some(proj) = topology.file_to_project.get(f) {
                    incomplete_type_projects.insert(proj.clone());
                }
            }
            if aux.has_incomplete_global_using {
                if let Some(proj) = topology.file_to_project.get(f) {
                    incomplete_global_using_projects.insert(proj.clone());
                }
            }
            if let Some(proj) = topology.file_to_project.get(f) {
                for u in &aux.usings {
                    if u.is_global {
                        project_global_usings
                            .entry(proj.clone())
                            .or_default()
                            .push(u.clone());
                    }
                }
            }
        }

        let logical_types = build_logical_types(
            extractions,
            topology,
            &project_global_usings,
            &incomplete_type_projects,
            &incomplete_global_using_projects,
            admission,
        )?;

        Ok(Self {
            project_global_usings, incomplete_type_projects,
            incomplete_global_using_projects, workspace_incomplete_types, logical_types,
        })
    }
}

struct CsFileResolution {
    summary: FileIrSummary,
    nodes: BTreeMap<String, IrNode>,
    edges: Vec<IrEdge>,
    unresolved: Vec<UnresolvedReference>,
    forward_file_deps: BTreeSet<String>,
    unresolved_waiters: BTreeSet<String>,
}

fn csharp_declaration_nodes(
    file: &String, ext: &CSharpFileExtraction, aux: &CsIrAuxExtraction,
    topology: &CsProjectTopology,
) -> BTreeMap<String, IrNode> {
    let caller_proj = topology.file_to_project.get(file).map(String::as_str);
    let mut nodes = BTreeMap::new();
    let file_mod_key = format!("{file}::<module>#module");
    let mod_node = IrNode {
        canonical_key: file_mod_key.clone(),
        file_path: file.clone(),
        module_name: caller_proj.unwrap_or("").to_string(),
        container: None,
        name: "<module>".to_string(),
        qualified_name: file.clone(),
        kind: "module".to_string(),
        start_line: 1,
        end_line: 1,
        identity_kind: NodeIdentityKind::Module,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: ext.parse_error_count > 0,
        ast_v2_fp: None, // csr.rs:1500 requires module node ast_fp = [0; 8]
        resolution_fp: framed_blake3_128_pair(
            &aux.csb_file_resolution_fp,
            &topology.topology_fp,
        ),
        docstring: None,
    };
    nodes.insert(file_mod_key.clone(), mod_node);

    for sym in &ext.symbols {
        let ck = sym_canonical_key(sym);
        let kind = csharp_ir_node_kind(sym);
        let node = IrNode {
            canonical_key: ck.clone(),
            file_path: file.clone(),
            module_name: sym.namespace_name.clone().unwrap_or_default(),
            container: sym.container.clone(),
            name: sym.name.clone(),
            qualified_name: sym.qualified_name.clone(),
            kind: kind.to_string(),
            start_line: sym.start_line,
            end_line: sym.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: sym.identity_stability,
            has_parse_error: sym.has_parse_error,
            ast_v2_fp: fp_to_opt_string(sym.fingerprint.as_ref()),
            resolution_fp: aux.csb_file_resolution_fp.clone(),
            docstring: sym.docstring.clone(),
        };
        nodes.insert(ck, node);
    }

    nodes
}

#[allow(clippy::too_many_arguments)]
fn resolve_csharp_file(
    file: &String, ext: &CSharpFileExtraction, aux: &CsIrAuxExtraction,
    content_blake3: &str, topology: &CsProjectTopology, extractions: &CsExtractionMap,
    context: &CsResolutionContext,
    mut admission: Option<&mut crate::partition_driver::ResolverOutputAdmission>,
) -> Result<CsFileResolution, crate::resource::ResourceBudgetError> {
    use crate::partition_driver::ResolverOutputAdmission;
    let CsResolutionContext {
        project_global_usings, incomplete_type_projects,
        incomplete_global_using_projects, workspace_incomplete_types, logical_types,
    } = context;
    let caller_proj = topology.file_to_project.get(file).map(|s| s.as_str());
    let block_reason = topology.file_block_reason.get(file).cloned();

    let nodes = if admission.is_none() {
        csharp_declaration_nodes(file, ext, aux, topology)
    } else {
        BTreeMap::new()
    };
    let mut edges = Vec::new();
    let mut unresolved = Vec::new();
    let mut forward_file_deps = BTreeSet::new();
    let mut unresolved_waiters = BTreeSet::new();

    if let Some(reason) = &block_reason {
        unresolved.push(UnresolvedReference {
            file: file.clone(),
            enclosing_symbol: None,
            line: 1,
            kind: UnresolvedRefKind::Import,
            raw_target: caller_proj.unwrap_or("").to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: reason.clone(),
            },
        });
    }

    let file_mod_key = format!("{file}::<module>#module");
    let file_res_fp = framed_blake3_128_pair(
        &aux.csb_file_resolution_fp,
        &topology.topology_fp,
    );

    // Heritage edges (D-CS-B4 Option 2A: multipart logical types NEVER receive physical edges)
    for h in &ext.heritage {
        ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
        if let Some(owner_sym) = ext
            .symbols
            .get(h.owner_symbol_idx)
            .filter(|s| sym_canonical_key(s) == h.owner_canonical_key)
            .or_else(|| {
                ext.symbols
                    .iter()
                    .find(|s| sym_canonical_key(s) == h.owner_canonical_key)
            })
        {
            let (qual, name, arity, is_global) = extract_name_and_arity(&h.target_type);
            let res = resolve_type_name(
                file,
                owner_sym.decl_start_byte,
                &name,
                qual.as_deref(),
                arity,
                is_global,
                aux,
                topology,
                &project_global_usings,
                &incomplete_type_projects,
                &incomplete_global_using_projects,
                extractions,
                &logical_types,
            );
            match res {
                TypeLookupResult::Unique(lkey) => {
                    if let Some(lt) = logical_types.get(&lkey) {
                        if lt.is_multipart || !lt.compatible {
                            let cands: Vec<String> = lt
                                .part_entries
                                .iter()
                                .map(|e| {
                                    sym_canonical_key(
                                        &extractions[&e.file].0.symbols[e.symbol_idx],
                                    )
                                })
                                .collect();
                            unresolved.push(UnresolvedReference {
                                file: file.clone(),
                                enclosing_symbol: Some(h.owner_canonical_key.clone()),
                                line: owner_sym.start_line,
                                kind: UnresolvedRefKind::Inheritance,
                                raw_target: h.target_type.clone(),
                                reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                    candidates: cands,
                                },
                            });
                        } else if let Some(entry) = lt.part_entries.first() {
                            let target_sym =
                                &extractions[&entry.file].0.symbols[entry.symbol_idx];
                            if entry.file != *file {
                                forward_file_deps.insert(entry.file.clone());
                            }
                            let prov = if owner_sym.kind == "interface" {
                                EdgeProvenanceKind::InterfaceExtends
                            } else if target_sym.kind == "interface" {
                                EdgeProvenanceKind::ImplementsInterface
                            } else {
                                EdgeProvenanceKind::ExplicitClassBase
                            };
                            edges.push(IrEdge::new(
                                h.owner_canonical_key.clone(),
                                sym_canonical_key(target_sym),
                                RelationKind::Inherits,
                                prov,
                                file.clone(),
                                owner_sym.start_line,
                                vec![h.target_type.clone()],
                            ));
                        }
                    }
                }
                TypeLookupResult::Ambiguous(cands) => {
                    unresolved.push(UnresolvedReference {
                        file: file.clone(),
                        enclosing_symbol: Some(h.owner_canonical_key.clone()),
                        line: owner_sym.start_line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: h.target_type.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                    });
                }
                TypeLookupResult::BlockedIncomplete => {
                    unresolved.push(UnresolvedReference {
                        file: file.clone(),
                        enclosing_symbol: Some(h.owner_canonical_key.clone()),
                        line: owner_sym.start_line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: h.target_type.clone(),
                        reason: UnresolvedRefReason::UnboundName,
                    });
                }
                TypeLookupResult::NotFound => {
                    if let Some(proj) = caller_proj {
                        unresolved_waiters.insert(format!("cs:proj:{proj}:name:{name}"));
                    }
                    unresolved.push(UnresolvedReference {
                        file: file.clone(),
                        enclosing_symbol: Some(h.owner_canonical_key.clone()),
                        line: owner_sym.start_line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: h.target_type.clone(),
                        reason: if caller_proj.is_none() {
                            UnresolvedRefReason::ExternalOrMissingModule
                        } else {
                            UnresolvedRefReason::SymbolNotFoundInModule
                        },
                    });
                }
            }
        }
    }

    // Type ref events
    for tr in &aux.type_refs {
        ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
        if tr.isolated {
            continue;
        }
        let src_key = tr
            .enclosing_symbol
            .clone()
            .unwrap_or_else(|| file_mod_key.clone());
        match resolve_type_name(
            file,
            tr.byte_offset,
            &tr.base_name,
            tr.qualifier.as_deref(),
            tr.generic_arity,
            tr.is_global_qualified,
            aux,
            topology,
            &project_global_usings,
            &incomplete_type_projects,
            &incomplete_global_using_projects,
            extractions,
            &logical_types,
        ) {
            TypeLookupResult::Unique(lkey) => {
                if let Some(lt) = logical_types.get(&lkey) {
                    if lt.is_multipart || !lt.compatible {
                        let cands: Vec<String> = lt
                            .part_entries
                            .iter()
                            .map(|e| {
                                sym_canonical_key(
                                    &extractions[&e.file].0.symbols[e.symbol_idx],
                                )
                            })
                            .collect();
                        unresolved.push(UnresolvedReference {
                            file: file.clone(),
                            enclosing_symbol: tr.enclosing_symbol.clone(),
                            line: tr.line,
                            kind: UnresolvedRefKind::Reference,
                            raw_target: tr.raw_type.clone(),
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                candidates: cands,
                            },
                        });
                    } else if let Some(entry) = lt.part_entries.first() {
                        let target_sym =
                            &extractions[&entry.file].0.symbols[entry.symbol_idx];
                        if entry.file != *file {
                            forward_file_deps.insert(entry.file.clone());
                        }
                        edges.push(IrEdge::new(
                            src_key,
                            sym_canonical_key(target_sym),
                            RelationKind::References,
                            EdgeProvenanceKind::TypeAnnotationReference,
                            file.clone(),
                            tr.line,
                            vec![tr.raw_type.clone()],
                        ));
                    }
                }
            }
            TypeLookupResult::Ambiguous(cands) => {
                unresolved.push(UnresolvedReference {
                    file: file.clone(),
                    enclosing_symbol: tr.enclosing_symbol.clone(),
                    line: tr.line,
                    kind: UnresolvedRefKind::Reference,
                    raw_target: tr.raw_type.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                });
            }
            TypeLookupResult::BlockedIncomplete => {
                unresolved.push(UnresolvedReference {
                    file: file.clone(),
                    enclosing_symbol: tr.enclosing_symbol.clone(),
                    line: tr.line,
                    kind: UnresolvedRefKind::Reference,
                    raw_target: tr.raw_type.clone(),
                    reason: UnresolvedRefReason::UnboundName,
                });
            }
            TypeLookupResult::NotFound => {
                if let Some(proj) = caller_proj {
                    unresolved_waiters
                        .insert(format!("cs:proj:{proj}:name:{}", tr.base_name));
                }
            }
        }
    }

    // Call events (CS-B-C03 + R03-A..D)
    for call in &aux.calls {
        ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
        if call.isolated {
            continue;
        }
        let src_key = call
            .enclosing_symbol
            .clone()
            .unwrap_or_else(|| file_mod_key.clone());

        // Exact enclosing physical caller type chain (innermost -> outermost)
        let mut enc_types_at_call: Vec<(&CsSymbol, usize)> = ext
            .symbols
            .iter()
            .filter(|s| {
                s.type_meta.is_some()
                    && call.byte_offset >= s.decl_start_byte
                    && call.byte_offset <= s.stmt_end_byte
            })
            .map(|s| (s, s.stmt_end_byte.saturating_sub(s.decl_start_byte)))
            .collect();
        enc_types_at_call.sort_by_key(|(_, span)| *span);
        let caller_logical_keys: BTreeSet<String> = enc_types_at_call
            .iter()
            .map(|(s, _)| logical_type_key_for_sym(file, s, topology).2)
            .collect();
        let innermost_enc_sym = enc_types_at_call.first().map(|(s, _)| *s);
        let enc_tfqn = innermost_enc_sym.map(|s| s.qualified_name.clone());

        let mut enc_callable: Option<&CsSymbol> = None;
        let mut best_c_span = usize::MAX;
        for sym in &ext.symbols {
            if sym.callable.is_some()
                && call.byte_offset >= sym.decl_start_byte
                && call.byte_offset <= sym.stmt_end_byte
            {
                let sp = sym.stmt_end_byte.saturating_sub(sym.decl_start_byte);
                if sp < best_c_span {
                    best_c_span = sp;
                    enc_callable = Some(sym);
                }
            }
        }
        let caller_is_static = if let Some(csym) = enc_callable {
            Some(csym.modifiers.is_static)
        } else {
            Some(false)
        };

        let arg_ident_types: Vec<CsResolvedValueType> = call
            .arg_kinds
            .iter()
            .map(|ak| match ak {
                CsIrArgKind::Ident(id) => resolve_arg_ident_type(
                    id,
                    call.byte_offset,
                    file,
                    aux,
                    enc_tfqn.as_deref(),
                    topology,
                    &project_global_usings,
                    &incomplete_type_projects,
                    &incomplete_global_using_projects,
                    extractions,
                    &logical_types,
                ),
                _ => CsResolvedValueType::Unknown,
            })
            .collect();

        if call.is_object_creation {
            // D-CS-3 + R03-C: Never synthesize implicit constructors or emit Calls to type nodes.
            let (qual, name, arity, is_global) = extract_name_and_arity(&call.raw_target);
            let mut ctor_outcome = MethodResolutionOutcome::NotFound;
            if aux.incomplete_using_context
                || caller_proj.is_some_and(|p| incomplete_global_using_projects.contains(p))
            {
                ctor_outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
            } else {
                match resolve_type_name(
                    file,
                    call.byte_offset,
                    &name,
                    qual.as_deref(),
                    arity,
                    is_global,
                    aux,
                    topology,
                    &project_global_usings,
                    &incomplete_type_projects,
                    &incomplete_global_using_projects,
                    extractions,
                    &logical_types,
                ) {
                    TypeLookupResult::Unique(lkey) => {
                        if let Some(lt) = logical_types.get(&lkey) {
                            if !lt.compatible {
                                let cands = lt
                                    .part_entries
                                    .iter()
                                    .map(|e| {
                                        sym_canonical_key(
                                            &extractions[&e.file].0.symbols[e.symbol_idx],
                                        )
                                    })
                                    .collect();
                                ctor_outcome = MethodResolutionOutcome::Ambiguous(cands);
                            } else if lt.is_multipart || lt.has_incomplete_members {
                                ctor_outcome =
                                    MethodResolutionOutcome::BlockedPotentiallyApplicable;
                            } else {
                                let entry = &lt.part_entries[0];
                                let targ_ext = &extractions[&entry.file].0;
                                let tsym = &targ_ext.symbols[entry.symbol_idx];
                                let tkind = tsym.type_meta.as_ref().map(|m| m.type_kind);
                                let instantiable = !matches!(
                                    tkind,
                                    Some(
                                        CsTypeKind::Interface
                                            | CsTypeKind::Enum
                                            | CsTypeKind::Delegate
                                    )
                                ) && !tsym.modifiers.is_abstract
                                    && !tsym.modifiers.is_static;
                                if instantiable {
                                    let same_proj = match &lt.scope {
                                        CsTypeScope::Project(p) => {
                                            caller_proj == Some(p.as_str())
                                        }
                                        CsTypeScope::FileLocal(f)
                                        | CsTypeScope::OrphanFile(f) => file == f,
                                    };
                                    let same_type = caller_logical_keys.contains(&lkey);
                                    let mut exact_ctors = Vec::new();
                                    let mut impl_ctors = Vec::new();
                                    let mut has_ctor_blocker = false;
                                    for sym in &targ_ext.symbols {
                                        if sym.kind == "constructor"
                                            && sym.owner_type_symbol_idx
                                                == Some(entry.symbol_idx)
                                        {
                                            let Some(cm) = &sym.callable else {
                                                continue;
                                            };
                                            if cm.is_static_constructor
                                                || sym.modifiers.is_static
                                            {
                                                continue;
                                            }
                                            if !is_member_accessible(
                                                sym.modifiers.visibility,
                                                same_type,
                                                same_type,
                                                same_proj,
                                            ) {
                                                continue;
                                            }
                                            match eval_callable_applicability(
                                                sym,
                                                &entry.file,
                                                &sym.name,
                                                0,
                                                &call.arg_modes,
                                                &call.arg_kinds,
                                                &arg_ident_types,
                                                call.has_named_arg,
                                                topology,
                                                &project_global_usings,
                                                &incomplete_type_projects,
                                                &incomplete_global_using_projects,
                                                extractions,
                                                &logical_types,
                                            ) {
                                                CandidateApplicability::NotApplicable => {}
                                                CandidateApplicability::PotentiallyApplicable => {
                                                    has_ctor_blocker = true;
                                                }
                                                CandidateApplicability::ProvenExact => {
                                                    if sym.has_parse_error
                                                        || sym.identity_stability
                                                            != IrIdentityStability::DurableCanonical
                                                        || sym.semantic_collision_detected
                                                    {
                                                        has_ctor_blocker = true;
                                                    } else {
                                                        exact_ctors.push((
                                                            sym_canonical_key(sym),
                                                            entry.file.clone(),
                                                        ));
                                                    }
                                                }
                                                CandidateApplicability::ProvenImplicit => {
                                                    if sym.has_parse_error
                                                        || sym.identity_stability
                                                            != IrIdentityStability::DurableCanonical
                                                        || sym.semantic_collision_detected
                                                    {
                                                        has_ctor_blocker = true;
                                                    } else {
                                                        impl_ctors.push((
                                                            sym_canonical_key(sym),
                                                            entry.file.clone(),
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if has_ctor_blocker {
                                        ctor_outcome =
                                            MethodResolutionOutcome::BlockedPotentiallyApplicable;
                                    } else if exact_ctors.len() == 1 {
                                        let (ck, f) = exact_ctors.remove(0);
                                        if let Some(cands) =
                                            lt.colliding_member_keys.get(&ck)
                                        {
                                            ctor_outcome = MethodResolutionOutcome::Ambiguous(
                                                cands.clone(),
                                            );
                                        } else {
                                            ctor_outcome =
                                                MethodResolutionOutcome::Resolved(ck, f);
                                        }
                                    } else if exact_ctors.len() > 1 {
                                        ctor_outcome = MethodResolutionOutcome::Ambiguous(
                                            exact_ctors.into_iter().map(|(c, _)| c).collect(),
                                        );
                                    } else if impl_ctors.len() == 1 {
                                        let (ck, f) = impl_ctors.remove(0);
                                        if let Some(cands) =
                                            lt.colliding_member_keys.get(&ck)
                                        {
                                            ctor_outcome = MethodResolutionOutcome::Ambiguous(
                                                cands.clone(),
                                            );
                                        } else {
                                            ctor_outcome =
                                                MethodResolutionOutcome::Resolved(ck, f);
                                        }
                                    } else if impl_ctors.len() > 1 {
                                        ctor_outcome = MethodResolutionOutcome::Ambiguous(
                                            impl_ctors.into_iter().map(|(c, _)| c).collect(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    TypeLookupResult::Ambiguous(cands) => {
                        ctor_outcome = MethodResolutionOutcome::Ambiguous(cands);
                    }
                    TypeLookupResult::BlockedIncomplete => {
                        ctor_outcome =
                            MethodResolutionOutcome::BlockedPotentiallyApplicable;
                    }
                    TypeLookupResult::NotFound => {}
                }
            }

            match ctor_outcome {
                MethodResolutionOutcome::Resolved(dst_key, dst_file) => {
                    let prov = if dst_file != *file {
                        forward_file_deps.insert(dst_file);
                        EdgeProvenanceKind::ImportedDirectCall
                    } else {
                        EdgeProvenanceKind::LexicalDirectCall
                    };
                    edges.push(IrEdge::new(
                        src_key,
                        dst_key,
                        RelationKind::Calls,
                        prov,
                        file.clone(),
                        call.line,
                        vec![call.raw_target.clone()],
                    ));
                }
                MethodResolutionOutcome::Ambiguous(cands) => {
                    unresolved.push(UnresolvedReference {
                        file: file.clone(),
                        enclosing_symbol: call.enclosing_symbol.clone(),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                    });
                }
                MethodResolutionOutcome::BlockedPotentiallyApplicable => {
                    unresolved.push(UnresolvedReference {
                        file: file.clone(),
                        enclosing_symbol: call.enclosing_symbol.clone(),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: UnresolvedRefReason::UnboundName,
                    });
                }
                MethodResolutionOutcome::NotFound => {
                    if let Some(proj) = caller_proj {
                        unresolved_waiters.insert(format!("cs:proj:{proj}:name:{name}"));
                    }
                    unresolved.push(UnresolvedReference {
                        file: file.clone(),
                        enclosing_symbol: call.enclosing_symbol.clone(),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.raw_target.clone(),
                        reason: if caller_proj.is_none() {
                            UnresolvedRefReason::ExternalOrMissingModule
                        } else {
                            UnresolvedRefReason::SymbolNotFoundInModule
                        },
                    });
                }
            }
            continue;
        }

        let mut outcome = MethodResolutionOutcome::NotFound;

        if aux.incomplete_using_context
            || caller_proj.is_some_and(|p| incomplete_global_using_projects.contains(p))
        {
            outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
        } else {
            match &call.receiver {
                CsIrReceiverKind::Unqualified => {
                    if is_shadowed_by_barrier(aux, &call.method_name, call.byte_offset)
                        || has_active_using_static(
                            file,
                            call.byte_offset,
                            aux,
                            topology,
                            &project_global_usings,
                        )
                    {
                        outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                    } else if let Some(enc_sym) = innermost_enc_sym {
                        let lkey =
                            logical_type_key_for_sym(file, enc_sym, topology).2;
                        let req_static = match caller_is_static {
                            Some(true) => Some(true),
                            Some(false) => None,
                            None => Some(true),
                        };
                        outcome = resolve_method_on_logical_type(
                            &lkey,
                            &lkey,
                            true,
                            caller_proj,
                            file,
                            &caller_logical_keys,
                            req_static,
                            &call.method_name,
                            call.type_arg_count,
                            &call.arg_modes,
                            &call.arg_kinds,
                            &arg_ident_types,
                            call.has_named_arg,
                            topology,
                            &project_global_usings,
                            &incomplete_type_projects,
                            &incomplete_global_using_projects,
                            extractions,
                            &logical_types,
                            0,
                        );
                        if enc_types_at_call.len() > 1
                            && matches!(outcome, MethodResolutionOutcome::NotFound)
                        {
                            outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                        }
                    }
                }
                CsIrReceiverKind::This => {
                    if caller_is_static != Some(false) {
                        outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                    } else if let Some(enc_sym) = innermost_enc_sym {
                        let lkey =
                            logical_type_key_for_sym(file, enc_sym, topology).2;
                        outcome = resolve_method_on_logical_type(
                            &lkey,
                            &lkey,
                            true,
                            caller_proj,
                            file,
                            &caller_logical_keys,
                            Some(false),
                            &call.method_name,
                            call.type_arg_count,
                            &call.arg_modes,
                            &call.arg_kinds,
                            &arg_ident_types,
                            call.has_named_arg,
                            topology,
                            &project_global_usings,
                            &incomplete_type_projects,
                            &incomplete_global_using_projects,
                            extractions,
                            &logical_types,
                            0,
                        );
                    }
                }
                CsIrReceiverKind::Base => {
                    if caller_is_static != Some(false) {
                        outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                    } else if let Some(enc_sym) = innermost_enc_sym {
                        let lkey =
                            logical_type_key_for_sym(file, enc_sym, topology).2;
                        if let Some(lt) = logical_types.get(&lkey) {
                            if !lt.compatible
                                || lt.has_unresolved_base
                                || lt.resolved_base_class_keys.len() != 1
                            {
                                outcome =
                                    MethodResolutionOutcome::BlockedPotentiallyApplicable;
                            } else {
                                let bkey = &lt.resolved_base_class_keys[0];
                                outcome = resolve_method_on_logical_type(
                                    bkey,
                                    &lkey,
                                    true,
                                    caller_proj,
                                    file,
                                    &caller_logical_keys,
                                    Some(false),
                                    &call.method_name,
                                    call.type_arg_count,
                                    &call.arg_modes,
                                    &call.arg_kinds,
                                    &arg_ident_types,
                                    call.has_named_arg,
                                    topology,
                                    &project_global_usings,
                                    &incomplete_type_projects,
                                    &incomplete_global_using_projects,
                                    extractions,
                                    &logical_types,
                                    1,
                                );
                            }
                        }
                    }
                }
                CsIrReceiverKind::ObjectCreation(type_raw) => {
                    let (qual, name, arity, is_global) = extract_name_and_arity(type_raw);
                    match resolve_type_name(
                        file,
                        call.byte_offset,
                        &name,
                        qual.as_deref(),
                        arity,
                        is_global,
                        aux,
                        topology,
                        &project_global_usings,
                        &incomplete_type_projects,
                        &incomplete_global_using_projects,
                        extractions,
                        &logical_types,
                    ) {
                        TypeLookupResult::Unique(lkey) => {
                            outcome = resolve_method_on_logical_type(
                                &lkey,
                                &lkey,
                                false,
                                caller_proj,
                                file,
                                &caller_logical_keys,
                                Some(false),
                                &call.method_name,
                                call.type_arg_count,
                                &call.arg_modes,
                                &call.arg_kinds,
                                &arg_ident_types,
                                call.has_named_arg,
                                topology,
                                &project_global_usings,
                                &incomplete_type_projects,
                                &incomplete_global_using_projects,
                                extractions,
                                &logical_types,
                                0,
                            );
                        }
                        TypeLookupResult::Ambiguous(cands) => {
                            outcome = MethodResolutionOutcome::Ambiguous(cands);
                        }
                        TypeLookupResult::BlockedIncomplete => {
                            outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                        }
                        TypeLookupResult::NotFound => {}
                    }
                }
                CsIrReceiverKind::Ident(id) => {
                    if let Some(var_ty) = lookup_var_type_checked(
                        id,
                        call.byte_offset,
                        aux,
                        enc_tfqn.as_deref(),
                    ) {
                        let (qual, name, arity, is_global) =
                            extract_name_and_arity(&var_ty);
                        match resolve_type_name(
                            file,
                            call.byte_offset,
                            &name,
                            qual.as_deref(),
                            arity,
                            is_global,
                            aux,
                            topology,
                            &project_global_usings,
                            &incomplete_type_projects,
                            &incomplete_global_using_projects,
                            extractions,
                            &logical_types,
                        ) {
                            TypeLookupResult::Unique(lkey) => {
                                outcome = resolve_method_on_logical_type(
                                    &lkey,
                                    &lkey,
                                    false,
                                    caller_proj,
                                    file,
                                    &caller_logical_keys,
                                    Some(false),
                                    &call.method_name,
                                    call.type_arg_count,
                                    &call.arg_modes,
                                    &call.arg_kinds,
                                    &arg_ident_types,
                                    call.has_named_arg,
                                    topology,
                                    &project_global_usings,
                                    &incomplete_type_projects,
                                    &incomplete_global_using_projects,
                                    extractions,
                                    &logical_types,
                                    0,
                                );
                            }
                            TypeLookupResult::Ambiguous(cands) => {
                                outcome = MethodResolutionOutcome::Ambiguous(cands);
                            }
                            TypeLookupResult::BlockedIncomplete => {
                                outcome =
                                    MethodResolutionOutcome::BlockedPotentiallyApplicable;
                            }
                            TypeLookupResult::NotFound => {
                                if var_ty == "var" || var_ty == "dynamic" {
                                    outcome =
                                        MethodResolutionOutcome::BlockedPotentiallyApplicable;
                                }
                            }
                        }
                    } else if is_shadowed_by_barrier(aux, id, call.byte_offset) {
                        outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                    } else {
                        match resolve_type_name(
                            file,
                            call.byte_offset,
                            id,
                            None,
                            0,
                            false,
                            aux,
                            topology,
                            &project_global_usings,
                            &incomplete_type_projects,
                            &incomplete_global_using_projects,
                            extractions,
                            &logical_types,
                        ) {
                            TypeLookupResult::Unique(lkey) => {
                                outcome = resolve_method_on_logical_type(
                                    &lkey,
                                    &lkey,
                                    true,
                                    caller_proj,
                                    file,
                                    &caller_logical_keys,
                                    Some(true),
                                    &call.method_name,
                                    call.type_arg_count,
                                    &call.arg_modes,
                                    &call.arg_kinds,
                                    &arg_ident_types,
                                    call.has_named_arg,
                                    topology,
                                    &project_global_usings,
                                    &incomplete_type_projects,
                                    &incomplete_global_using_projects,
                                    extractions,
                                    &logical_types,
                                    0,
                                );
                            }
                            TypeLookupResult::Ambiguous(cands) => {
                                outcome = MethodResolutionOutcome::Ambiguous(cands);
                            }
                            TypeLookupResult::BlockedIncomplete => {
                                outcome =
                                    MethodResolutionOutcome::BlockedPotentiallyApplicable;
                            }
                            TypeLookupResult::NotFound => {}
                        }
                    }
                }
                CsIrReceiverKind::Chain(parts) => {
                    if parts.len() >= 2 {
                        let head = &parts[0];
                        if is_shadowed_by_barrier(aux, head, call.byte_offset)
                            || lookup_var_type_checked(
                                head,
                                call.byte_offset,
                                aux,
                                enc_tfqn.as_deref(),
                            )
                            .is_some()
                        {
                            outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                        } else {
                            let qual = parts[..parts.len() - 1].join(".");
                            let name = &parts[parts.len() - 1];
                            match resolve_type_name(
                                file,
                                call.byte_offset,
                                name,
                                Some(&qual),
                                0,
                                false,
                                aux,
                                topology,
                                &project_global_usings,
                                &incomplete_type_projects,
                                &incomplete_global_using_projects,
                                extractions,
                                &logical_types,
                            ) {
                                TypeLookupResult::Unique(lkey) => {
                                    outcome = resolve_method_on_logical_type(
                                        &lkey,
                                        &lkey,
                                        true,
                                        caller_proj,
                                        file,
                                        &caller_logical_keys,
                                        Some(true),
                                        &call.method_name,
                                        call.type_arg_count,
                                        &call.arg_modes,
                                        &call.arg_kinds,
                                        &arg_ident_types,
                                        call.has_named_arg,
                                        topology,
                                        &project_global_usings,
                                        &incomplete_type_projects,
                                        &incomplete_global_using_projects,
                                        extractions,
                                        &logical_types,
                                        0,
                                    );
                                }
                                TypeLookupResult::Ambiguous(cands) => {
                                    outcome = MethodResolutionOutcome::Ambiguous(cands);
                                }
                                TypeLookupResult::BlockedIncomplete => {
                                    outcome =
                                        MethodResolutionOutcome::BlockedPotentiallyApplicable;
                                }
                                TypeLookupResult::NotFound => {}
                            }
                        }
                    }
                }
                CsIrReceiverKind::GlobalQualified | CsIrReceiverKind::Complex => {}
            }
        }

        match outcome {
            MethodResolutionOutcome::Resolved(dst_key, dst_file) => {
                let prov_kind = if dst_file != *file {
                    forward_file_deps.insert(dst_file);
                    EdgeProvenanceKind::ImportedDirectCall
                } else {
                    EdgeProvenanceKind::LexicalDirectCall
                };
                edges.push(IrEdge::new(
                    src_key,
                    dst_key,
                    RelationKind::Calls,
                    prov_kind,
                    file.clone(),
                    call.line,
                    vec![call.raw_target.clone()],
                ));
            }
            MethodResolutionOutcome::Ambiguous(cands) => {
                unresolved.push(UnresolvedReference {
                    file: file.clone(),
                    enclosing_symbol: call.enclosing_symbol.clone(),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.raw_target.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                });
            }
            MethodResolutionOutcome::BlockedPotentiallyApplicable => {
                unresolved.push(UnresolvedReference {
                    file: file.clone(),
                    enclosing_symbol: call.enclosing_symbol.clone(),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.raw_target.clone(),
                    reason: UnresolvedRefReason::UnboundName,
                });
            }
            MethodResolutionOutcome::NotFound => {
                if let Some(proj) = caller_proj {
                    unresolved_waiters
                        .insert(format!("cs:proj:{proj}:member:{}", call.method_name));
                }
                unresolved.push(UnresolvedReference {
                    file: file.clone(),
                    enclosing_symbol: call.enclosing_symbol.clone(),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.raw_target.clone(),
                    reason: if caller_proj.is_none() {
                        UnresolvedRefReason::ExternalOrMissingModule
                    } else {
                        UnresolvedRefReason::SymbolNotFoundInModule
                    },
                });
            }
        }
    }

    ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
    unresolved.sort();
    unresolved.dedup();
    let is_complete = ext.parse_error_count == 0
        && block_reason.is_none()
        && !topology.workspace_has_unbounded
        && !aux.incomplete_using_context
        && !*workspace_incomplete_types;

    let summary = FileIrSummary {
        rel_path: file.clone(),
        module_name: caller_proj.unwrap_or("").to_string(),
        content_blake3: content_blake3.to_owned(),
        body_fp: ext.body_fp.clone(),
        resolution_fp: file_res_fp,
        resolution_completeness: if is_complete {
            IrResolutionCompleteness::Complete
        } else {
            IrResolutionCompleteness::ConservativeApproximate
        },
        has_wildcard_import: false,
        parse_error_count: ext.parse_error_count,
        capability: FileCapability {
            language: "csharp".to_string(),
            analysis_tier: 1, // D-CS-B2 Option 1
            parse_status: ext.parse_status.as_str().to_string(),
            symbol_resolution: if ext.parse_status == crate::csharp_lang::CSharpParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "ast_v2_local".to_string()
            },
            call_graph: if ext.parse_status == crate::csharp_lang::CSharpParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "csharp_ast_v2_cross_file".to_string()
            },
            unresolved_references: unresolved.len() as u32,
        },
    };

    Ok(CsFileResolution {
        summary, nodes, edges, unresolved, forward_file_deps, unresolved_waiters,
    })
}

#[derive(Debug, Clone)]
pub struct CSharpGraphBuilder {
    graph: GraphIr,
    rev_deps: ReverseDependencyIndex,
    manifests: BTreeMap<String, Vec<u8>>,
    sources: BTreeMap<String, Vec<u8>>,
    extractions: BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    resolved_files: BTreeMap<String, CSharpResolvedFile>,
    topology: CsProjectTopology,
}

impl CSharpGraphBuilder {
    pub fn build_from_sources(sources: &BTreeMap<String, Vec<u8>>) -> Self {
        Self::build_from_sources_and_manifests(sources, &BTreeMap::new())
    }

    pub fn build_from_sources_and_manifests(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> Self {
        let mut norm_manifests = BTreeMap::new();
        for (k, v) in manifests {
            if is_csharp_manifest_rel_path(k) {
                norm_manifests.insert(normalize_csharp_rel_path(k), v.clone());
            }
        }
        let mut parser = new_csharp_parser();
        let mut norm_sources = BTreeMap::new();
        let mut extractions = BTreeMap::new();
        for (k, v) in sources {
            let nk = normalize_csharp_rel_path(k);
            if nk.ends_with(".cs") && !is_csharp_bin_or_obj_rel_path(&nk, &norm_manifests) {
                let (ext, aux) = parse_csharp_file_for_ir_with_parser(parser.as_mut(), &nk, v);
                norm_sources.insert(nk.clone(), v.clone());
                extractions.insert(nk, (ext, aux));
            }
        }

        let source_paths: BTreeSet<String> = norm_sources.keys().cloned().collect();
        let topology = build_project_topology(&norm_manifests, &source_paths);

        let mut builder = Self {
            graph: GraphIr::default(),
            rev_deps: ReverseDependencyIndex::default(),
            manifests: norm_manifests,
            sources: norm_sources,
            extractions,
            resolved_files: BTreeMap::new(),
            topology,
        };
        let all_files: BTreeSet<String> = builder.extractions.keys().cloned().collect();
        builder.resolve_files(&all_files);
        builder.rebuild_graph_ir();
        builder
    }

    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    fn resolve_files(&mut self, target_files: &BTreeSet<String>) {
        let context = CsResolutionContext::build(&self.extractions, &self.topology, None)
            .expect("compatibility logical model has no budget admission");
        for file in target_files {
            let Some((ext, aux)) = self.extractions.get(file) else { continue };
            let source_bytes = self.sources.get(file).cloned().unwrap_or_default();
            let content_blake3 = blake3::hash(&source_bytes).to_hex().to_string();
            let CsFileResolution { summary, nodes, edges, unresolved, forward_file_deps, unresolved_waiters } =
                resolve_csharp_file(file, ext, aux, &content_blake3, &self.topology, &self.extractions, &context, None)
                .expect("unmetered C# resolution");
            self.resolved_files.insert(file.clone(), CSharpResolvedFile {
                rel_path: file.clone(), source_bytes, content_blake3, extract: ext.clone(),
                aux: aux.clone(), summary, nodes, edges, unresolved, forward_file_deps, unresolved_waiters,
            });
        }
    }

    fn rebuild_graph_ir(&mut self) {
        let mut graph = GraphIr::default();
        let mut rev = ReverseDependencyIndex::default();

        for (file, rf) in &self.resolved_files {
            graph.files.insert(file.clone(), rf.summary.clone());
            for (k, n) in &rf.nodes {
                graph.nodes.insert(k.clone(), std::sync::Arc::new(n.clone()));
            }
            for e in &rf.edges {
                graph.edges.insert(std::sync::Arc::new(e.clone()));
            }
            for u in &rf.unresolved {
                graph.unresolved_references.insert(std::sync::Arc::new(u.clone()));
            }
            if !rf.forward_file_deps.is_empty() {
                rev.forward_deps
                    .insert(file.clone(), rf.forward_file_deps.clone());
            }
            for w in &rf.unresolved_waiters {
                rev.unresolved_module_waiters
                    .entry(w.clone())
                    .or_default()
                    .insert(file.clone());
            }
        }
        rev.rebuild_from_forward();
        graph.dependencies = rev.clone();
        self.graph = graph;
        self.rev_deps = rev;
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_staged_check(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            |_, _| Ok(()),
        )
    }

    pub fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let mut staged = self.clone();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut reparsed_files = BTreeSet::new();
        let mut removed_files = BTreeSet::new();
        let mut provider_changed_files = BTreeSet::new();
        let mut global_surface_changed = false;

        let mut manifest_changed = false;
        for m in removed_manifests {
            let nm = normalize_csharp_rel_path(m);
            if staged.manifests.remove(&nm).is_some() {
                manifest_changed = true;
            }
        }
        for (m, bytes) in updated_manifests {
            let nm = normalize_csharp_rel_path(m);
            if is_csharp_manifest_rel_path(&nm) && staged.manifests.get(&nm) != Some(bytes) {
                staged.manifests.insert(nm, bytes.clone());
                manifest_changed = true;
            }
        }

        for r in removed_sources {
            let nr = normalize_csharp_rel_path(r);
            if staged.sources.remove(&nr).is_some() {
                if let Some((_, old_aux)) = self.extractions.get(&nr) {
                    if old_aux.usings.iter().any(|us| us.is_global)
                        || old_aux.has_conditional_or_malformed_types
                        || old_aux.has_incomplete_global_using
                        || old_aux.incomplete_using_context
                    {
                        global_surface_changed = true;
                    }
                }
                staged.extractions.remove(&nr);
                staged.resolved_files.remove(&nr);
                removed_files.insert(nr.clone());
                provider_changed_files.insert(nr.clone());
                invalidation_map
                    .entry(nr)
                    .or_default()
                    .insert(InvalidationReason::FileDeleted);
            }
        }

        let mut parser = new_csharp_parser();
        for (u, bytes) in updated_sources {
            let nu = normalize_csharp_rel_path(u);
            if nu.ends_with(".cs") && !is_csharp_bin_or_obj_rel_path(&nu, &staged.manifests) {
                let old_prov_fp = self
                    .extractions
                    .get(&nu)
                    .map(|(_, a)| a.csb_provider_fp.clone());
                let (ext, aux) = parse_csharp_file_for_ir_with_parser(parser.as_mut(), &nu, bytes);
                if old_prov_fp.as_deref() != Some(aux.csb_provider_fp.as_str()) {
                    provider_changed_files.insert(nu.clone());
                    if aux.usings.iter().any(|us| us.is_global)
                        || aux.has_conditional_or_malformed_types
                        || aux.has_incomplete_global_using
                        || self
                            .extractions
                            .get(&nu)
                            .is_some_and(|(_, oa)| {
                                oa.usings.iter().any(|us| us.is_global)
                                    || oa.has_conditional_or_malformed_types
                                    || oa.has_incomplete_global_using
                            })
                    {
                        global_surface_changed = true;
                    }
                }
                staged.sources.insert(nu.clone(), bytes.clone());
                staged.extractions.insert(nu.clone(), (ext, aux));
                reparsed_files.insert(nu.clone());
                invalidation_map
                    .entry(nu)
                    .or_default()
                    .insert(InvalidationReason::FileContentChanged);
            }
        }

        if manifest_changed {
            let to_prune: Vec<String> = staged
                .sources
                .keys()
                .filter(|p| is_csharp_bin_or_obj_rel_path(p, &staged.manifests))
                .cloned()
                .collect();
            for p in to_prune {
                staged.sources.remove(&p);
                staged.extractions.remove(&p);
                staged.resolved_files.remove(&p);
                removed_files.insert(p);
            }
        }

        let source_paths: BTreeSet<String> = staged.sources.keys().cloned().collect();
        staged.topology = build_project_topology(&staged.manifests, &source_paths);

        let mut reresolved_files = BTreeSet::new();
        let mut conservative_fallback_triggered = false;
        let mut approx_changed_files = BTreeSet::new();
        for f in reparsed_files.iter().chain(removed_files.iter()) {
            let was_approx = self
                .resolved_files
                .get(f)
                .is_some_and(|rf| {
                    rf.summary.resolution_completeness
                        == IrResolutionCompleteness::ConservativeApproximate
                });
            if was_approx {
                approx_changed_files.insert(f.clone());
                conservative_fallback_triggered = true;
            }
        }
        if manifest_changed || global_surface_changed || conservative_fallback_triggered {
            reresolved_files = source_paths.clone();
            conservative_fallback_triggered = true;
            approx_changed_files.extend(source_paths.iter().cloned());
            for f in &reresolved_files {
                invalidation_map
                    .entry(f.clone())
                    .or_default()
                    .insert(InvalidationReason::ResolutionSurfaceChanged);
            }
        } else if !provider_changed_files.is_empty() {
            reresolved_files.extend(reparsed_files.iter().cloned());
            // R05-A: Conservative project-scoped + consumer-project invalidation whenever any
            // provider surface changes (catches newly competing providers, visibility flips,
            // partial-part additions/removals, etc.).
            let mut affected_projects: BTreeSet<String> = BTreeSet::new();
            let mut orphan_provider_changed = false;
            for sf in &provider_changed_files {
                let p_old = self.topology.file_to_project.get(sf);
                let p_new = staged.topology.file_to_project.get(sf);
                if let Some(p) = p_old {
                    affected_projects.insert(p.clone());
                }
                if let Some(p) = p_new {
                    affected_projects.insert(p.clone());
                }
                if p_old.is_none() && p_new.is_none() {
                    orphan_provider_changed = true;
                }
                for rd in self.rev_deps.transitive_dependents(sf) {
                    if staged.sources.contains_key(&rd) {
                        reresolved_files.insert(rd.clone());
                        invalidation_map
                            .entry(rd)
                            .or_default()
                            .insert(InvalidationReason::TransitiveReverseDependent);
                    }
                }
            }
            if orphan_provider_changed {
                reresolved_files = source_paths.clone();
                conservative_fallback_triggered = true;
                approx_changed_files.extend(source_paths.iter().cloned());
            } else {
                // Expand to all projects directly or transitively referencing any affected project
                let mut changed_closure = affected_projects.clone();
                loop {
                    let prev_len = changed_closure.len();
                    for (proj, info) in &staged.topology.projects {
                        if info
                            .project_references
                            .iter()
                            .any(|r| changed_closure.contains(r))
                        {
                            changed_closure.insert(proj.clone());
                        }
                    }
                    if changed_closure.len() == prev_len {
                        break;
                    }
                }
                for (f, p) in &staged.topology.file_to_project {
                    if changed_closure.contains(p) && staged.sources.contains_key(f) {
                        reresolved_files.insert(f.clone());
                        invalidation_map
                            .entry(f.clone())
                            .or_default()
                            .insert(InvalidationReason::ResolutionSurfaceChanged);
                    }
                }
            }
        } else {
            // Body-only edits: provider surfaces unchanged -> 0 dependent reresolves (CS-B-C05).
            reresolved_files.extend(reparsed_files.iter().cloned());
        }

        staged.resolve_files(&reresolved_files);
        staged.rebuild_graph_ir();
        staged.graph.validate_invariants()?;

        let invalidations: Vec<FileInvalidationRecord> = invalidation_map
            .into_iter()
            .map(|(file, reasons)| FileInvalidationRecord { file, reasons })
            .collect();
        let unchanged_reused_files: BTreeSet<String> = source_paths
            .difference(&reresolved_files)
            .cloned()
            .collect();
        let parse_reused_file_count = source_paths.difference(&reparsed_files).count() as u64;

        let report = IncrementalUpdateReport {
            parsed_file_count: reparsed_files.len() as u64,
            parse_reused_file_count,
            resolved_file_count: reresolved_files.len() as u64,
            fully_reused_file_count: unchanged_reused_files.len() as u64,
            parse_call_count: reparsed_files.len() as u64,
            reparsed_files,
            reresolved_files,
            removed_files,
            unchanged_reused_files,
            invalidations,
            conservative_fallback_triggered,
            ..Default::default()
        };

        verify_p1_ir_01_postcondition(
            &self.rev_deps,
            &staged.rev_deps,
            &approx_changed_files,
            &source_paths,
            &report,
        )?;
        check_fn(&staged.graph, &report)?;
        *self = staged;
        Ok(report)
    }

    // ========================================================================
    // CSIRV v1 rkyv cache codec (D-CS-B5)
    // ========================================================================

    pub(crate) fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        let mut out = Vec::with_capacity(self.resolved_files.len());
        for (file, rf) in &self.resolved_files {
            let parsed_dto = CsParsedFileDto {
                compat_ver: CSHARP_SEMANTICS_COMPAT_VER,
                grammar_epoch: crate::ast_v2::CSHARP_GRAMMAR_EPOCH,
                rel_path: file.clone(),
                source_bytes: rf.source_bytes.clone(),
                extract: CsFileExtractDto::from_extraction(&rf.extract),
            };
            let resolved_dto = CsResolvedFileDto::from_resolved(rf)?;
            let parsed_payload = frame_csirv_payload(encode_rkyv(&parsed_dto)?);
            let resolved_payload = frame_csirv_payload(encode_rkyv(&resolved_dto)?);
            let comp_str = match rf.summary.resolution_completeness {
                IrResolutionCompleteness::Complete => "complete",
                IrResolutionCompleteness::ConservativeApproximate => "conservative_approximate",
            };
            out.push(ExportedPartitionFile {
                rel_path: file.clone(),
                partition: "csharp",
                content_blake3: rf.content_blake3.clone(),
                body_fp: rf.summary.body_fp.clone(),
                file_resolution_fp: rf.aux.csb_file_resolution_fp.clone(),
                resolution_fp: rf.summary.resolution_fp.clone(),
                resolution_completeness: comp_str,
                parse_status: rf.summary.capability.parse_status.clone(),
                parse_error_count: rf.summary.parse_error_count,
                has_wildcard_import: false,
                parsed_payload,
                resolved_payload,
                forward_file_deps: rf.forward_file_deps.clone(),
                unresolved_waiter_keys: rf.unresolved_waiters.clone(),
            });
        }
        Ok(out)
    }

    pub(crate) fn from_hydrated_entries(
        entries: &[&HydratedPartitionFile],
        all_manifests: BTreeMap<String, Vec<u8>>,
        max_blob_bytes: usize,
        max_total_bytes: usize,
        decoded_acc: &mut usize,
    ) -> Result<Self, IrCacheError> {
        let mut manifests = BTreeMap::new();
        for (k, v) in all_manifests {
            if is_csharp_manifest_rel_path(&k) {
                manifests.insert(normalize_csharp_rel_path(&k), v);
            }
        }
        let mut sources = BTreeMap::new();
        let mut extractions = BTreeMap::new();
        let mut resolved_files = BTreeMap::new();

        for h in entries {
            let (parsed_ver, parsed_inner) = parse_csirv_frame(
                &h.parsed_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
                &h.rel_path,
            )?;
            let (resolved_ver, resolved_inner) = parse_csirv_frame(
                &h.resolved_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
                &h.rel_path,
            )?;
            if parsed_ver != resolved_ver {
                return Err(IrCacheError::Integrity(format!(
                    "C# cache payload version mismatch ({parsed_ver} vs {resolved_ver}) for '{}'",
                    h.rel_path
                )));
            }
            if parsed_ver != CSHARP_IR_CACHE_FORMAT_VER {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "C# cache payload version {parsed_ver} != expected {CSHARP_IR_CACHE_FORMAT_VER} for '{}'",
                    h.rel_path
                )));
            }
            let parsed_dto: CsParsedFileDto =
                decode_rkyv(parsed_inner, max_blob_bytes, max_total_bytes, decoded_acc)?;
            let resolved_dto: CsResolvedFileDto =
                decode_rkyv(resolved_inner, max_blob_bytes, max_total_bytes, decoded_acc)?;
            if parsed_dto.compat_ver != CSHARP_SEMANTICS_COMPAT_VER
                || parsed_dto.grammar_epoch != crate::ast_v2::CSHARP_GRAMMAR_EPOCH
                || resolved_dto.compat_ver != CSHARP_SEMANTICS_COMPAT_VER
                || resolved_dto.grammar_epoch != crate::ast_v2::CSHARP_GRAMMAR_EPOCH
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "C# cache compat_ver or grammar_epoch mismatch for '{}'",
                    h.rel_path
                )));
            }
            let extract = parsed_dto.extract.into_extraction()?;
            let (ext, aux, rf) =
                resolved_dto.into_resolved(parsed_dto.source_bytes.clone(), extract)?;
            if rf.rel_path != h.rel_path
                || rf.content_blake3 != h.content_blake3
                || rf.summary.body_fp != h.body_fp
                || rf.aux.csb_file_resolution_fp != h.file_resolution_fp
                || rf.summary.resolution_fp != h.resolution_fp
                || rf.forward_file_deps != h.expected_file_deps
                || rf.unresolved_waiters != h.expected_waiter_keys
            {
                return Err(IrCacheError::Integrity(format!(
                    "hydrated C# cache metadata mismatch for '{}'",
                    h.rel_path
                )));
            }
            sources.insert(rf.rel_path.clone(), parsed_dto.source_bytes);
            extractions.insert(rf.rel_path.clone(), (ext, aux));
            resolved_files.insert(rf.rel_path.clone(), rf);
        }

        let source_paths: BTreeSet<String> = sources.keys().cloned().collect();
        let topology = build_project_topology(&manifests, &source_paths);

        let mut builder = Self {
            graph: GraphIr::default(),
            rev_deps: ReverseDependencyIndex::default(),
            manifests,
            sources,
            extractions,
            resolved_files,
            topology,
        };
        builder.rebuild_graph_ir();
        builder
            .graph
            .validate_invariants()
            .map_err(|e| IrCacheError::Integrity(format!("C# invariant error: {e:?}")))?;
        Ok(builder)
    }
}

fn frame_csirv_payload(raw_rkyv: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(CSHARP_IR_CACHE_HEADER_LEN + raw_rkyv.len());
    out.extend_from_slice(CSHARP_IR_CACHE_MAGIC);
    out.extend_from_slice(&CSHARP_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&raw_rkyv);
    out
}

fn parse_csirv_frame<'a>(
    bytes: &'a [u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    rel_path: &str,
) -> Result<(u32, &'a [u8]), IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "blob len {} exceeds max_blob_bytes {max_blob_bytes}",
            bytes.len()
        )));
    }
    let next_acc = decoded_acc.saturating_add(CSHARP_IR_CACHE_HEADER_LEN);
    if next_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded(format!(
            "total decoded bytes {next_acc} exceeds max_total_hydrated_bytes {max_total_bytes}"
        )));
    }
    if bytes.len() < CSHARP_IR_CACHE_HEADER_LEN || &bytes[..8] != CSHARP_IR_CACHE_MAGIC {
        return Err(IrCacheError::Integrity(format!(
            "C# cache payload missing CSIRV magic for '{rel_path}'"
        )));
    }
    let ver = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    *decoded_acc = next_acc;
    Ok((ver, &bytes[CSHARP_IR_CACHE_HEADER_LEN..]))
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsCollisionNodeDto {
    tag: u8,
    text: String,
    opt_text: Option<String>,
    flag: bool,
    children: Vec<u32>,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsCollisionShapeDto {
    nodes: Vec<CsCollisionNodeDto>,
    root: u32,
}

impl CsCollisionShapeDto {
    fn from_shape(shape: &crate::csharp_lang::CsTypeCollisionShape) -> Self {
        let mut nodes = Vec::new();
        let root = Self::push_shape(shape, &mut nodes);
        Self { nodes, root }
    }

    fn push_shape(
        shape: &crate::csharp_lang::CsTypeCollisionShape,
        nodes: &mut Vec<CsCollisionNodeDto>,
    ) -> u32 {
        use crate::csharp_lang::CsTypeCollisionShape as S;
        let node = match shape {
            S::Predef(s) => CsCollisionNodeDto {
                tag: 0,
                text: s.clone(),
                opt_text: None,
                flag: false,
                children: Vec::new(),
            },
            S::NullablePredef(s) => CsCollisionNodeDto {
                tag: 1,
                text: s.clone(),
                opt_text: None,
                flag: false,
                children: Vec::new(),
            },
            S::Binder(s) => CsCollisionNodeDto {
                tag: 2,
                text: s.clone(),
                opt_text: None,
                flag: false,
                children: Vec::new(),
            },
            S::Named {
                alias,
                qualifier,
                name,
            } => {
                let children = qualifier
                    .as_ref()
                    .map(|q| vec![Self::push_shape(q, nodes)])
                    .unwrap_or_default();
                CsCollisionNodeDto {
                    tag: 3,
                    text: name.clone(),
                    opt_text: alias.clone(),
                    flag: false,
                    children,
                }
            }
            S::Generic {
                alias,
                qualifier,
                name,
                args,
            } => {
                let mut children = Vec::with_capacity(1 + args.len());
                if let Some(q) = qualifier {
                    children.push(Self::push_shape(q, nodes));
                }
                let has_q = qualifier.is_some();
                for a in args {
                    children.push(Self::push_shape(a, nodes));
                }
                CsCollisionNodeDto {
                    tag: 4,
                    text: name.clone(),
                    opt_text: alias.clone(),
                    flag: has_q,
                    children,
                }
            }
            S::Array { elem, ranks } => {
                let c = Self::push_shape(elem, nodes);
                CsCollisionNodeDto {
                    tag: 5,
                    text: ranks.clone(),
                    opt_text: None,
                    flag: false,
                    children: vec![c],
                }
            }
            S::Tuple(elems) => {
                let children = elems.iter().map(|e| Self::push_shape(e, nodes)).collect();
                CsCollisionNodeDto {
                    tag: 6,
                    text: String::new(),
                    opt_text: None,
                    flag: false,
                    children,
                }
            }
            S::Ref { readonly, elem } => {
                let c = Self::push_shape(elem, nodes);
                CsCollisionNodeDto {
                    tag: 7,
                    text: String::new(),
                    opt_text: None,
                    flag: *readonly,
                    children: vec![c],
                }
            }
            S::UnresolvedAlias(s) => CsCollisionNodeDto {
                tag: 8,
                text: s.clone(),
                opt_text: None,
                flag: false,
                children: Vec::new(),
            },
            S::Raw(s) => CsCollisionNodeDto {
                tag: 9,
                text: s.clone(),
                opt_text: None,
                flag: false,
                children: Vec::new(),
            },
        };
        let idx = nodes.len() as u32;
        nodes.push(node);
        idx
    }

    fn into_shape(self) -> Result<crate::csharp_lang::CsTypeCollisionShape, IrCacheError> {
        Self::decode_node(&self.nodes, self.root, 0)
    }

    fn decode_node(
        nodes: &[CsCollisionNodeDto],
        idx: u32,
        depth: usize,
    ) -> Result<crate::csharp_lang::CsTypeCollisionShape, IrCacheError> {
        use crate::csharp_lang::CsTypeCollisionShape as S;
        if depth > 64 {
            return Err(IrCacheError::Integrity(
                "C# collision shape nesting depth exceeded".to_string(),
            ));
        }
        let n = nodes
            .get(idx as usize)
            .ok_or_else(|| IrCacheError::Integrity("invalid C# collision node index".to_string()))?;
        match n.tag {
            0 => Ok(S::Predef(n.text.clone())),
            1 => Ok(S::NullablePredef(n.text.clone())),
            2 => Ok(S::Binder(n.text.clone())),
            3 => {
                let qualifier = if let Some(&q_idx) = n.children.first() {
                    Some(Box::new(Self::decode_node(nodes, q_idx, depth + 1)?))
                } else {
                    None
                };
                Ok(S::Named {
                    alias: n.opt_text.clone(),
                    qualifier,
                    name: n.text.clone(),
                })
            }
            4 => {
                let (qualifier, arg_slice) = if n.flag {
                    let q_idx = *n.children.first().ok_or_else(|| {
                        IrCacheError::Integrity("missing generic qualifier child".to_string())
                    })?;
                    (
                        Some(Box::new(Self::decode_node(nodes, q_idx, depth + 1)?)),
                        &n.children[1..],
                    )
                } else {
                    (None, n.children.as_slice())
                };
                let mut args = Vec::with_capacity(arg_slice.len());
                for &a_idx in arg_slice {
                    args.push(Self::decode_node(nodes, a_idx, depth + 1)?);
                }
                Ok(S::Generic {
                    alias: n.opt_text.clone(),
                    qualifier,
                    name: n.text.clone(),
                    args,
                })
            }
            5 => {
                let c_idx = *n.children.first().ok_or_else(|| {
                    IrCacheError::Integrity("missing array elem child".to_string())
                })?;
                Ok(S::Array {
                    elem: Box::new(Self::decode_node(nodes, c_idx, depth + 1)?),
                    ranks: n.text.clone(),
                })
            }
            6 => {
                let mut elems = Vec::with_capacity(n.children.len());
                for &c_idx in &n.children {
                    elems.push(Self::decode_node(nodes, c_idx, depth + 1)?);
                }
                Ok(S::Tuple(elems))
            }
            7 => {
                let c_idx = *n.children.first().ok_or_else(|| {
                    IrCacheError::Integrity("missing ref elem child".to_string())
                })?;
                Ok(S::Ref {
                    readonly: n.flag,
                    elem: Box::new(Self::decode_node(nodes, c_idx, depth + 1)?),
                })
            }
            8 => Ok(S::UnresolvedAlias(n.text.clone())),
            9 => Ok(S::Raw(n.text.clone())),
            other => Err(IrCacheError::Integrity(format!(
                "invalid C# collision shape tag {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsTypeSpecDto {
    normalized_source: String,
    semantic_collision_norm: String,
    raw_spelling: String,
    is_predefined_value_type: bool,
    is_predefined_ref_type: bool,
    contains_dynamic: bool,
    contains_nullable_annotation: bool,
    identity_confidence: u8,
    collision_shape: CsCollisionShapeDto,
}

impl CsTypeSpecDto {
    fn from_spec(ts: &crate::csharp_lang::CsTypeSpec) -> Self {
        Self {
            normalized_source: ts.normalized_source.clone(),
            semantic_collision_norm: ts.semantic_collision_norm.clone(),
            raw_spelling: ts.raw_spelling.clone(),
            is_predefined_value_type: ts.is_predefined_value_type,
            is_predefined_ref_type: ts.is_predefined_ref_type,
            contains_dynamic: ts.contains_dynamic,
            contains_nullable_annotation: ts.contains_nullable_annotation,
            identity_confidence: match ts.identity_confidence {
                crate::csharp_lang::CsTypeIdentityConfidence::Proven => 0,
                crate::csharp_lang::CsTypeIdentityConfidence::UnresolvedContextual => 1,
            },
            collision_shape: CsCollisionShapeDto::from_shape(&ts.collision_shape),
        }
    }

    fn into_spec(self) -> Result<crate::csharp_lang::CsTypeSpec, IrCacheError> {
        let confidence = match self.identity_confidence {
            0 => crate::csharp_lang::CsTypeIdentityConfidence::Proven,
            1 => crate::csharp_lang::CsTypeIdentityConfidence::UnresolvedContextual,
            other => {
                return Err(IrCacheError::Integrity(format!(
                    "invalid C# identity_confidence tag {other}"
                )));
            }
        };
        Ok(crate::csharp_lang::CsTypeSpec {
            normalized_source: self.normalized_source,
            semantic_collision_norm: self.semantic_collision_norm,
            raw_spelling: self.raw_spelling,
            is_predefined_value_type: self.is_predefined_value_type,
            is_predefined_ref_type: self.is_predefined_ref_type,
            contains_dynamic: self.contains_dynamic,
            contains_nullable_annotation: self.contains_nullable_annotation,
            identity_confidence: confidence,
            collision_shape: self.collision_shape.into_shape()?,
        })
    }
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsParamDto {
    name: Option<String>,
    ty: CsTypeSpecDto,
    pass_mode: u8,
    is_params: bool,
    is_this_extension: bool,
    is_scoped: bool,
    has_default_value: bool,
}

impl CsParamDto {
    fn from_param(p: &crate::csharp_lang::CsParamSpec) -> Self {
        Self {
            name: p.name.clone(),
            ty: CsTypeSpecDto::from_spec(&p.ty),
            pass_mode: encode_pass_mode(p.pass_mode),
            is_params: p.is_params,
            is_this_extension: p.is_this_extension,
            is_scoped: p.is_scoped,
            has_default_value: p.has_default_value,
        }
    }

    fn into_param(self) -> Result<crate::csharp_lang::CsParamSpec, IrCacheError> {
        if self.pass_mode > 4 {
            return Err(IrCacheError::Integrity(format!(
                "invalid C# pass_mode tag {}",
                self.pass_mode
            )));
        }
        Ok(crate::csharp_lang::CsParamSpec {
            name: self.name,
            ty: self.ty.into_spec()?,
            pass_mode: decode_pass_mode(self.pass_mode),
            is_params: self.is_params,
            is_this_extension: self.is_this_extension,
            is_scoped: self.is_scoped,
            has_default_value: self.has_default_value,
        })
    }
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsTypeParamDto {
    name: String,
    variance: Option<String>,
    constraints: Vec<String>,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsCallableDto {
    params: Vec<CsParamDto>,
    is_params: bool,
    is_extension_method: bool,
    is_static_constructor: bool,
    is_partial: bool,
    has_body: bool,
    method_generic_arity: u8,
    explicit_interface: Option<String>,
    explicit_interface_spec: Option<CsTypeSpecDto>,
    return_type: Option<CsTypeSpecDto>,
    normalized_full_sig: String,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsTypeMetaDto {
    type_kind: u8,
    namespace_name: Option<String>,
    type_path_with_arity: String,
    logical_fqn_with_arity: String,
    generic_arity: u8,
    is_partial: bool,
    is_file_local: bool,
    has_primary_constructor: bool,
    primary_constructor_params: Vec<CsParamDto>,
    has_conditional_members: bool,
    has_unsupported_members: bool,
    decl_conflict: u8,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsModifiersDto {
    vis: u8,
    is_static: bool,
    is_partial: bool,
    is_abstract: bool,
    is_sealed: bool,
    is_virtual: bool,
    is_override: bool,
    is_new: bool,
    is_readonly: bool,
    is_ref: bool,
    is_async: bool,
    is_extern: bool,
    is_unsafe: bool,
    is_const: bool,
    is_file_local: bool,
    has_explicit_visibility: bool,
    annotations: Vec<String>,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsSymbolDto {
    canonical_key: String,
    owner_type_symbol_idx: Option<usize>,
    name: String,
    container: Option<String>,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: usize,
    decl_start_byte: usize,
    decl_end_byte: usize,
    stmt_end_byte: usize,
    name_start_byte: usize,
    name_end_byte: usize,
    is_ord: bool,
    has_parse_error: bool,
    fp_hex: Option<String>,
    docstring: Option<String>,
    namespace_name: Option<String>,
    explicit_interface: Option<String>,
    explicit_interface_spec: Option<CsTypeSpecDto>,
    modifiers: CsModifiersDto,
    type_params: Vec<CsTypeParamDto>,
    type_meta: Option<CsTypeMetaDto>,
    callable: Option<CsCallableDto>,
    member_type: Option<CsTypeSpecDto>,
    semantic_collision_detected: bool,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsHeritageDto {
    owner_symbol_idx: usize,
    owner_canonical_key: String,
    owner_qualified_name: String,
    owner_logical_fqn: String,
    target_type: String,
    base_list_index: usize,
    is_primary_ctor_base: bool,
    line: u32,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsUsingDirectiveDto {
    raw_target: String,
    alias: Option<String>,
    is_global: bool,
    is_static: bool,
    is_unsupported_alias: bool,
    namespace_scope: Option<String>,
    line: u32,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsScopeBarrierDto {
    owner_symbol_idx: Option<usize>,
    enclosing_symbol: Option<String>,
    kind: String,
    bound_names: Vec<String>,
    line: u32,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsFileExtractDto {
    rel_path: String,
    usings: Vec<CsUsingDirectiveDto>,
    has_extern_alias: bool,
    has_top_level_statements: bool,
    has_conditional_compilation: bool,
    conditional_region_lines: Vec<u32>,
    symbols: Vec<CsSymbolDto>,
    heritage: Vec<CsHeritageDto>,
    scope_barriers: Vec<CsScopeBarrierDto>,
    parse_status: u8,
    parse_error_count: u32,
    body_fp: String,
    resolution_fp: String,
}

fn encode_vis(v: CsVisibility) -> u8 {
    match v {
        CsVisibility::Public => 0,
        CsVisibility::Internal => 1,
        CsVisibility::Protected => 2,
        CsVisibility::ProtectedInternal => 3,
        CsVisibility::PrivateProtected => 4,
        CsVisibility::Private => 5,
        CsVisibility::File => 6,
    }
}

fn decode_vis_strict(v: u8) -> Result<CsVisibility, IrCacheError> {
    match v {
        0 => Ok(CsVisibility::Public),
        1 => Ok(CsVisibility::Internal),
        2 => Ok(CsVisibility::Protected),
        3 => Ok(CsVisibility::ProtectedInternal),
        4 => Ok(CsVisibility::PrivateProtected),
        5 => Ok(CsVisibility::Private),
        6 => Ok(CsVisibility::File),
        other => Err(IrCacheError::Integrity(format!(
            "invalid C# visibility tag {other}"
        ))),
    }
}

fn encode_pass_mode(mode: CsPassMode) -> u8 {
    match mode {
        CsPassMode::Value => 0,
        CsPassMode::Ref => 1,
        CsPassMode::Out => 2,
        CsPassMode::In => 3,
        CsPassMode::RefReadonly => 4,
    }
}

fn encode_type_kind(k: CsTypeKind) -> u8 {
    match k {
        CsTypeKind::Class => 0,
        CsTypeKind::Struct => 1,
        CsTypeKind::Interface => 2,
        CsTypeKind::Enum => 3,
        CsTypeKind::RecordClass => 4,
        CsTypeKind::RecordStruct => 5,
        CsTypeKind::Delegate => 6,
    }
}

fn decode_type_kind_strict(k: u8) -> Result<CsTypeKind, IrCacheError> {
    match k {
        0 => Ok(CsTypeKind::Class),
        1 => Ok(CsTypeKind::Struct),
        2 => Ok(CsTypeKind::Interface),
        3 => Ok(CsTypeKind::Enum),
        4 => Ok(CsTypeKind::RecordClass),
        5 => Ok(CsTypeKind::RecordStruct),
        6 => Ok(CsTypeKind::Delegate),
        other => Err(IrCacheError::Integrity(format!(
            "invalid C# type_kind tag {other}"
        ))),
    }
}

fn encode_decl_conflict(c: CsTypeDeclConflict) -> u8 {
    match c {
        CsTypeDeclConflict::Unique => 0,
        CsTypeDeclConflict::SameFileCompatiblePartial => 1,
        CsTypeDeclConflict::UnresolvedPartialCompatibility => 2,
        CsTypeDeclConflict::DuplicateNonPartial => 3,
        CsTypeDeclConflict::IncompatibleDeclarationConflict => 4,
    }
}

fn decode_decl_conflict_strict(c: u8) -> Result<CsTypeDeclConflict, IrCacheError> {
    match c {
        0 => Ok(CsTypeDeclConflict::Unique),
        1 => Ok(CsTypeDeclConflict::SameFileCompatiblePartial),
        2 => Ok(CsTypeDeclConflict::UnresolvedPartialCompatibility),
        3 => Ok(CsTypeDeclConflict::DuplicateNonPartial),
        4 => Ok(CsTypeDeclConflict::IncompatibleDeclarationConflict),
        other => Err(IrCacheError::Integrity(format!(
            "invalid C# decl_conflict tag {other}"
        ))),
    }
}

impl CsFileExtractDto {
    fn from_extraction(ext: &CSharpFileExtraction) -> Self {
        Self {
            rel_path: ext.rel_path.clone(),
            usings: ext
                .usings
                .iter()
                .map(|u| CsUsingDirectiveDto {
                    raw_target: u.raw_target.clone(),
                    alias: u.alias.clone(),
                    is_global: u.is_global,
                    is_static: u.is_static,
                    is_unsupported_alias: u.is_unsupported_alias,
                    namespace_scope: u.namespace_scope.clone(),
                    line: u.line,
                })
                .collect(),
            has_extern_alias: ext.has_extern_alias,
            has_top_level_statements: ext.has_top_level_statements,
            has_conditional_compilation: ext.has_conditional_compilation,
            conditional_region_lines: ext.conditional_region_lines.clone(),
            symbols: ext
                .symbols
                .iter()
                .map(|s| CsSymbolDto {
                    canonical_key: sym_canonical_key(s),
                    owner_type_symbol_idx: s.owner_type_symbol_idx,
                    name: s.name.clone(),
                    container: s.container.clone(),
                    qualified_name: s.qualified_name.clone(),
                    kind: s.kind.clone(),
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.header_start_byte,
                    decl_start_byte: s.decl_start_byte,
                    decl_end_byte: s.decl_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.name_start_byte,
                    name_end_byte: s.name_end_byte,
                    is_ord: s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                    has_parse_error: s.has_parse_error,
                    fp_hex: fp_to_opt_string(s.fingerprint.as_ref()),
                    docstring: s.docstring.clone(),
                    namespace_name: s.namespace_name.clone(),
                    explicit_interface: s.explicit_interface.clone(),
                    explicit_interface_spec: s
                        .explicit_interface_spec
                        .as_ref()
                        .map(CsTypeSpecDto::from_spec),
                    modifiers: CsModifiersDto {
                        vis: encode_vis(s.modifiers.visibility),
                        is_static: s.modifiers.is_static,
                        is_partial: s.modifiers.is_partial,
                        is_abstract: s.modifiers.is_abstract,
                        is_sealed: s.modifiers.is_sealed,
                        is_virtual: s.modifiers.is_virtual,
                        is_override: s.modifiers.is_override,
                        is_new: s.modifiers.is_new,
                        is_readonly: s.modifiers.is_readonly,
                        is_ref: s.modifiers.is_ref,
                        is_async: s.modifiers.is_async,
                        is_extern: s.modifiers.is_extern,
                        is_unsafe: s.modifiers.is_unsafe,
                        is_const: s.modifiers.is_const,
                        is_file_local: s.modifiers.is_file_local,
                        has_explicit_visibility: s.modifiers.has_explicit_visibility,
                        annotations: s.modifiers.annotations.clone(),
                    },
                    type_params: s
                        .type_params
                        .iter()
                        .map(|tp| CsTypeParamDto {
                            name: tp.name.clone(),
                            variance: tp.variance.clone(),
                            constraints: tp.constraints.clone(),
                        })
                        .collect(),
                    type_meta: s.type_meta.as_ref().map(|tm| CsTypeMetaDto {
                        type_kind: encode_type_kind(tm.type_kind),
                        namespace_name: tm.namespace_name.clone(),
                        type_path_with_arity: tm.type_path_with_arity.clone(),
                        logical_fqn_with_arity: tm.logical_fqn_with_arity.clone(),
                        generic_arity: tm.generic_arity,
                        is_partial: tm.is_partial,
                        is_file_local: tm.is_file_local,
                        has_primary_constructor: tm.has_primary_constructor,
                        primary_constructor_params: tm
                            .primary_constructor_params
                            .iter()
                            .map(CsParamDto::from_param)
                            .collect(),
                        has_conditional_members: tm.has_conditional_members,
                        has_unsupported_members: tm.has_unsupported_members,
                        decl_conflict: encode_decl_conflict(tm.decl_conflict),
                    }),
                    callable: s.callable.as_ref().map(|cm| CsCallableDto {
                        params: cm.params.iter().map(CsParamDto::from_param).collect(),
                        is_params: cm.is_params,
                        is_extension_method: cm.is_extension_method,
                        is_static_constructor: cm.is_static_constructor,
                        is_partial: cm.is_partial,
                        has_body: cm.has_body,
                        method_generic_arity: cm.method_generic_arity,
                        explicit_interface: cm.explicit_interface.clone(),
                        explicit_interface_spec: cm
                            .explicit_interface_spec
                            .as_ref()
                            .map(CsTypeSpecDto::from_spec),
                        return_type: cm.return_type.as_ref().map(CsTypeSpecDto::from_spec),
                        normalized_full_sig: cm.normalized_full_sig.clone(),
                    }),
                    member_type: s.member_type.as_ref().map(CsTypeSpecDto::from_spec),
                    semantic_collision_detected: s.semantic_collision_detected,
                })
                .collect(),
            heritage: ext
                .heritage
                .iter()
                .map(|h| CsHeritageDto {
                    owner_symbol_idx: h.owner_symbol_idx,
                    owner_canonical_key: h.owner_canonical_key.clone(),
                    owner_qualified_name: h.owner_qualified_name.clone(),
                    owner_logical_fqn: h.owner_logical_fqn.clone(),
                    target_type: h.target_type.clone(),
                    base_list_index: h.base_list_index,
                    is_primary_ctor_base: h.is_primary_ctor_base,
                    line: h.line,
                })
                .collect(),
            scope_barriers: ext
                .scope_barriers
                .iter()
                .map(|sb| CsScopeBarrierDto {
                    owner_symbol_idx: sb.owner_symbol_idx,
                    enclosing_symbol: sb.enclosing_symbol.clone(),
                    kind: sb.kind.clone(),
                    bound_names: sb.bound_names.clone(),
                    line: sb.line,
                })
                .collect(),
            parse_status: match ext.parse_status {
                crate::csharp_lang::CSharpParseStatus::Ok => 0,
                crate::csharp_lang::CSharpParseStatus::PartialError => 1,
                crate::csharp_lang::CSharpParseStatus::Failed => 2,
            },
            parse_error_count: ext.parse_error_count,
            body_fp: ext.body_fp.clone(),
            resolution_fp: ext.resolution_fp.clone(),
        }
    }

    fn into_extraction(self) -> Result<CSharpFileExtraction, IrCacheError> {
        use crate::csharp_lang::{
            CSharpParseStatus, CsCallableMeta, CsHeritageSpec, CsModifiers, CsScopeBarrier,
            CsTypeMeta, CsTypeParamSpec, CsUsingDirective,
        };
        let parse_status = match self.parse_status {
            0 => CSharpParseStatus::Ok,
            1 => CSharpParseStatus::PartialError,
            2 => CSharpParseStatus::Failed,
            other => {
                return Err(IrCacheError::Integrity(format!(
                    "invalid C# parse_status tag {other}"
                )));
            }
        };
        let mut symbols = Vec::with_capacity(self.symbols.len());
        for s in self.symbols {
            let key = priornoesis_symbol::SymbolKey::from_canonical_string(&s.canonical_key).unwrap_or(
                priornoesis_symbol::SymbolKey {
                    rel_path: self.rel_path.clone(),
                    container: s.container.clone(),
                    name: s.name.clone(),
                    kind: s.kind.clone(),
                    sig_hash: None,
                },
            );
            let mut fp_bytes = [0u8; 16];
            let fp = s.fp_hex.and_then(|h| {
                let dec = hex::decode(h).ok()?;
                if dec.len() == 16 {
                    fp_bytes.copy_from_slice(&dec);
                    Some(priornoesis_symbol::Fingerprint::AstV2 {
                        lang: "csharp".to_string(),
                        normalizer_ver: crate::ast_v2::AST_V2_NORMALIZER_VER,
                        grammar_epoch: crate::ast_v2::CSHARP_GRAMMAR_EPOCH,
                        blake3_128: fp_bytes,
                    })
                } else {
                    None
                }
            });
            let type_params = s
                .type_params
                .into_iter()
                .map(|tp| CsTypeParamSpec {
                    name: tp.name,
                    variance: tp.variance,
                    constraints: tp.constraints,
                })
                .collect();
            let type_meta = match s.type_meta {
                Some(tm) => {
                    let mut pcp = Vec::with_capacity(tm.primary_constructor_params.len());
                    for p in tm.primary_constructor_params {
                        pcp.push(p.into_param()?);
                    }
                    Some(CsTypeMeta {
                        type_kind: decode_type_kind_strict(tm.type_kind)?,
                        namespace_name: tm.namespace_name,
                        type_path_with_arity: tm.type_path_with_arity,
                        logical_fqn_with_arity: tm.logical_fqn_with_arity,
                        generic_arity: tm.generic_arity,
                        is_partial: tm.is_partial,
                        is_file_local: tm.is_file_local,
                        has_primary_constructor: tm.has_primary_constructor,
                        primary_constructor_params: pcp,
                        has_conditional_members: tm.has_conditional_members,
                        has_unsupported_members: tm.has_unsupported_members,
                        decl_conflict: decode_decl_conflict_strict(tm.decl_conflict)?,
                    })
                }
                None => None,
            };
            let callable = match s.callable {
                Some(cm) => {
                    let mut params = Vec::with_capacity(cm.params.len());
                    for p in cm.params {
                        params.push(p.into_param()?);
                    }
                    let explicit_interface_spec = match cm.explicit_interface_spec {
                        Some(sp) => Some(sp.into_spec()?),
                        None => None,
                    };
                    let return_type = match cm.return_type {
                        Some(rt) => Some(rt.into_spec()?),
                        None => None,
                    };
                    Some(CsCallableMeta {
                        params,
                        is_params: cm.is_params,
                        is_extension_method: cm.is_extension_method,
                        is_static_constructor: cm.is_static_constructor,
                        is_partial: cm.is_partial,
                        has_body: cm.has_body,
                        method_generic_arity: cm.method_generic_arity,
                        explicit_interface: cm.explicit_interface,
                        explicit_interface_spec,
                        return_type,
                        normalized_full_sig: cm.normalized_full_sig,
                    })
                }
                None => None,
            };
            let explicit_interface_spec = match s.explicit_interface_spec {
                Some(sp) => Some(sp.into_spec()?),
                None => None,
            };
            let member_type = match s.member_type {
                Some(mt) => Some(mt.into_spec()?),
                None => None,
            };
            symbols.push(CsSymbol {
                key,
                owner_type_symbol_idx: s.owner_type_symbol_idx,
                name: s.name,
                container: s.container,
                qualified_name: s.qualified_name,
                kind: s.kind,
                start_line: s.start_line,
                end_line: s.end_line,
                header_start_byte: s.header_start_byte,
                decl_start_byte: s.decl_start_byte,
                decl_end_byte: s.decl_end_byte,
                stmt_end_byte: s.stmt_end_byte,
                name_start_byte: s.name_start_byte,
                name_end_byte: s.name_end_byte,
                identity_stability: if s.is_ord {
                    IrIdentityStability::SnapshotOrdinalOnly
                } else {
                    IrIdentityStability::DurableCanonical
                },
                has_parse_error: s.has_parse_error,
                fingerprint: fp,
                docstring: s.docstring,
                namespace_name: s.namespace_name,
                explicit_interface: s.explicit_interface,
                explicit_interface_spec,
                modifiers: CsModifiers {
                    visibility: decode_vis_strict(s.modifiers.vis)?,
                    is_static: s.modifiers.is_static,
                    is_partial: s.modifiers.is_partial,
                    is_abstract: s.modifiers.is_abstract,
                    is_sealed: s.modifiers.is_sealed,
                    is_virtual: s.modifiers.is_virtual,
                    is_override: s.modifiers.is_override,
                    is_new: s.modifiers.is_new,
                    is_readonly: s.modifiers.is_readonly,
                    is_ref: s.modifiers.is_ref,
                    is_async: s.modifiers.is_async,
                    is_extern: s.modifiers.is_extern,
                    is_unsafe: s.modifiers.is_unsafe,
                    is_const: s.modifiers.is_const,
                    is_file_local: s.modifiers.is_file_local,
                    has_explicit_visibility: s.modifiers.has_explicit_visibility,
                    annotations: s.modifiers.annotations,
                },
                type_params,
                type_meta,
                callable,
                member_type,
                semantic_collision_detected: s.semantic_collision_detected,
            });
        }
        let heritage = self
            .heritage
            .into_iter()
            .map(|h| CsHeritageSpec {
                owner_symbol_idx: h.owner_symbol_idx,
                owner_canonical_key: h.owner_canonical_key,
                owner_qualified_name: h.owner_qualified_name,
                owner_logical_fqn: h.owner_logical_fqn,
                target_type: h.target_type,
                base_list_index: h.base_list_index,
                is_primary_ctor_base: h.is_primary_ctor_base,
                line: h.line,
            })
            .collect();
        let usings = self
            .usings
            .into_iter()
            .map(|u| CsUsingDirective {
                raw_target: u.raw_target,
                alias: u.alias,
                is_global: u.is_global,
                is_static: u.is_static,
                is_unsupported_alias: u.is_unsupported_alias,
                namespace_scope: u.namespace_scope,
                line: u.line,
            })
            .collect();
        let scope_barriers = self
            .scope_barriers
            .into_iter()
            .map(|sb| CsScopeBarrier {
                owner_symbol_idx: sb.owner_symbol_idx,
                enclosing_symbol: sb.enclosing_symbol,
                kind: sb.kind,
                bound_names: sb.bound_names,
                line: sb.line,
            })
            .collect();
        Ok(CSharpFileExtraction {
            rel_path: self.rel_path,
            usings,
            has_extern_alias: self.has_extern_alias,
            has_top_level_statements: self.has_top_level_statements,
            has_conditional_compilation: self.has_conditional_compilation,
            conditional_region_lines: self.conditional_region_lines,
            symbols,
            heritage,
            scope_barriers,
            parse_status,
            parse_error_count: self.parse_error_count,
            body_fp: self.body_fp,
            resolution_fp: self.resolution_fp,
        })
    }
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsParsedFileDto {
    compat_ver: u32,
    grammar_epoch: u32,
    rel_path: String,
    source_bytes: Vec<u8>,
    extract: CsFileExtractDto,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsNodeDto {
    canonical_key: String,
    file_path: String,
    module_name: String,
    container: Option<String>,
    name: String,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    is_mod: bool,
    is_ord: bool,
    has_parse_error: bool,
    ast_v2_fp: Option<String>,
    resolution_fp: String,
    docstring: Option<String>,
}

type CsEdgeDtoTuple = (String, String, u8, u8, String, u32, Vec<String>);
type CsUnresolvedDtoTuple = (String, Option<String>, u32, u8, String, u8, String, Vec<String>);

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsResolvedFileDto {
    compat_ver: u32,
    grammar_epoch: u32,
    rel_path: String,
    module_name: String,
    content_blake3: String,
    body_fp: String,
    resolution_fp: String,
    completeness: u8,
    parse_error_count: u32,
    cap_parse_status: String,
    cap_unresolved: u32,
    aux: CsIrAuxExtraction,
    nodes: Vec<CsNodeDto>,
    edges: Vec<CsEdgeDtoTuple>,
    unresolved: Vec<CsUnresolvedDtoTuple>,
    forward_file_deps: Vec<String>,
    unresolved_waiters: Vec<String>,
}

fn encode_cs_prov(kind: EdgeProvenanceKind) -> Result<u8, IrCacheError> {
    match kind {
        EdgeProvenanceKind::ExplicitClassBase => Ok(0),
        EdgeProvenanceKind::TypeAnnotationReference => Ok(1),
        EdgeProvenanceKind::ImportedDirectCall => Ok(2),
        EdgeProvenanceKind::LexicalDirectCall => Ok(3),
        EdgeProvenanceKind::ImplementsInterface => Ok(4),
        EdgeProvenanceKind::InterfaceExtends => Ok(5),
        other => Err(IrCacheError::Codec(format!(
            "unsupported C# EdgeProvenanceKind tag: {other:?}"
        ))),
    }
}

fn decode_cs_prov(v: u8) -> Result<EdgeProvenanceKind, IrCacheError> {
    match v {
        0 => Ok(EdgeProvenanceKind::ExplicitClassBase),
        1 => Ok(EdgeProvenanceKind::TypeAnnotationReference),
        2 => Ok(EdgeProvenanceKind::ImportedDirectCall),
        3 => Ok(EdgeProvenanceKind::LexicalDirectCall),
        4 => Ok(EdgeProvenanceKind::ImplementsInterface),
        5 => Ok(EdgeProvenanceKind::InterfaceExtends),
        other => Err(IrCacheError::Codec(format!(
            "invalid C# EdgeProvenanceKind tag: {other}"
        ))),
    }
}

impl CsResolvedFileDto {
    fn from_resolved(rf: &CSharpResolvedFile) -> Result<Self, IrCacheError> {
        let mut edges = Vec::with_capacity(rf.edges.len());
        for e in &rf.edges {
            edges.push((
                e.src.clone(),
                e.dst.clone(),
                e.relation as u8,
                encode_cs_prov(e.provenance.kind)?,
                e.provenance.site_file.clone(),
                e.provenance.site_line,
                e.provenance.evidence.clone(),
            ));
        }
        Ok(Self {
            compat_ver: CSHARP_SEMANTICS_COMPAT_VER,
            grammar_epoch: crate::ast_v2::CSHARP_GRAMMAR_EPOCH,
            rel_path: rf.rel_path.clone(),
            module_name: rf.summary.module_name.clone(),
            content_blake3: rf.content_blake3.clone(),
            body_fp: rf.summary.body_fp.clone(),
            resolution_fp: rf.summary.resolution_fp.clone(),
            completeness: if rf.summary.resolution_completeness == IrResolutionCompleteness::Complete
            {
                0
            } else {
                1
            },
            parse_error_count: rf.summary.parse_error_count,
            cap_parse_status: rf.summary.capability.parse_status.clone(),
            cap_unresolved: rf.summary.capability.unresolved_references,
            aux: rf.aux.clone(),
            nodes: rf
                .nodes
                .values()
                .map(|n| CsNodeDto {
                    canonical_key: n.canonical_key.clone(),
                    file_path: n.file_path.clone(),
                    module_name: n.module_name.clone(),
                    container: n.container.clone(),
                    name: n.name.clone(),
                    qualified_name: n.qualified_name.clone(),
                    kind: n.kind.clone(),
                    start_line: n.start_line,
                    end_line: n.end_line,
                    is_mod: n.identity_kind == NodeIdentityKind::Module,
                    is_ord: n.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                    has_parse_error: n.has_parse_error,
                    ast_v2_fp: n.ast_v2_fp.clone(),
                    resolution_fp: n.resolution_fp.clone(),
                    docstring: n.docstring.clone(),
                })
                .collect(),
            edges,
            unresolved: rf
                .unresolved
                .iter()
                .map(|u| {
                    let k = match u.kind {
                        UnresolvedRefKind::Import => 0,
                        UnresolvedRefKind::Call => 1,
                        UnresolvedRefKind::Inheritance => 2,
                        UnresolvedRefKind::Reference => 3,
                    };
                    let (rk, det, cands) = match &u.reason {
                        UnresolvedRefReason::ExternalOrMissingModule => {
                            (0, String::new(), Vec::new())
                        }
                        UnresolvedRefReason::SymbolNotFoundInModule => {
                            (1, String::new(), Vec::new())
                        }
                        UnresolvedRefReason::UnboundName => (2, String::new(), Vec::new()),
                        UnresolvedRefReason::AmbiguousTarget { candidates } => {
                            (3, String::new(), candidates.clone())
                        }
                        UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                            (4, String::new(), candidates.clone())
                        }
                        UnresolvedRefReason::WildcardSourceUnavailable => {
                            (5, String::new(), Vec::new())
                        }
                        UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                            (6, detail.clone(), Vec::new())
                        }
                        _ => (0, String::new(), Vec::new()),
                    };
                    (
                        u.file.clone(),
                        u.enclosing_symbol.clone(),
                        u.line,
                        k,
                        u.raw_target.clone(),
                        rk,
                        det,
                        cands,
                    )
                })
                .collect(),
            forward_file_deps: rf.forward_file_deps.iter().cloned().collect(),
            unresolved_waiters: rf.unresolved_waiters.iter().cloned().collect(),
        })
    }

    fn into_resolved(
        self,
        source_bytes: Vec<u8>,
        extract: CSharpFileExtraction,
    ) -> Result<(CSharpFileExtraction, CsIrAuxExtraction, CSharpResolvedFile), IrCacheError> {
        let mut nodes = BTreeMap::new();
        for n in self.nodes {
            nodes.insert(
                n.canonical_key.clone(),
                IrNode {
                    canonical_key: n.canonical_key,
                    file_path: n.file_path,
                    module_name: n.module_name,
                    container: n.container,
                    name: n.name,
                    qualified_name: n.qualified_name,
                    kind: n.kind,
                    start_line: n.start_line,
                    end_line: n.end_line,
                    identity_kind: if n.is_mod {
                        NodeIdentityKind::Module
                    } else {
                        NodeIdentityKind::Symbol
                    },
                    identity_stability: if n.is_ord {
                        IrIdentityStability::SnapshotOrdinalOnly
                    } else {
                        IrIdentityStability::DurableCanonical
                    },
                    has_parse_error: n.has_parse_error,
                    ast_v2_fp: n.ast_v2_fp,
                    resolution_fp: n.resolution_fp,
                    docstring: n.docstring,
                },
            );
        }
        let mut edges = Vec::with_capacity(self.edges.len());
        for (src, dst, rel, pk, sfile, sline, ev) in self.edges {
            let relation = match rel {
                0 => RelationKind::Calls,
                1 => RelationKind::ImportsFrom,
                2 => RelationKind::Inherits,
                3 => RelationKind::References,
                4 => RelationKind::IndirectCall,
                _ => RelationKind::RationaleFor,
            };
            edges.push(IrEdge::new(
                src,
                dst,
                relation,
                decode_cs_prov(pk)?,
                sfile,
                sline,
                ev,
            ));
        }
        let mut unresolved: Vec<UnresolvedReference> = self
            .unresolved
            .into_iter()
            .map(|(file, enc, line, k, raw, rk, det, cands)| UnresolvedReference {
                file,
                enclosing_symbol: enc,
                line,
                kind: match k {
                    0 => UnresolvedRefKind::Import,
                    1 => UnresolvedRefKind::Call,
                    2 => UnresolvedRefKind::Inheritance,
                    _ => UnresolvedRefKind::Reference,
                },
                raw_target: raw,
                reason: match rk {
                    0 => UnresolvedRefReason::ExternalOrMissingModule,
                    1 => UnresolvedRefReason::SymbolNotFoundInModule,
                    2 => UnresolvedRefReason::UnboundName,
                    3 => UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                    4 => UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates: cands },
                    5 => UnresolvedRefReason::WildcardSourceUnavailable,
                    _ => UnresolvedRefReason::UnsupportedBuildConfig { detail: det },
                },
            })
            .collect();
        unresolved.sort();
        unresolved.dedup();
        let cap_unresolved_count = unresolved.len() as u32;

        let rf = CSharpResolvedFile {
            rel_path: self.rel_path.clone(),
            source_bytes,
            content_blake3: self.content_blake3.clone(),
            extract: extract.clone(),
            aux: self.aux.clone(),
            summary: FileIrSummary {
                rel_path: self.rel_path,
                module_name: self.module_name,
                content_blake3: self.content_blake3,
                body_fp: self.body_fp,
                resolution_fp: self.resolution_fp,
                resolution_completeness: if self.completeness == 0 {
                    IrResolutionCompleteness::Complete
                } else {
                    IrResolutionCompleteness::ConservativeApproximate
                },
                has_wildcard_import: false,
                parse_error_count: self.parse_error_count,
                capability: FileCapability {
                    language: "csharp".to_string(),
                    analysis_tier: 1,
                    parse_status: self.cap_parse_status.clone(),
                    symbol_resolution: if matches!(
                        self.cap_parse_status.as_str(),
                        "failed" | "unavailable"
                    ) {
                        "unavailable".to_string()
                    } else {
                        "ast_v2_local".to_string()
                    },
                    call_graph: if matches!(
                        self.cap_parse_status.as_str(),
                        "failed" | "unavailable"
                    ) {
                        "unavailable".to_string()
                    } else {
                        "csharp_ast_v2_cross_file".to_string()
                    },
                    unresolved_references: cap_unresolved_count,
                },
            },
            nodes,
            edges,
            unresolved,
            forward_file_deps: self.forward_file_deps.into_iter().collect(),
            unresolved_waiters: self.unresolved_waiters.into_iter().collect(),
        };
        Ok((extract, self.aux, rf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csharp_lang::extract_csharp_file_with_parser;

    #[test]
    fn p2b3_csb_single_parse_extract_tree_equivalence() {
        let valid = b"namespace Acme;\npublic class Calc { public int Add(int x) => x + 1; }\n";
        let malformed = b"namespace Acme;\npublic class Broken { public int Ok() => 1; public int Bad( { return ; } }\n";

        for (name, src) in [("Valid.cs", valid.as_slice()), ("Malformed.cs", malformed.as_slice())] {
            let mut p1 = new_csharp_parser();
            let mut p2 = new_csharp_parser();
            let direct = extract_csharp_file_with_parser(p1.as_mut(), name, src);
            let tree = parse_csharp_tree(p2.as_mut(), src);
            let from_tree = extract_csharp_file_from_tree(name, src, tree.as_ref());
            assert_eq!(direct, from_tree, "single-parse equivalence failed for {name}");
        }

        // Parse failure (None parser / None tree) equivalence
        let direct_fail = extract_csharp_file_with_parser(None, "Fail.cs", valid);
        let tree_fail = parse_csharp_tree(None, valid);
        assert!(tree_fail.is_none());
        let from_tree_fail = extract_csharp_file_from_tree("Fail.cs", valid, tree_fail.as_ref());
        assert_eq!(direct_fail, from_tree_fail);
    }

    #[test]
    fn p2b3_csb_utf8_csproj_suffix_safety() {
        for p in [
            "DựÁn.csproj",
            "src/DựÁn.CsPrOj",
            "Проект.csproj",
            "dir/Проект.CSPROJ",
            "项目测试.csproj",
            "日本語テスト.csproj",
            "MyApp.CSPROJ",
        ] {
            assert!(is_csharp_manifest_rel_path(p), "expected .csproj manifest: {p}");
        }
        for p in [
            "абвгд",
            "абвгд.txt",
            "DựÁn.cs",
            "项目测试.props",
            ".csproj",
            "dir/.csproj",
        ] {
            assert!(!is_csharp_manifest_rel_path(p), "unexpected .csproj manifest: {p}");
        }
    }

    #[test]
    fn p2b3_csb_extract_dto_lossless_roundtrip() {
        let src = br#"
using System;
using Alias = Ns.Other;
namespace Demo;
public class BaseT<T> {}
public interface IAct { void Do(); }
public partial class Rich<in T, out U>(int prim) : BaseT<T>, IAct
    where T : class
    where U : struct
{
    static Rich() {}
    public Rich(int x) {}
    void IAct.Do() {}
    public virtual void Take(ref int a, out string b, dynamic c, System.Int32 d, global::System.Int32 e) { b = ""; }
}
public static class Ext {
    public static void Ping(this Rich<string, int> r) {}
}
"#;
        let (ext, _) = parse_csharp_file_for_ir("Rich.cs", src);
        let dto = CsFileExtractDto::from_extraction(&ext);
        let round = dto.into_extraction().expect("lossless DTO decode");
        assert_eq!(round, ext);
    }
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::csharp_lang::{CsTypeSpec, CsTypeCollisionShape, CsParamSpec};
    use crate::export_index::{ExportSummaryIndex, SummaryCapacity};
    use crate::partition_driver::{
        add_work, admit_partition_index, admit_working_set, compact_error, declaration_file,
        DependencySink, LanguagePartitionDriver, ResolverOutputAdmission, RustBatchScratch,
        SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{allocate_admitted_vec, AdmissionGuard, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;

    struct ProjectInputs {
        topology: CsProjectTopology,
        files: BTreeSet<String>,
        _admission: AdmissionGuard,
    }

    pub(crate) struct CSharpPartitionDriver {
        parser: Option<Parser>,
        exports: ExportSummaryIndex<(CSharpFileExtraction, CsIrAuxExtraction)>,
        project: Option<ProjectInputs>,
    }

    impl Default for CSharpPartitionDriver {
        fn default() -> Self {
            Self { parser: new_csharp_parser(), exports: ExportSummaryIndex::default(),
                project: None }
        }
    }

    fn capacity(ext: &CSharpFileExtraction, aux: &CsIrAuxExtraction)
        -> Result<SummaryCapacity, ResourceBudgetError>
    {
        fn shape(bytes: &mut SummaryCapacity, item: &CsTypeCollisionShape) -> Result<(), ResourceBudgetError> {
            use CsTypeCollisionShape::*;
            match item {
                Predef(name) | NullablePredef(name) | Binder(name) | UnresolvedAlias(name) | Raw(name) => bytes.text(name)?,
                Named { alias, qualifier, name } | Generic { alias, qualifier, name, .. } => {
                    bytes.texts(alias)?;
                    bytes.text(name)?;
                    if let Some(qualifier) = qualifier {
                        bytes.add(size_of::<CsTypeCollisionShape>())?;
                        shape(bytes, qualifier)?;
                    }
                    if let Generic { args, .. } = item {
                        bytes.rows(args)?;
                        for arg in args { shape(bytes, arg)?; }
                    }
                }
                Array { elem, .. } | Ref { elem, .. } => {
                    bytes.add(size_of::<CsTypeCollisionShape>())?;
                    shape(bytes, elem)?;
                    if let Array { ranks, .. } = item { bytes.text(ranks)?; }
                }
                Tuple(elements) => {
                    bytes.rows(elements)?;
                    for elem in elements { shape(bytes, elem)?; }
                }
            }
            Ok(())
        }
        fn ty(bytes: &mut SummaryCapacity, item: &CsTypeSpec) -> Result<(), ResourceBudgetError> {
            bytes.texts([&item.normalized_source, &item.raw_spelling, &item.semantic_collision_norm])?;
            shape(bytes, &item.collision_shape)
        }
        fn params(bytes: &mut SummaryCapacity, params: &Vec<CsParamSpec>) -> Result<(), ResourceBudgetError> {
            bytes.rows(params)?;
            for param in params {
                bytes.texts(&param.name)?;
                ty(bytes, &param.ty)?;
            }
            Ok(())
        }

        let mut bytes = SummaryCapacity::default();
        bytes.texts([&ext.rel_path, &ext.body_fp, &ext.resolution_fp, &aux.csb_provider_fp, &aux.csb_file_resolution_fp])?;
        bytes.rows(&ext.symbols)?;
        for sym in &ext.symbols {
            bytes.key(&sym.key)?;
            bytes.texts([&sym.name, &sym.qualified_name, &sym.kind])?;
            bytes.texts(sym.namespace_name.iter().chain(&sym.container).chain(&sym.explicit_interface))?;
            bytes.fingerprint(&sym.fingerprint)?;
            bytes.strings(&sym.modifiers.annotations)?;
            bytes.rows(&sym.type_params)?;
            for param in &sym.type_params {
                bytes.text(&param.name)?;
                bytes.texts(&param.variance)?;
                bytes.strings(&param.constraints)?;
            }
            for spec in sym.explicit_interface_spec.iter().chain(&sym.member_type) {
                ty(&mut bytes, spec)?;
            }
            if let Some(meta) = &sym.type_meta {
                bytes.texts([&meta.type_path_with_arity, &meta.logical_fqn_with_arity])?;
                bytes.texts(&meta.namespace_name)?;
                params(&mut bytes, &meta.primary_constructor_params)?;
            }
            if let Some(callable) = &sym.callable {
                bytes.text(&callable.normalized_full_sig)?;
                bytes.texts(&callable.explicit_interface)?;
                for spec in callable.explicit_interface_spec.iter().chain(&callable.return_type) {
                    ty(&mut bytes, spec)?;
                }
                params(&mut bytes, &callable.params)?;
            }
        }
        bytes.rows(&ext.heritage)?;
        for heritage in &ext.heritage {
            bytes.texts([&heritage.owner_canonical_key, &heritage.owner_qualified_name,
                &heritage.owner_logical_fqn, &heritage.target_type])?;
        }
        bytes.rows(&aux.namespace_blocks)?;
        bytes.texts(aux.namespace_blocks.iter().map(|b| &b.fqn))?;
        bytes.rows(&aux.usings)?;
        for using in &aux.usings {
            bytes.text(&using.raw_target)?;
            bytes.texts(&using.alias)?;
        }
        Ok(bytes)
    }

    fn tree_row<K, V>() -> usize {
        12 * (size_of::<(K, V)>() + size_of::<usize>()) + 128
    }

    fn key_row() -> usize { tree_row::<String, ()>() }

    pub(super) struct ModelAdmission {
        governor: ResourceGovernor,
        retained: AdmissionGuard,
    }

    impl ModelAdmission {
        pub(super) fn admit_collision(
            &mut self, existing: &BTreeMap<String, BTreeSet<String>>, owner: &String, peer: &String,
        ) -> Result<(), ResourceBudgetError> {
            let mut bytes = SummaryCapacity::default();
            let prior = existing.get(owner);
            if prior.is_none() {
                bytes.add(tree_row::<String, BTreeSet<String>>())?;
                bytes.text(owner)?;
            }
            for key in [owner, peer].into_iter().take(if owner == peer { 1 } else { 2 }) {
                if !prior.is_some_and(|prior| prior.contains(key)) {
                    // A live set row and its resulting vector slot can coexist.
                    bytes.add(key_row() + 2 * size_of::<String>())?;
                    bytes.text(key)?;
                }
            }
            if bytes.bytes() > 0 {
                self.retained.absorb(admit_partition_index(&mut self.governor, "csharp-member-collisions", &[(1, bytes.bytes())])?);
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct ModelBounds {
        retained: SummaryCapacity,
        grouping: SummaryCapacity,
        type_query: SummaryCapacity,
        file_query: usize,
        overload_query: usize,
    }

    fn admit_model_census(
        extractions: &CsExtractionMap, topology: &CsProjectTopology, gov: &mut ResourceGovernor,
    ) -> Result<AdmissionGuard, ResourceBudgetError> {
        const RESOURCE: &str = "csharp-model-census";
        let mut rows = SummaryCapacity::default();
        let mut largest_key = 0;
        let mut visible_projects = 0;
        for (file, (ext, aux)) in extractions {
            let scope = topology.file_to_project.get(file);
            if let Some(project) = scope {
                if aux.usings.iter().any(|entry| entry.is_global) {
                    rows.add(tree_row::<&str, usize>())?;
                }
                let mut references = SummaryCapacity::default();
                references.add(4 * size_of::<(String, bool)>())?;
                references.text(project)?;
                if let Some(info) = topology.projects.get(project) {
                    for reference in &info.project_references {
                        references.add(2 * size_of::<(String, bool)>())?;
                        references.text(reference)?;
                    }
                }
                visible_projects = visible_projects.max(references.bytes());
            }
            for meta in ext.symbols.iter().filter_map(|symbol| symbol.type_meta.as_ref()) {
                let scope_bytes = scope.map_or(file.len(), |project| file.len().max(project.len()));
                let key_bytes = add_work(scope_bytes, meta.logical_fqn_with_arity.len(), RESOURCE)?;
                largest_key = largest_key.max(key_bytes);
                // The overload census has at most one owned logical key per type declaration.
                rows.add(tree_row::<String, usize>())?;
                rows.add(add_work(key_bytes, 32, RESOURCE)?)?;
            }
        }
        admit_working_set(gov, RESOURCE, &[
            (1, rows.bytes()), (1, visible_projects), (4, largest_key),
        ])
    }

    fn model_bounds(extractions: &CsExtractionMap, topology: &CsProjectTopology) -> Result<ModelBounds, ResourceBudgetError> {
        const RESOURCE: &str = "csharp-summary-model";
        let mut bounds = ModelBounds::default();
        let mut longest_logical_key = 0;
        let mut heritage_count = 0;
        let mut largest_global_usings = 0;
        let mut global_usings = BTreeMap::<&str, usize>::new();
        let mut overload_bytes = BTreeMap::<String, usize>::new();
        for (file, (ext, aux)) in extractions {
            let project = topology.file_to_project.get(file);
            if let Some(project) = project {
                for _ in [aux.has_conditional_or_malformed_types, aux.has_incomplete_global_using]
                    .into_iter().filter(|present| *present)
                {
                    bounds.retained.add(key_row())?;
                    bounds.retained.text(project)?;
                }
            }
            let mut local = SummaryCapacity::default();
            for (project, _) in visible_projects_for_file(topology, file) {
                local.add(2 * size_of::<(String, bool)>())?;
                local.text(&project)?;
            }
            for block in &aux.namespace_blocks {
                local.add(2 * size_of::<(usize, &CsIrNamespaceBlock, usize)>())?;
                local.text(&block.fqn)?;
            }
            for entry in &aux.usings {
                let mut row = SummaryCapacity::default();
                row.add(key_row() + 4 * size_of::<CsIrUsingEntry>())?;
                row.text(&entry.raw_target)?;
                row.texts(&entry.alias)?;
                local.add(row.bytes())?;
                if let Some(project) = project.filter(|_| entry.is_global) {
                    bounds.retained.add(tree_row::<String, Vec<CsIrUsingEntry>>())?;
                    bounds.retained.text(project)?;
                    bounds.retained.add(row.bytes())?;
                    let scope = global_usings.entry(project).or_default();
                    *scope = add_work(*scope, row.bytes(), RESOURCE)?;
                    largest_global_usings = largest_global_usings.max(*scope);
                }
            }
            for sym in &ext.symbols {
                if let Some(meta) = &sym.type_meta {
                    let (scope, _, logical) = logical_type_key_for_sym(file, sym, topology);
                    let scope_name = match &scope {
                        CsTypeScope::Project(name) | CsTypeScope::OrphanFile(name) | CsTypeScope::FileLocal(name) => name,
                    };
                    longest_logical_key = longest_logical_key.max(logical.len());
                    bounds.retained.add(tree_row::<String, CsLogicalType>() + 4 * size_of::<CsDeclIndexEntry>())?;
                    bounds.retained.texts([&logical, scope_name, file])?;
                    bounds.grouping.add(tree_row::<String, (CsTypeScope, String, Vec<CsDeclIndexEntry>)>()
                        + 4 * size_of::<CsDeclIndexEntry>() + 2 * size_of::<String>())?;
                    bounds.grouping.texts([&logical, scope_name, &meta.logical_fqn_with_arity, file])?;
                    bounds.grouping.text(&logical)?;
                    // Matched logical keys and canonical diagnostic keys can coexist.
                    bounds.type_query.add(2 * key_row() + 2 * size_of::<String>())?;
                    bounds.type_query.texts([&logical, &sym_canonical_key(sym)])?;
                    local.add(2 * size_of::<(&CsSymbol, usize)>())?;
                }
                if sym.callable.is_some() {
                    if let Some(owner) = sym.owner_type_symbol_idx.and_then(|idx| ext.symbols.get(idx))
                        .filter(|owner| owner.type_meta.is_some())
                    {
                        let (_, _, key) = logical_type_key_for_sym(file, owner, topology);
                        let mut row = SummaryCapacity::default();
                        row.add(4 * size_of::<(String, String)>() + 2 * size_of::<(&str, &CsSymbol)>())?;
                        row.texts([file, &sym_canonical_key(sym)])?;
                        let total = overload_bytes.entry(key).or_default();
                        *total = add_work(*total, row.bytes(), RESOURCE)?;
                        bounds.overload_query = bounds.overload_query.max(*total);
                    }
                }
            }
            heritage_count = add_work(heritage_count, ext.heritage.len(), RESOURCE)?;
            bounds.file_query = bounds.file_query.max(local.bytes());
        }
        // Base-type keys are owned by the model, one possible result per heritage row.
        let heritage_rows = add_work(4 * size_of::<String>(), longest_logical_key, RESOURCE)?;
        let heritage_bytes = crate::partition_driver::mul_work(heritage_count, heritage_rows, RESOURCE)?;
        bounds.retained.add(heritage_bytes)?;
        bounds.grouping.add(bounds.overload_query)?;
        bounds.grouping.add(heritage_bytes)?;
        bounds.file_query = add_work(bounds.file_query, largest_global_usings, RESOURCE)?;
        Ok(bounds)
    }

    impl CSharpPartitionDriver {
        fn parse(&mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch)
            -> Result<(CSharpFileExtraction, CsIrAuxExtraction), ResourceBudgetError>
        {
            let tree = parse_csharp_tree(self.parser.as_mut(), batch.bytes());
            if let Some(tree) = &tree {
                scratch.admit_syntax(tree.root_node(), |node| match node.kind() {
                    "class_declaration" | "struct_declaration" | "record_declaration" | "interface_declaration"
                    | "enum_declaration" | "delegate_declaration" | "method_declaration"
                    | "constructor_declaration" | "property_declaration" | "variable_declarator"
                    | "event_declaration" => size_of::<CsSymbol>() + size_of::<IrNode>() + size_of::<CsIrVarBinding>(),
                    "namespace_declaration" | "file_scoped_namespace_declaration" => size_of::<CsIrNamespaceBlock>(),
                    "using_directive" => size_of::<CsIrUsingEntry>(),
                    "parameter" | "variable_declaration" => size_of::<CsParamSpec>() + size_of::<CsIrLocalBarrier>()
                        + size_of::<CsIrTypeRefEvent>() + size_of::<CsIrVarBinding>(),
                    "invocation_expression" | "object_creation_expression" => size_of::<CsIrCallEvent>(),
                    "argument" => size_of::<CsIrArgKind>(),
                    "qualified_name" | "generic_name" | "identifier" => size_of::<CsIrTypeRefEvent>(),
                    "base_list" => size_of::<crate::csharp_lang::CsHeritageSpec>(),
                    "lambda_expression" | "anonymous_method_expression" | "local_function_statement" =>
                        size_of::<CsIrLocalBarrier>() + size_of::<(usize, usize)>(),
                    _ => 0,
                }, |kind| kind.ends_with("_type") || matches!(kind, "qualified_name" | "generic_name"
                    | "member_access_expression" | "argument" | "attribute" | "type_argument_list"))?;
            }
            let ext = extract_csharp_file_from_tree(&batch.entry.rel_path, batch.bytes(), tree.as_ref());
            let aux = extract_csb_aux(&ext, batch.bytes(), tree.as_ref());
            drop(tree);
            if let Some(parser) = &mut self.parser { parser.reset(); }
            Ok((ext, aux))
        }
    }

    impl LanguagePartitionDriver for CSharpPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::CSharp }

        fn extract_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            const RESOURCE: &str = "csharp-project-topology";
            let kind = self.kind();
            if batches.entries(kind).next().is_none() { return Ok(()); }
            let mut inputs = SummaryCapacity::default();
            for entry in batches.entries(kind) {
                inputs.add(entry.rel_path.len() + 128)?;
            }
            let mut leases = Vec::new();
            let mut manifests = BTreeMap::new();
            for entry in batches.inventory.manifest_entries.iter().filter(|entry| is_csharp_manifest_rel_path(&entry.rel_path)) {
                let batch = batches.read_batch(entry, gov)?;
                leases.push(admit_working_set(gov, RESOURCE, &[(1, batch.bytes().len()), (1, entry.rel_path.len() + 128)])?);
                let mut bytes = allocate_admitted_vec(batch.bytes().len(), "compact-builder", RESOURCE)?;
                bytes.extend_from_slice(batch.bytes());
                inputs.add(batch.bytes().len())?;
                manifests.insert(normalize_csharp_rel_path(&entry.rel_path), bytes);
            }
            // File assignment, project input glob/alias tables and closure sets
            // retain normalized paths and parsed manifest values.
            let longest_manifest_path = manifests.keys().map(String::len).max().unwrap_or(0);
            let long_path_rows = add_work(2 * longest_manifest_path, key_row(), RESOURCE)?;
            let manifest_row = tree_row::<String, CsProjectInfo>() + 2 * size_of::<String>();
            let mut manifest_tokens = 0;
            for bytes in manifests.values() {
                manifest_tokens = add_work(manifest_tokens, bytes.iter().filter(|&&b| b == b'<').count(), RESOURCE)?;
            }
            // Each opening token can contribute one parsed rule or a path resolved
            // relative to its project directory, and each file has one final assignment.
            let admission = admit_partition_index(gov, RESOURCE, &[
                (manifests.len(), manifest_row), (manifest_tokens, long_path_rows),
                (batches.entries(kind).count(), long_path_rows), (3, inputs.bytes()),
            ])?;
            let _setup = admit_working_set(gov, RESOURCE, &[
                (manifests.len(), 2 * size_of::<&CsProjectInfo>()),
                (manifest_tokens, size_of::<String>() + longest_manifest_path), (2, inputs.bytes()),
            ])?;
            let files: BTreeSet<String> = batches.entries(kind).map(|e| normalize_csharp_rel_path(&e.rel_path))
                .filter(|path| !is_csharp_bin_or_obj_rel_path(path, &manifests)).collect();
            let topology = build_project_topology(&manifests, &files);
            self.project = Some(ProjectInputs { topology, files, _admission: admission });
            drop(manifests);
            drop(leases);
            drop(_setup);
            batches.process(kind, gov, |batch, gov| self.extract_batch(batch, sink, gov))
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let path = normalize_csharp_rel_path(&batch.entry.rel_path);
            if !self.project.as_ref().is_some_and(|p| p.files.contains(&path)) { return Ok(()); }
            let mut scratch = batch.rust_scratch(gov)?;
            let (mut ext, mut aux) = self.parse(batch, &mut scratch)?;
            let topology = &self.project.as_ref().expect("C# project inventory").topology;
            let module = topology.file_to_project.get(&path).map_or("", String::as_str);
            let summary = declaration_file(&path, module, &ext.body_fp);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            for (key, node) in csharp_declaration_nodes(&path, &ext, &aux, topology) {
                sink.emit_node(file, &key, &node, gov).map_err(compact_error)?;
            }

            ext.usings = Vec::new();
            ext.scope_barriers = Vec::new();
            ext.conditional_region_lines = Vec::new();
            for symbol in &mut ext.symbols { symbol.docstring = None; }
            aux.barriers = Vec::new();
            aux.var_bindings = Vec::new();
            aux.type_refs = Vec::new();
            aux.calls = Vec::new();
            aux.isolated_ranges = Vec::new();
            let capacity = capacity(&ext, &aux)?;
            self.exports.insert(path, (ext, aux), capacity, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let Some(project) = self.project.take() else { return Ok(()) };
            let exports = std::mem::take(&mut self.exports);
            let bounds = {
                let _census = admit_model_census(exports.entries(), &project.topology, gov)?;
                model_bounds(exports.entries(), &project.topology)?
            };
            let mut admission = ModelAdmission {
                retained: admit_partition_index(gov, "csharp-summary-model", &[(1, bounds.retained.bytes())])?,
                governor: gov.clone(),
            };
            let model = {
                let _working = admit_working_set(gov, "csharp-model-build", &[
                    (1, bounds.grouping.bytes()), (1, bounds.type_query.bytes()), (1, bounds.file_query),
                ])?;
                CsResolutionContext::build(exports.entries(), &project.topology, Some(&mut admission))?
            };
            let collision_query = model.logical_types.values().flat_map(|typ| typ.colliding_member_keys.values())
                .try_fold(0, |largest, row| {
                    let mut bytes = SummaryCapacity::default();
                    bytes.strings(row)?;
                    Ok::<_, ResourceBudgetError>(largest.max(bytes.bytes()))
                })?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                let path = normalize_csharp_rel_path(&batch.entry.rel_path);
                if !project.files.contains(&path) { return Ok(()); }
                let mut scratch = batch.rust_scratch(gov)?;
                let (ext, aux) = self.parse(batch, &mut scratch)?;
                // Candidate vectors and lexical tiers are reused between queries.
                // A call may hold two overload results and a nested nominal lookup.
                let _resolution = admit_working_set(gov, "csharp-resolver", &[
                    (1, bounds.type_query.bytes()), (1, bounds.file_query),
                    (2, bounds.overload_query), (2, collision_query),
                    (1, batch.bytes().len()),
                ])?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let hash = hex::encode(batch.entry.content_blake3);
                let resolved = resolve_csharp_file(&path, &ext, &aux, &hash, &project.topology,
                    exports.entries(), &model, Some(&mut output))?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                for edge in &resolved.edges { sink.emit_edge(edge, gov).map_err(compact_error)?; }
                for reference in &resolved.unresolved { sink.emit_unresolved(reference, gov).map_err(compact_error)?; }
                deps.emit(sink, kind, &path, resolved.forward_file_deps.iter().map(String::as_str),
                    resolved.unresolved_waiters.iter().map(String::as_str), false, gov)
            })
        }
    }
}

pub(crate) use compact_driver::CSharpPartitionDriver;

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3c_csharp_streaming_projection() {
    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("app/Call.cs".to_owned(), b"using Provider; using Signature = System.String; public class Caller { public static int Use(Value value) { return Api.Accept(value); } }".to_vec()),
        ("lib/Types.cs".to_owned(), b"namespace Provider; public class Value {}".to_vec()),
        ("lib/Api.cs".to_owned(), b"using Signature = Provider.Value; namespace Provider; public class Api { public static int Accept(Signature x) { return 1; } }".to_vec()),
    ]);
    let manifests = BTreeMap::from([
        ("app/App.csproj".to_owned(), b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../lib/Lib.csproj\" /></ItemGroup></Project>".to_vec()),
        ("lib/Lib.csproj".to_owned(), b"<Project Sdk=\"Microsoft.NET.Sdk\" />".to_vec()),
    ]);
    for (path, bytes) in sources.iter().chain(&manifests) {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &manifests,
    ).unwrap();
    crate::csharp_lang::reset_csharp_thread_parse_stats();
    let opts = crate::scanner::ScanOptions::default();
    let scan = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = crate::resource::ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &scan, opts.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(crate::csharp_lang::csharp_thread_parse_stats().file_parse_calls, 6);
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    assert!(legacy.graph().edges.iter().any(|edge|
        edge.relation == RelationKind::Calls && edge.provenance.site_file == "app/Call.cs"));
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    for boundary in ["csharp-model-census", "csharp-resolver", "resolver-output"] {
        let denied = crate::resource::with_test_denial("compact-builder", boundary, 0, || {
            crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
                root.path(), &scan, opts.enabled_langs_mask, &mut governor,
            )
        });
        assert!(matches!(denied, Err(crate::publish::PublishError::ResourceBudget(
            ResourceBudgetError::ManagedBudgetExceeded { resource, .. }
        )) if resource == boundary));
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }
}
