//! Bounded Phase 2B.3 Checkpoint CS-B: C# Graph IR builder, project topology,
//! cross-file resolution, incremental updates, and CSIRV v1 rkyv cache codec.
//!
//! Workspace-root trust boundary (CS-B-C01 / D-CS-B3):
//! Static analysis inspects manifests only within the analyzed workspace root.
//! Ancestor `Directory.Build.props` / `Directory.Build.targets` outside the
//! analyzed workspace root lie outside the trust boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tree_sitter::{Node, Parser, Tree};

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
const CSHARP_IR_CACHE_FORMAT_VER: u32 = 1;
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
    IntLit(i128),
    BoolLit,
    StringLit,
    CharLit,
    FloatLit,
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
        "this_expression" => CsIrReceiverKind::This,
        "base_expression" => CsIrReceiverKind::Base,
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

fn classify_arg_expr(node: Node<'_>, src: &[u8]) -> CsIrArgKind {
    let k = node.kind();
    let txt = node_text(node, src);
    match k {
        "integer_literal" => {
            let clean = txt
                .trim_end_matches(['u', 'U', 'l', 'L'])
                .replace('_', "");
            if let Ok(v) = clean.parse::<i128>() {
                CsIrArgKind::IntLit(v)
            } else {
                CsIrArgKind::Unknown
            }
        }
        "prefix_unary_expression" => {
            if let Some(stripped) = txt.strip_prefix('-') {
                let clean = stripped
                    .trim()
                    .trim_end_matches(['u', 'U', 'l', 'L'])
                    .replace('_', "");
                if let Ok(v) = clean.parse::<i128>() {
                    return CsIrArgKind::IntLit(-v);
                }
            }
            CsIrArgKind::Unknown
        }
        "real_literal" => CsIrArgKind::FloatLit,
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
    aux: &mut CsIrAuxExtraction,
) {
    let kind = node.kind();
    let start_b = node.start_byte();
    let end_b = node.end_byte();
    let isolated = is_isolated_byte(start_b, isolated_ranges);

    match kind {
        "namespace_declaration" | "file_scoped_namespace_declaration" => {
            if isolated {
                aux.has_conditional_or_malformed_types = true;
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
                walk_aux(child, src, extract, isolated_ranges, ns_stack, aux);
            }
            if !fqn.is_empty() {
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
            } else {
                let text = node_text(node, src);
                let is_global = text.starts_with("global ");
                let is_static = text.contains(" static ");
                let alias = node.child_by_field_name("name").and_then(|n| {
                    if text.contains('=') {
                        Some(node_text(n, src))
                    } else {
                        None
                    }
                });
                let raw_target = if let Some(eq_idx) = text.find('=') {
                    text[eq_idx + 1..].trim().trim_end_matches(';').trim().to_string()
                } else {
                    text.trim_start_matches("global")
                        .trim()
                        .trim_start_matches("using")
                        .trim()
                        .trim_start_matches("static")
                        .trim()
                        .trim_end_matches(';')
                        .trim()
                        .to_string()
                };
                let (scope_start_byte, scope_end_byte) = if is_global {
                    (0, src.len())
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
        walk_aux(child, src, extract, isolated_ranges, ns_stack, aux);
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
        walk_aux(
            root,
            source_bytes,
            extract,
            &isolated_ranges,
            &mut ns_stack,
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

pub(crate) fn is_csharp_manifest_rel_path(rel_path: &str) -> bool {
    let norm = normalize_csharp_rel_path(rel_path);
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    file_name.eq_ignore_ascii_case("Directory.Build.props")
        || file_name.eq_ignore_ascii_case("Directory.Build.targets")
        || (norm.len() > 7 && norm[norm.len() - 7..].eq_ignore_ascii_case(".csproj"))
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
                if !(mn.len() > 7 && mn[mn.len() - 7..].eq_ignore_ascii_case(".csproj")) {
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

fn strip_xml_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 4..].find("-->") {
            rest = &rest[start + 4 + end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_attr(attrs: &str, name: &str) -> Option<String> {
    let lower_attrs = attrs.to_ascii_lowercase();
    let needle = format!("{}=", name.to_ascii_lowercase());
    let mut search_from = 0usize;
    while let Some(pos) = lower_attrs[search_from..].find(&needle) {
        let abs_pos = search_from + pos;
        let boundary_ok =
            abs_pos == 0 || attrs.as_bytes()[abs_pos - 1].is_ascii_whitespace();
        if boundary_ok {
            let after_eq = attrs[abs_pos + needle.len()..].trim_start();
            if let Some(quote) = after_eq.chars().next() {
                if quote == '"' || quote == '\'' {
                    if let Some(end_q) = after_eq[1..].find(quote) {
                        return Some(after_eq[1..1 + end_q].to_string());
                    }
                }
            }
        }
        search_from = abs_pos + needle.len();
    }
    None
}

fn has_msbuild_wildcards_or_vars(s: &str) -> bool {
    s.contains('*')
        || s.contains('?')
        || s.contains("$(")
        || s.contains("@(")
        || s.contains("%(")
}

fn normalize_joined_rel_path(base_dir: &str, rel_ref: &str) -> Option<String> {
    let cleaned = rel_ref.trim().replace('\\', "/");
    if cleaned.is_empty() || has_msbuild_wildcards_or_vars(&cleaned) {
        return None;
    }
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

    let text = strip_xml_comments(raw_text);
    let mut saw_sdk_project = false;
    let mut enable_default_compile_items = true;
    let mut compile_includes: Vec<String> = Vec::new();
    let mut compile_removes: Vec<String> = Vec::new();
    let mut seen_includes: BTreeSet<String> = BTreeSet::new();
    let mut project_references: Vec<String> = Vec::new();

    let mut rest = text.as_str();
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else {
            return fail_proj(
                norm_csproj,
                project_dir,
                CsProjectStatus::UnsupportedUnbounded("malformed XML in .csproj".to_string()),
                manifest_fp,
            );
        };
        let tag_body = rest[..gt].trim();
        rest = &rest[gt + 1..];
        if tag_body.starts_with('?') || tag_body.starts_with('/') || tag_body.starts_with('!') {
            continue;
        }
        let self_closing = tag_body.ends_with('/');
        let tag_clean = tag_body.trim_end_matches('/').trim();
        let (tag_name, attrs) = match tag_clean.find(char::is_whitespace) {
            Some(idx) => (&tag_clean[..idx], tag_clean[idx..].trim()),
            None => (tag_clean, ""),
        };

        if extract_xml_attr(attrs, "Condition").is_some() {
            return fail_proj(
                norm_csproj,
                project_dir,
                CsProjectStatus::UnsupportedUnbounded(format!(
                    "conditional MSBuild element <{tag_name}> unsupported"
                )),
                manifest_fp,
            );
        }

        if matches!(
            tag_name,
            "Import"
                | "Choose"
                | "When"
                | "Otherwise"
                | "Target"
                | "UsingTask"
                | "TargetFrameworks"
                | "Using"
                | "DefaultItemExcludes"
        ) {
            return fail_proj(
                norm_csproj,
                project_dir,
                CsProjectStatus::UnsupportedUnbounded(format!(
                    "unsupported MSBuild element <{tag_name}>"
                )),
                manifest_fp,
            );
        }

        match tag_name {
            "Project" => {
                if let Some(sdk) = extract_xml_attr(attrs, "Sdk") {
                    if sdk.to_ascii_lowercase().starts_with("microsoft.net.sdk") {
                        saw_sdk_project = true;
                    } else {
                        return fail_proj(
                            norm_csproj,
                            project_dir,
                            CsProjectStatus::UnsupportedUnbounded(format!(
                                "unsupported Project Sdk=\"{sdk}\""
                            )),
                            manifest_fp,
                        );
                    }
                }
            }
            "EnableDefaultCompileItems" | "EnableDefaultItems" => {
                if self_closing {
                    return fail_proj(
                        norm_csproj,
                        project_dir,
                        CsProjectStatus::UnsupportedUnbounded(format!("empty <{tag_name}/>")),
                        manifest_fp,
                    );
                }
                let close_tag = format!("</{tag_name}>");
                if let Some(close_idx) = rest.find(&close_tag) {
                    let val = rest[..close_idx].trim();
                    if val.eq_ignore_ascii_case("true") {
                        enable_default_compile_items = true;
                    } else if val.eq_ignore_ascii_case("false") {
                        enable_default_compile_items = false;
                    } else {
                        return fail_proj(
                            norm_csproj,
                            project_dir,
                            CsProjectStatus::UnsupportedUnbounded(format!(
                                "unsupported {tag_name} value: {val}"
                            )),
                            manifest_fp,
                        );
                    }
                }
            }
            "Compile" => {
                if extract_xml_attr(attrs, "Update").is_some()
                    || extract_xml_attr(attrs, "Exclude").is_some()
                    || extract_xml_attr(attrs, "Link").is_some()
                {
                    return fail_proj(
                        norm_csproj,
                        project_dir,
                        CsProjectStatus::UnsupportedUnbounded(
                            "<Compile Update/Exclude/Link> unsupported".to_string(),
                        ),
                        manifest_fp,
                    );
                }
                if let Some(inc) = extract_xml_attr(attrs, "Include") {
                    if let Some(resolved) = normalize_joined_rel_path(&project_dir, &inc) {
                        if is_csharp_bin_or_obj_rel_path(&resolved, all_manifests)
                            || !source_paths.contains(&resolved)
                        {
                            return fail_proj(
                                norm_csproj,
                                project_dir,
                                CsProjectStatus::UnsupportedUnbounded(format!(
                                    "<Compile Include=\"{inc}\"> intersects suppressed or missing path"
                                )),
                                manifest_fp,
                            );
                        }
                        if !seen_includes.insert(resolved.clone()) {
                            return fail_proj(
                                norm_csproj,
                                project_dir,
                                CsProjectStatus::UnsupportedUnbounded(format!(
                                    "duplicate <Compile Include=\"{inc}\">"
                                )),
                                manifest_fp,
                            );
                        }
                        compile_includes.push(resolved);
                    } else {
                        return fail_proj(
                            norm_csproj,
                            project_dir,
                            CsProjectStatus::UnsupportedUnbounded(format!(
                                "unsupported <Compile Include=\"{inc}\">"
                            )),
                            manifest_fp,
                        );
                    }
                }
                if let Some(rem) = extract_xml_attr(attrs, "Remove") {
                    if let Some(resolved) = normalize_joined_rel_path(&project_dir, &rem) {
                        compile_removes.push(resolved);
                    } else {
                        return fail_proj(
                            norm_csproj,
                            project_dir,
                            CsProjectStatus::UnsupportedUnbounded(format!(
                                "unsupported <Compile Remove=\"{rem}\">"
                            )),
                            manifest_fp,
                        );
                    }
                }
            }
            "ProjectReference" => {
                if let Some(inc) = extract_xml_attr(attrs, "Include") {
                    if let Some(target_csproj) = normalize_joined_rel_path(&project_dir, &inc) {
                        if all_csproj_paths.contains(&target_csproj) {
                            project_references.push(target_csproj);
                        } else {
                            return fail_proj(
                                norm_csproj,
                                project_dir,
                                CsProjectStatus::UnsupportedUnbounded(format!(
                                    "missing ProjectReference target: {target_csproj}"
                                )),
                                manifest_fp,
                            );
                        }
                    } else {
                        return fail_proj(
                            norm_csproj,
                            project_dir,
                            CsProjectStatus::UnsupportedUnbounded(format!(
                                "unsupported ProjectReference Include=\"{inc}\""
                            )),
                            manifest_fp,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    if !saw_sdk_project {
        return fail_proj(
            norm_csproj,
            project_dir,
            CsProjectStatus::UnsupportedUnbounded("non-SDK-style .csproj unsupported".to_string()),
            manifest_fp,
        );
    }

    // Narrow ordered subset guard (CS-B-C01):
    // Mode 1 (enable_default_compile_items == true): only literal Remove allowed (no Include).
    // Mode 2 (enable_default_compile_items == false): only literal Include allowed (no Remove).
    if (enable_default_compile_items && !compile_includes.is_empty())
        || (!enable_default_compile_items && !compile_removes.is_empty())
    {
        return fail_proj(
            norm_csproj,
            project_dir,
            CsProjectStatus::UnsupportedUnbounded(
                "mixed Compile Include and Remove/DefaultCompileItems unsupported".to_string(),
            ),
            manifest_fp,
        );
    }

    CsProjectInfo {
        csproj_path: norm_csproj,
        project_dir,
        status: CsProjectStatus::Valid,
        enable_default_compile_items,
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
        } else if norm.len() > 7 && norm[norm.len() - 7..].eq_ignore_ascii_case(".csproj") {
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
    fqn_with_arity: String,
    part_entries: Vec<CsDeclIndexEntry>,
    compatible: bool,
    is_multipart: bool,
    has_unresolved_base: bool,
    has_incomplete_members: bool,
    resolved_base_keys: Vec<String>,
    colliding_member_sigs: BTreeMap<String, Vec<String>>,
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

fn enclosing_namespace_at_byte(aux: &CsIrAuxExtraction, byte_pos: usize) -> Option<String> {
    let mut best: Option<&CsIrNamespaceBlock> = None;
    for nb in &aux.namespace_blocks {
        if byte_pos >= nb.start_byte && byte_pos <= nb.end_byte {
            let span = nb.end_byte - nb.start_byte;
            if best.is_none_or(|b| span < (b.end_byte - b.start_byte)) {
                best = Some(nb);
            }
        }
    }
    best.map(|b| b.fqn.clone())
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
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    logical_types: &BTreeMap<String, CsLogicalType>,
) -> TypeLookupResult {
    if aux.incomplete_using_context && !is_global {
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

    let mut candidate_fqns: Vec<String> = Vec::new();
    if is_global {
        candidate_fqns.push(with_arity(&full_rel));
    } else {
        // 1. Local & file using aliases
        for u in &aux.usings {
            if !u.is_global && byte_pos >= u.scope_start_byte && byte_pos <= u.scope_end_byte {
                if let Some(alias) = &u.alias {
                    if qualifier.is_none() && alias == raw_name {
                        candidate_fqns.push(with_arity(&u.raw_target));
                    } else if qualifier == Some(alias.as_str()) {
                        candidate_fqns.push(with_arity(&format!("{}.{raw_name}", u.raw_target)));
                    }
                }
            }
        }
        // 2. Own-project global using aliases (NEVER across ProjectReference per CS-B-C02)
        if let Some(caller_proj) = topo.file_to_project.get(file) {
            if let Some(g_usings) = project_global_usings.get(caller_proj) {
                for u in g_usings {
                    if let Some(alias) = &u.alias {
                        if qualifier.is_none() && alias == raw_name {
                            candidate_fqns.push(with_arity(&u.raw_target));
                        } else if qualifier == Some(alias.as_str()) {
                            candidate_fqns.push(with_arity(&format!("{}.{raw_name}", u.raw_target)));
                        }
                    }
                }
            }
        }
        // 3. Enclosing namespace chain
        if let Some(ns) = enclosing_namespace_at_byte(aux, byte_pos) {
            let parts: Vec<&str> = ns.split('.').collect();
            for len in (1..=parts.len()).rev() {
                candidate_fqns.push(with_arity(&format!("{}.{full_rel}", parts[..len].join("."))));
            }
        }
        // 4. Direct FQN
        candidate_fqns.push(with_arity(&full_rel));
        // 5. File-scoped using directives
        for u in &aux.usings {
            if !u.is_global
                && u.alias.is_none()
                && !u.is_static
                && byte_pos >= u.scope_start_byte
                && byte_pos <= u.scope_end_byte
            {
                candidate_fqns.push(with_arity(&format!("{}.{full_rel}", u.raw_target)));
            }
        }
        // 6. Own-project global using directives (NEVER across ProjectReference per CS-B-C02)
        if let Some(caller_proj) = topo.file_to_project.get(file) {
            if let Some(g_usings) = project_global_usings.get(caller_proj) {
                for u in g_usings {
                    if u.alias.is_none() && !u.is_static {
                        candidate_fqns.push(with_arity(&format!("{}.{full_rel}", u.raw_target)));
                    }
                }
            }
        }
    }

    // Build ordered scopes visible to this file:
    // FileLocal(file) -> Project(own) + Project(direct refs) OR OrphanFile(file)
    let mut matched_keys: BTreeSet<String> = BTreeSet::new();
    for fqn_arity in &candidate_fqns {
        // Check file-local first (same file only)
        let fl_key = format!("{}::{fqn_arity}", CsTypeScope::FileLocal(file.to_string()).key_prefix());
        if logical_types.contains_key(&fl_key) {
            matched_keys.insert(fl_key);
        }
        if visible_projs.is_empty() {
            // Orphan or blocked file: same-file lookup ONLY (D-CS-1)
            let orph_key = format!(
                "{}::{fqn_arity}",
                CsTypeScope::OrphanFile(file.to_string()).key_prefix()
            );
            if logical_types.contains_key(&orph_key) {
                matched_keys.insert(orph_key);
            }
        } else {
            for (proj, same_proj) in &visible_projs {
                let pkey = format!("{}::{fqn_arity}", CsTypeScope::Project(proj.clone()).key_prefix());
                if let Some(lt) = logical_types.get(&pkey) {
                    let any_acc = lt.part_entries.iter().any(|e| {
                        let sym = &extractions[&e.file].0.symbols[e.symbol_idx];
                        is_accessible_across_projects(sym.modifiers.visibility, *same_proj)
                    });
                    if any_acc {
                        matched_keys.insert(pkey);
                    }
                }
            }
        }
        if !matched_keys.is_empty() {
            break;
        }
    }

    if matched_keys.len() == 1 {
        TypeLookupResult::Unique(matched_keys.into_iter().next().unwrap())
    } else if matched_keys.len() > 1 {
        TypeLookupResult::Ambiguous(matched_keys.into_iter().collect())
    } else {
        TypeLookupResult::NotFound
    }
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

fn build_logical_types(
    extractions: &BTreeMap<String, (CSharpFileExtraction, CsIrAuxExtraction)>,
    topo: &CsProjectTopology,
    project_global_usings: &BTreeMap<String, Vec<CsIrUsingEntry>>,
    incomplete_type_projects: &BTreeSet<String>,
) -> BTreeMap<String, CsLogicalType> {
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
    for (full_key, (scope, fqn_arity, entries)) in &grouped {
        let first_sym = &extractions[&entries[0].file].0.symbols[entries[0].symbol_idx];
        let first_tm = first_sym.type_meta.as_ref().unwrap();
        let kind = first_tm.type_kind;

        let compatible = if entries.len() == 1 {
            !first_sym.has_parse_error
                && matches!(
                    first_tm.decl_conflict,
                    CsTypeDeclConflict::Unique | CsTypeDeclConflict::SameFileCompatiblePartial
                )
        } else if matches!(scope, CsTypeScope::FileLocal(_) | CsTypeScope::OrphanFile(_)) {
            // File-local types never merge across files; orphan files never merge across files.
            entries.iter().all(|e| e.file == entries[0].file)
                && entries.iter().all(|e| {
                    let s = &extractions[&e.file].0.symbols[e.symbol_idx];
                    let tm = s.type_meta.as_ref().unwrap();
                    !s.has_parse_error
                        && tm.is_partial
                        && matches!(
                            tm.decl_conflict,
                            CsTypeDeclConflict::Unique | CsTypeDeclConflict::SameFileCompatiblePartial
                        )
                })
        } else {
            let first_static = first_sym.modifiers.is_static;
            let first_abstract = first_sym.modifiers.is_abstract;
            let first_sealed = first_sym.modifiers.is_sealed;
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
                if s.has_parse_error
                    || !tm.is_partial
                    || tm.is_file_local
                    || tm.type_kind != kind
                    || s.modifiers.is_static != first_static
                    || s.modifiers.is_abstract != first_abstract
                    || s.modifiers.is_sealed != first_sealed
                    || s.type_params.len() != first_sym.type_params.len()
                    || !matches!(
                        tm.decl_conflict,
                        CsTypeDeclConflict::Unique | CsTypeDeclConflict::SameFileCompatiblePartial
                    )
                {
                    ok = false;
                    break;
                }
                if s.modifiers.has_explicit_visibility {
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

        // Re-adjudicate cross-file member conflicts across all parts (CS-B-C04).
        let mut sig_keys_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut has_incomplete_members = false;
        for e in entries {
            let ext = &extractions[&e.file].0;
            let tsym = &ext.symbols[e.symbol_idx];
            if let Some(tm) = &tsym.type_meta {
                if tm.has_conditional_members || tm.has_unsupported_members {
                    has_incomplete_members = true;
                }
            }
            for sym in &ext.symbols {
                if sym.owner_type_symbol_idx == Some(e.symbol_idx)
                    || sym.container.as_deref() == Some(tsym.qualified_name.as_str())
                {
                    if let Some(cm) = &sym.callable {
                        let sig_key = format!(
                            "{}:{}:{}",
                            sym.name, cm.method_generic_arity, cm.normalized_full_sig
                        );
                        sig_keys_map
                            .entry(sig_key)
                            .or_default()
                            .push(sym_canonical_key(sym));
                    }
                }
            }
        }
        let colliding_member_sigs: BTreeMap<String, Vec<String>> = sig_keys_map
            .into_iter()
            .filter(|(_, cks)| cks.len() > 1)
            .map(|(k, mut cks)| {
                cks.sort();
                cks.dedup();
                (k, cks)
            })
            .collect();

        logical_types.insert(
            full_key.clone(),
            CsLogicalType {
                scope: scope.clone(),
                fqn_with_arity: fqn_arity.clone(),
                part_entries: entries.clone(),
                compatible,
                is_multipart: entries.len() > 1,
                has_unresolved_base: false,
                has_incomplete_members,
                resolved_base_keys: Vec::new(),
                colliding_member_sigs,
            },
        );
    }

    // Second pass: resolve each logical type's base types in each part's own lexical/project context
    let keys: Vec<String> = logical_types.keys().cloned().collect();
    for lkey in keys {
        let entries = logical_types[&lkey].part_entries.clone();
        let mut resolved_bases: BTreeSet<String> = BTreeSet::new();
        let mut base_classes_seen: BTreeSet<String> = BTreeSet::new();
        let mut base_conflict = false;
        let mut has_unresolved_base = false;

        for e in &entries {
            let (ext, aux) = &extractions[&e.file];
            let tsym = &ext.symbols[e.symbol_idx];
            let tck = sym_canonical_key(tsym);
            for h in &ext.heritage {
                if h.owner_canonical_key == tck {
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
                                    base_classes_seen.insert(bkey.clone());
                                }
                            }
                            resolved_bases.insert(bkey);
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
        if base_classes_seen.len() > 1 || (entries.len() > 1 && has_unresolved_base) {
            base_conflict = true;
        }
        if let Some(lt) = logical_types.get_mut(&lkey) {
            if base_conflict {
                lt.compatible = false;
            }
            lt.has_unresolved_base = has_unresolved_base;
            lt.resolved_base_keys = resolved_bases.into_iter().collect();
        }
    }

    logical_types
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

fn norm_predef_type(raw: &str) -> String {
    let s = raw.trim().trim_start_matches("global::");
    match s {
        "System.Int32" | "int" => "int".to_string(),
        "System.Int64" | "long" => "long".to_string(),
        "System.Int16" | "short" => "short".to_string(),
        "System.SByte" | "sbyte" => "sbyte".to_string(),
        "System.Byte" | "byte" => "byte".to_string(),
        "System.UInt16" | "ushort" => "ushort".to_string(),
        "System.UInt32" | "uint" => "uint".to_string(),
        "System.UInt64" | "ulong" => "ulong".to_string(),
        "System.Single" | "float" => "float".to_string(),
        "System.Double" | "double" => "double".to_string(),
        "System.Decimal" | "decimal" => "decimal".to_string(),
        "System.Boolean" | "bool" => "bool".to_string(),
        "System.Char" | "char" => "char".to_string(),
        "System.String" | "string" => "string".to_string(),
        "System.Object" | "object" => "object".to_string(),
        other => other.to_string(),
    }
}

fn eval_arg_applicability(
    param_ty: &str,
    param_mode: CsPassMode,
    arg_mode: CsPassMode,
    arg_kind: &CsIrArgKind,
    arg_ident_ty: Option<&str>,
) -> ArgMatch {
    if param_mode != arg_mode {
        return ArgMatch::NotApplicable;
    }
    let pnorm = norm_predef_type(param_ty);
    if param_mode != CsPassMode::Value {
        // By-ref requires exact type identity (no numeric widening per CS-B-C03).
        return match arg_ident_ty {
            Some(at) if norm_predef_type(at) == pnorm => ArgMatch::Exact,
            Some(_) => ArgMatch::NotApplicable,
            None => ArgMatch::PotentiallyApplicable,
        };
    }

    match arg_kind {
        CsIrArgKind::IntLit(v) => {
            let fits_i32 = *v >= i32::MIN as i128 && *v <= i32::MAX as i128;
            match pnorm.as_str() {
                "int" if fits_i32 => ArgMatch::Exact,
                "long" if !fits_i32 => ArgMatch::Exact,
                "long" | "float" | "double" | "decimal" => ArgMatch::ImplicitConversion,
                "sbyte" if *v >= i8::MIN as i128 && *v <= i8::MAX as i128 => {
                    ArgMatch::ImplicitConversion
                }
                "byte" if *v >= 0 && *v <= u8::MAX as i128 => ArgMatch::ImplicitConversion,
                "short" if *v >= i16::MIN as i128 && *v <= i16::MAX as i128 => {
                    ArgMatch::ImplicitConversion
                }
                "ushort" if *v >= 0 && *v <= u16::MAX as i128 => ArgMatch::ImplicitConversion,
                "uint" if *v >= 0 && *v <= u32::MAX as i128 => ArgMatch::ImplicitConversion,
                "ulong" if *v >= 0 => ArgMatch::ImplicitConversion,
                "object" => ArgMatch::ImplicitConversion,
                _ => ArgMatch::NotApplicable,
            }
        }
        CsIrArgKind::BoolLit => match pnorm.as_str() {
            "bool" => ArgMatch::Exact,
            "object" => ArgMatch::ImplicitConversion,
            _ => ArgMatch::NotApplicable,
        },
        CsIrArgKind::StringLit => match pnorm.as_str() {
            "string" => ArgMatch::Exact,
            "object" => ArgMatch::ImplicitConversion,
            _ => ArgMatch::NotApplicable,
        },
        CsIrArgKind::CharLit => match pnorm.as_str() {
            "char" => ArgMatch::Exact,
            "ushort" | "int" | "uint" | "long" | "ulong" | "float" | "double" | "decimal"
            | "object" => ArgMatch::ImplicitConversion,
            _ => ArgMatch::NotApplicable,
        },
        CsIrArgKind::FloatLit => match pnorm.as_str() {
            "double" => ArgMatch::Exact,
            "object" => ArgMatch::ImplicitConversion,
            _ => ArgMatch::NotApplicable,
        },
        CsIrArgKind::NullLit => {
            if matches!(
                pnorm.as_str(),
                "int" | "long" | "short" | "byte" | "sbyte" | "ushort" | "uint" | "ulong"
                    | "bool" | "char" | "float" | "double" | "decimal"
            ) {
                ArgMatch::NotApplicable
            } else {
                ArgMatch::ImplicitConversion
            }
        }
        CsIrArgKind::Ident(_) => {
            if let Some(at) = arg_ident_ty {
                let anorm = norm_predef_type(at);
                if anorm == pnorm {
                    return ArgMatch::Exact;
                }
                // Check safe numeric widening or object boxing
                let widens = matches!(
                    (anorm.as_str(), pnorm.as_str()),
                    ("sbyte", "short" | "int" | "long" | "float" | "double" | "decimal")
                        | ("byte", "short" | "ushort" | "int" | "uint" | "long" | "ulong" | "float" | "double" | "decimal")
                        | ("short", "int" | "long" | "float" | "double" | "decimal")
                        | ("ushort", "int" | "uint" | "long" | "ulong" | "float" | "double" | "decimal")
                        | ("int", "long" | "float" | "double" | "decimal")
                        | ("uint", "long" | "ulong" | "float" | "double" | "decimal")
                        | ("long", "float" | "double" | "decimal")
                        | ("ulong", "float" | "double" | "decimal")
                        | ("float", "double")
                        | (_, "object")
                );
                if widens {
                    return ArgMatch::ImplicitConversion;
                }
                // Narrowing targets could match a `const int` identifier in C# -> block unsafe base fallthrough!
                if anorm == "int" && matches!(pnorm.as_str(), "byte" | "sbyte" | "short" | "ushort" | "uint" | "ulong") {
                    return ArgMatch::PotentiallyApplicable;
                }
                let is_known_predef = |t: &str| {
                    matches!(
                        t,
                        "int" | "long" | "short" | "byte" | "sbyte" | "ushort" | "uint" | "ulong"
                            | "float" | "double" | "decimal" | "bool" | "char" | "string" | "object"
                    )
                };
                if is_known_predef(&anorm) && is_known_predef(&pnorm) {
                    ArgMatch::NotApplicable
                } else {
                    // Nominal types / interfaces / user-defined conversions could still be applicable
                    ArgMatch::PotentiallyApplicable
                }
            } else {
                // Unresolved identifier: could be a `const` narrowing or exact match -> block unsafe fallthrough!
                ArgMatch::PotentiallyApplicable
            }
        }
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

fn eval_callable_applicability(
    sym: &CsSymbol,
    method_name: &str,
    type_arg_count: usize,
    arg_modes: &[u8],
    arg_kinds: &[CsIrArgKind],
    arg_ident_types: &[Option<String>],
    has_named_arg: bool,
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
    let mut all_exact = true;
    for (idx, p) in cm.params.iter().enumerate() {
        let am = decode_pass_mode(arg_modes[idx]);
        let ak = arg_kinds.get(idx).unwrap_or(&CsIrArgKind::Unknown);
        let aty = arg_ident_types.get(idx).and_then(|o| o.as_deref());
        match eval_arg_applicability(&p.ty.normalized_source, p.pass_mode, am, ak, aty) {
            ArgMatch::NotApplicable => return CandidateApplicability::NotApplicable,
            ArgMatch::PotentiallyApplicable => return CandidateApplicability::PotentiallyApplicable,
            ArgMatch::ImplicitConversion => all_exact = false,
            ArgMatch::Exact => {}
        }
    }
    if all_exact {
        CandidateApplicability::ProvenExact
    } else {
        CandidateApplicability::ProvenImplicit
    }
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
    caller_proj: Option<&str>,
    caller_file: &str,
    caller_type_fqns: &BTreeSet<String>,
    require_static: Option<bool>,
    method_name: &str,
    type_arg_count: usize,
    arg_modes: &[u8],
    arg_kinds: &[CsIrArgKind],
    arg_ident_types: &[Option<String>],
    has_named_arg: bool,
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

    let same_proj = match &lt.scope {
        CsTypeScope::Project(p) => caller_proj == Some(p.as_str()),
        CsTypeScope::FileLocal(f) | CsTypeScope::OrphanFile(f) => caller_file == f,
    };
    let same_type = caller_type_fqns.contains(&lt.fqn_with_arity);
    let same_type_or_derived = depth > 0 || same_type;

    let mut exact_matches: Vec<(String, String, String)> = Vec::new();
    let mut implicit_matches: Vec<(String, String, String)> = Vec::new();
    let mut has_potential_blocker = false;
    let mut has_non_method_name_collision = false;

    for entry in &lt.part_entries {
        let ext = &extractions[&entry.file].0;
        let type_sym = &ext.symbols[entry.symbol_idx];
        for sym in &ext.symbols {
            let belongs = sym.owner_type_symbol_idx == Some(entry.symbol_idx)
                || sym.container.as_deref() == Some(type_sym.qualified_name.as_str());
            if !belongs {
                continue;
            }
            if sym.callable.is_none() && sym.name == method_name {
                // Non-method member with same name hides base methods in C#
                has_non_method_name_collision = true;
                continue;
            }
            if let Some(cm) = &sym.callable {
                if let Some(req_st) = require_static {
                    if sym.modifiers.is_static != req_st {
                        continue;
                    }
                }
                if !is_member_accessible(
                    sym.modifiers.visibility,
                    same_type_or_derived,
                    same_type,
                    same_proj,
                ) {
                    continue;
                }
                match eval_callable_applicability(
                    sym,
                    method_name,
                    type_arg_count,
                    arg_modes,
                    arg_kinds,
                    arg_ident_types,
                    has_named_arg,
                ) {
                    CandidateApplicability::NotApplicable => {}
                    CandidateApplicability::PotentiallyApplicable => {
                        has_potential_blocker = true;
                    }
                    CandidateApplicability::ProvenExact => {
                        let sig_key = format!(
                            "{}:{}:{}",
                            sym.name, cm.method_generic_arity, cm.normalized_full_sig
                        );
                        exact_matches.push((sym_canonical_key(sym), entry.file.clone(), sig_key));
                    }
                    CandidateApplicability::ProvenImplicit => {
                        let sig_key = format!(
                            "{}:{}:{}",
                            sym.name, cm.method_generic_arity, cm.normalized_full_sig
                        );
                        implicit_matches.push((sym_canonical_key(sym), entry.file.clone(), sig_key));
                    }
                }
            }
        }
    }

    if has_non_method_name_collision {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }

    if has_potential_blocker {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }

    if exact_matches.len() == 1 {
        let (ck, f, sig_key) = exact_matches.remove(0);
        if let Some(cands) = lt.colliding_member_sigs.get(&sig_key) {
            return MethodResolutionOutcome::Ambiguous(cands.clone());
        }
        return MethodResolutionOutcome::Resolved(ck, f);
    } else if exact_matches.len() > 1 {
        return MethodResolutionOutcome::Ambiguous(
            exact_matches.into_iter().map(|(ck, _, _)| ck).collect(),
        );
    }

    if implicit_matches.len() == 1 {
        let (ck, f, sig_key) = implicit_matches.remove(0);
        if let Some(cands) = lt.colliding_member_sigs.get(&sig_key) {
            return MethodResolutionOutcome::Ambiguous(cands.clone());
        }
        return MethodResolutionOutcome::Resolved(ck, f);
    } else if implicit_matches.len() > 1 {
        return MethodResolutionOutcome::Ambiguous(
            implicit_matches.into_iter().map(|(ck, _, _)| ck).collect(),
        );
    }

    if lt.has_unresolved_base {
        return MethodResolutionOutcome::BlockedPotentiallyApplicable;
    }

    // Walk lexically resolved base types ONLY (CS-B-C03: no workspace-wide name scan)
    let mut base_winners: Vec<(String, String)> = Vec::new();
    for bkey in &lt.resolved_base_keys {
        match resolve_method_on_logical_type(
            bkey,
            caller_proj,
            caller_file,
            caller_type_fqns,
            require_static,
            method_name,
            type_arg_count,
            arg_modes,
            arg_kinds,
            arg_ident_types,
            has_named_arg,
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

fn lookup_var_type(
    ident: &str,
    byte_pos: usize,
    aux: &CsIrAuxExtraction,
    enclosing_type_fqn: Option<&str>,
) -> Option<String> {
    // 1. Innermost local/param binding before byte_pos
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
    // 2. Member field/property on enclosing type
    if let Some(tfqn) = enclosing_type_fqn {
        for vb in &aux.var_bindings {
            if vb.is_member && vb.name == ident && vb.owner_type_fqn.as_deref() == Some(tfqn) {
                return Some(vb.raw_type.clone());
            }
        }
    }
    None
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

fn fp_to_opt_string(fp: Option<&jev_symbol::Fingerprint>) -> Option<String> {
    fp.map(|f| match f {
        jev_symbol::Fingerprint::AstV2 { blake3_128, .. } => hex::encode(blake3_128),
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
        // Collect project-scoped global usings ONLY for their own admitted project (CS-B-C02).
        let mut project_global_usings: BTreeMap<String, Vec<CsIrUsingEntry>> = BTreeMap::new();
        let mut incomplete_type_projects: BTreeSet<String> = BTreeSet::new();
        let mut workspace_incomplete_types = false;
        for (f, (_, aux)) in &self.extractions {
            if aux.has_conditional_or_malformed_types {
                workspace_incomplete_types = true;
                if let Some(proj) = self.topology.file_to_project.get(f) {
                    incomplete_type_projects.insert(proj.clone());
                }
            }
            if let Some(proj) = self.topology.file_to_project.get(f) {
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
            &self.extractions,
            &self.topology,
            &project_global_usings,
            &incomplete_type_projects,
        );

        for file in target_files {
            let Some((ext, aux)) = self.extractions.get(file) else {
                continue;
            };
            let source_bytes = self.sources.get(file).cloned().unwrap_or_default();
            let content_blake3 = blake3::hash(&source_bytes).to_hex().to_string();
            let caller_proj = self.topology.file_to_project.get(file).map(|s| s.as_str());
            let block_reason = self.topology.file_block_reason.get(file).cloned();

            let mut nodes = BTreeMap::new();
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
                    &self.topology.topology_fp,
                ),
                docstring: None,
            };
            nodes.insert(file_mod_key.clone(), mod_node);

            let mut caller_type_fqns = BTreeSet::new();
            for sym in &ext.symbols {
                if let Some(tm) = &sym.type_meta {
                    caller_type_fqns.insert(tm.logical_fqn_with_arity.clone());
                }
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

            let file_res_fp = framed_blake3_128_pair(
                &aux.csb_file_resolution_fp,
                &self.topology.topology_fp,
            );

            // Heritage edges (D-CS-B4 Option 2A: multipart logical types NEVER receive physical edges)
            for h in &ext.heritage {
                if let Some(owner_sym) = ext
                    .symbols
                    .iter()
                    .find(|s| sym_canonical_key(s) == h.owner_canonical_key)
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
                        &self.topology,
                        &project_global_usings,
                        &incomplete_type_projects,
                        &self.extractions,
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
                                                &self.extractions[&e.file].0.symbols[e.symbol_idx],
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
                                        &self.extractions[&entry.file].0.symbols[entry.symbol_idx];
                                    if entry.file != *file {
                                        forward_file_deps.insert(entry.file.clone());
                                    }
                                    edges.push(IrEdge::new(
                                        h.owner_canonical_key.clone(),
                                        sym_canonical_key(target_sym),
                                        RelationKind::Inherits,
                                        EdgeProvenanceKind::ExplicitClassBase,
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
                    &self.topology,
                    &project_global_usings,
                    &incomplete_type_projects,
                    &self.extractions,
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
                                            &self.extractions[&e.file].0.symbols[e.symbol_idx],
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
                                    &self.extractions[&entry.file].0.symbols[entry.symbol_idx];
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

            // Call events (CS-B-C03)
            for call in &aux.calls {
                if call.isolated {
                    continue;
                }
                let src_key = call
                    .enclosing_symbol
                    .clone()
                    .unwrap_or_else(|| file_mod_key.clone());

                if call.is_object_creation {
                    // D-CS-3: Never synthesize implicit constructors or emit Calls to type nodes.
                    // Only emit Calls if an explicit matching constructor declaration exists!
                    let (qual, name, arity, is_global) = extract_name_and_arity(&call.raw_target);
                    if let TypeLookupResult::Unique(lkey) = resolve_type_name(
                        file,
                        call.byte_offset,
                        &name,
                        qual.as_deref(),
                        arity,
                        is_global,
                        aux,
                        &self.topology,
                        &project_global_usings,
                        &incomplete_type_projects,
                        &self.extractions,
                        &logical_types,
                    ) {
                        if let Some(lt) = logical_types.get(&lkey) {
                            if lt.compatible && !lt.is_multipart {
                                let enc_tfqn = enclosing_type_fqn_at_byte(ext, call.byte_offset);
                                let arg_ident_types: Vec<Option<String>> = call
                                    .arg_kinds
                                    .iter()
                                    .map(|ak| match ak {
                                        CsIrArgKind::Ident(id) => lookup_var_type(
                                            id,
                                            call.byte_offset,
                                            aux,
                                            enc_tfqn.as_deref(),
                                        ),
                                        _ => None,
                                    })
                                    .collect();
                                // Check explicit constructor only (sym.kind == "constructor")
                                let entry = &lt.part_entries[0];
                                let targ_ext = &self.extractions[&entry.file].0;
                                let tsym = &targ_ext.symbols[entry.symbol_idx];
                                let mut exact_ctors = Vec::new();
                                let mut impl_ctors = Vec::new();
                                for sym in &targ_ext.symbols {
                                    if sym.kind == "constructor"
                                        && (sym.owner_type_symbol_idx == Some(entry.symbol_idx)
                                            || sym.container.as_deref()
                                                == Some(tsym.qualified_name.as_str()))
                                    {
                                        match eval_callable_applicability(
                                            sym,
                                            &sym.name,
                                            0,
                                            &call.arg_modes,
                                            &call.arg_kinds,
                                            &arg_ident_types,
                                            call.has_named_arg,
                                        ) {
                                            CandidateApplicability::ProvenExact => {
                                                exact_ctors.push((sym_canonical_key(sym), entry.file.clone()));
                                            }
                                            CandidateApplicability::ProvenImplicit => {
                                                impl_ctors.push((sym_canonical_key(sym), entry.file.clone()));
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                let winner = if exact_ctors.len() == 1 {
                                    Some(exact_ctors.remove(0))
                                } else if exact_ctors.is_empty() && impl_ctors.len() == 1 {
                                    Some(impl_ctors.remove(0))
                                } else {
                                    None
                                };
                                if let Some((dst_key, dst_file)) = winner {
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
                            }
                        }
                    }
                    continue;
                }

                if matches!(call.receiver, CsIrReceiverKind::Unqualified)
                    && is_shadowed_by_barrier(aux, &call.method_name, call.byte_offset)
                {
                    continue;
                }

                let enc_tfqn = enclosing_type_fqn_at_byte(ext, call.byte_offset);
                let arg_ident_types: Vec<Option<String>> = call
                    .arg_kinds
                    .iter()
                    .map(|ak| match ak {
                        CsIrArgKind::Ident(id) => {
                            lookup_var_type(id, call.byte_offset, aux, enc_tfqn.as_deref())
                        }
                        _ => None,
                    })
                    .collect();

                let mut outcome = MethodResolutionOutcome::NotFound;

                if aux.incomplete_using_context {
                    outcome = MethodResolutionOutcome::BlockedPotentiallyApplicable;
                } else {
                    match &call.receiver {
                        CsIrReceiverKind::Unqualified | CsIrReceiverKind::This => {
                            if let Some(tfqn) = &enc_tfqn {
                                let scope = if let Some(p) = caller_proj {
                                    CsTypeScope::Project(p.to_string())
                                } else {
                                    CsTypeScope::OrphanFile(file.clone())
                                };
                                let arity_fqn = ext
                                    .symbols
                                    .iter()
                                    .find(|s| s.qualified_name == *tfqn && s.type_meta.is_some())
                                    .and_then(|s| s.type_meta.as_ref())
                                    .map(|m| m.logical_fqn_with_arity.clone())
                                    .unwrap_or_else(|| tfqn.clone());
                                let lkey = format!("{}::{arity_fqn}", scope.key_prefix());
                                let req_static =
                                    if matches!(call.receiver, CsIrReceiverKind::This) {
                                        Some(false)
                                    } else {
                                        None
                                    };
                                outcome = resolve_method_on_logical_type(
                                    &lkey,
                                    caller_proj,
                                    file,
                                    &caller_type_fqns,
                                    req_static,
                                    &call.method_name,
                                    call.type_arg_count,
                                    &call.arg_modes,
                                    &call.arg_kinds,
                                    &arg_ident_types,
                                    call.has_named_arg,
                                    &self.extractions,
                                    &logical_types,
                                    0,
                                );
                            }
                        }
                        CsIrReceiverKind::Base => {
                            if let Some(tfqn) = &enc_tfqn {
                                let scope = if let Some(p) = caller_proj {
                                    CsTypeScope::Project(p.to_string())
                                } else {
                                    CsTypeScope::OrphanFile(file.clone())
                                };
                                let arity_fqn = ext
                                    .symbols
                                    .iter()
                                    .find(|s| s.qualified_name == *tfqn && s.type_meta.is_some())
                                    .and_then(|s| s.type_meta.as_ref())
                                    .map(|m| m.logical_fqn_with_arity.clone())
                                    .unwrap_or_else(|| tfqn.clone());
                                let lkey = format!("{}::{arity_fqn}", scope.key_prefix());
                                if let Some(lt) = logical_types.get(&lkey) {
                                    for bkey in &lt.resolved_base_keys {
                                        outcome = resolve_method_on_logical_type(
                                            bkey,
                                            caller_proj,
                                            file,
                                            &caller_type_fqns,
                                            Some(false),
                                            &call.method_name,
                                            call.type_arg_count,
                                            &call.arg_modes,
                                            &call.arg_kinds,
                                            &arg_ident_types,
                                            call.has_named_arg,
                                            &self.extractions,
                                            &logical_types,
                                            1,
                                        );
                                        if !matches!(outcome, MethodResolutionOutcome::NotFound) {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        CsIrReceiverKind::ObjectCreation(type_raw) => {
                            let (qual, name, arity, is_global) = extract_name_and_arity(type_raw);
                            if let TypeLookupResult::Unique(lkey) = resolve_type_name(
                                file,
                                call.byte_offset,
                                &name,
                                qual.as_deref(),
                                arity,
                                is_global,
                                aux,
                                &self.topology,
                                &project_global_usings,
                                &incomplete_type_projects,
                                &self.extractions,
                                &logical_types,
                            ) {
                                outcome = resolve_method_on_logical_type(
                                    &lkey,
                                    caller_proj,
                                    file,
                                    &caller_type_fqns,
                                    Some(false),
                                    &call.method_name,
                                    call.type_arg_count,
                                    &call.arg_modes,
                                    &call.arg_kinds,
                                    &arg_ident_types,
                                    call.has_named_arg,
                                    &self.extractions,
                                    &logical_types,
                                    0,
                                );
                            }
                        }
                        CsIrReceiverKind::Ident(id) => {
                            // 1. Check local/param/field variable type first!
                            if let Some(var_ty) =
                                lookup_var_type(id, call.byte_offset, aux, enc_tfqn.as_deref())
                            {
                                let (qual, name, arity, is_global) =
                                    extract_name_and_arity(&var_ty);
                                if let TypeLookupResult::Unique(lkey) = resolve_type_name(
                                    file,
                                    call.byte_offset,
                                    &name,
                                    qual.as_deref(),
                                    arity,
                                    is_global,
                                    aux,
                                    &self.topology,
                                    &project_global_usings,
                                    &incomplete_type_projects,
                                    &self.extractions,
                                    &logical_types,
                                ) {
                                    outcome = resolve_method_on_logical_type(
                                        &lkey,
                                        caller_proj,
                                        file,
                                        &caller_type_fqns,
                                        Some(false),
                                        &call.method_name,
                                        call.type_arg_count,
                                        &call.arg_modes,
                                        &call.arg_kinds,
                                        &arg_ident_types,
                                        call.has_named_arg,
                                        &self.extractions,
                                        &logical_types,
                                        0,
                                    );
                                }
                            } else if let TypeLookupResult::Unique(lkey) = resolve_type_name(
                                file,
                                call.byte_offset,
                                id,
                                None,
                                0,
                                false,
                                aux,
                                &self.topology,
                                &project_global_usings,
                                &incomplete_type_projects,
                                &self.extractions,
                                &logical_types,
                            ) {
                                // 2. Static type call Type.Method(...)
                                outcome = resolve_method_on_logical_type(
                                    &lkey,
                                    caller_proj,
                                    file,
                                    &caller_type_fqns,
                                    Some(true),
                                    &call.method_name,
                                    call.type_arg_count,
                                    &call.arg_modes,
                                    &call.arg_kinds,
                                    &arg_ident_types,
                                    call.has_named_arg,
                                    &self.extractions,
                                    &logical_types,
                                    0,
                                );
                            }
                        }
                        CsIrReceiverKind::Chain(parts) => {
                            if parts.len() >= 2 {
                                let qual = parts[..parts.len() - 1].join(".");
                                let name = &parts[parts.len() - 1];
                                if let TypeLookupResult::Unique(lkey) = resolve_type_name(
                                    file,
                                    call.byte_offset,
                                    name,
                                    Some(&qual),
                                    0,
                                    false,
                                    aux,
                                    &self.topology,
                                    &project_global_usings,
                                    &incomplete_type_projects,
                                    &self.extractions,
                                    &logical_types,
                                ) {
                                    outcome = resolve_method_on_logical_type(
                                        &lkey,
                                        caller_proj,
                                        file,
                                        &caller_type_fqns,
                                        Some(true),
                                        &call.method_name,
                                        call.type_arg_count,
                                        &call.arg_modes,
                                        &call.arg_kinds,
                                        &arg_ident_types,
                                        call.has_named_arg,
                                        &self.extractions,
                                        &logical_types,
                                        0,
                                    );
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

            let is_complete = ext.parse_error_count == 0
                && block_reason.is_none()
                && !self.topology.workspace_has_unbounded
                && !aux.incomplete_using_context
                && !workspace_incomplete_types;

            let summary = FileIrSummary {
                rel_path: file.clone(),
                module_name: caller_proj.unwrap_or("").to_string(),
                content_blake3: content_blake3.clone(),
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
                    parse_status: if ext.parse_error_count == 0 {
                        "ok".to_string()
                    } else {
                        "partial_error".to_string()
                    },
                    symbol_resolution: "ast_v2_local".to_string(),
                    call_graph: "csharp_ast_v2_cross_file".to_string(),
                    unresolved_references: unresolved.len() as u32,
                },
            };

            self.resolved_files.insert(
                file.clone(),
                CSharpResolvedFile {
                    rel_path: file.clone(),
                    source_bytes,
                    content_blake3,
                    extract: ext.clone(),
                    aux: aux.clone(),
                    summary,
                    nodes,
                    edges,
                    unresolved,
                    forward_file_deps,
                    unresolved_waiters,
                },
            );
        }
    }

    fn rebuild_graph_ir(&mut self) {
        let mut graph = GraphIr::default();
        let mut rev = ReverseDependencyIndex::default();

        for (file, rf) in &self.resolved_files {
            graph.files.insert(file.clone(), rf.summary.clone());
            for (k, n) in &rf.nodes {
                graph.nodes.insert(k.clone(), n.clone());
            }
            for e in &rf.edges {
                graph.edges.insert(e.clone());
            }
            for u in &rf.unresolved {
                graph.unresolved_references.insert(u.clone());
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
                        || self
                            .extractions
                            .get(&nu)
                            .is_some_and(|(_, oa)| {
                                oa.usings.iter().any(|us| us.is_global)
                                    || oa.has_conditional_or_malformed_types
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
        } else {
            reresolved_files.extend(reparsed_files.iter().cloned());
            // Only propagate to dependents if provider surface actually changed (body-only edits
            // trigger 0 dependent reresolves per CS-B-C05).
            for sf in &provider_changed_files {
                for rd in self.rev_deps.transitive_dependents(sf) {
                    if staged.sources.contains_key(&rd) {
                        reresolved_files.insert(rd.clone());
                        invalidation_map
                            .entry(rd)
                            .or_default()
                            .insert(InvalidationReason::TransitiveReverseDependent);
                    }
                }
                // Also invalidate partial-type siblings in the same project
                if let Some(proj) = staged.topology.file_to_project.get(sf) {
                    for (other_f, other_proj) in &staged.topology.file_to_project {
                        if other_proj == proj && other_f != sf {
                            reresolved_files.insert(other_f.clone());
                            invalidation_map
                                .entry(other_f.clone())
                                .or_default()
                                .insert(InvalidationReason::ResolutionSurfaceChanged);
                        }
                    }
                }
            }
            for pf in &provider_changed_files {
                if let Some((ext, _)) = staged.extractions.get(pf) {
                    let p_proj = staged.topology.file_to_project.get(pf);
                    for sym in &ext.symbols {
                        let mut candidate_waiter_keys = Vec::new();
                        if let Some(proj) = p_proj {
                            candidate_waiter_keys.push(format!("cs:proj:{proj}:name:{}", sym.name));
                            candidate_waiter_keys.push(format!("cs:proj:{proj}:member:{}", sym.name));
                            // Also direct ProjectReference consumers
                            for (cproj, cinfo) in &staged.topology.projects {
                                if cinfo.project_references.contains(proj) {
                                    candidate_waiter_keys
                                        .push(format!("cs:proj:{cproj}:name:{}", sym.name));
                                    candidate_waiter_keys
                                        .push(format!("cs:proj:{cproj}:member:{}", sym.name));
                                }
                            }
                        }
                        for wkey in candidate_waiter_keys {
                            if let Some(waiters) =
                                staged.rev_deps.unresolved_module_waiters.get(&wkey)
                            {
                                for w in waiters {
                                    if staged.sources.contains_key(w) {
                                        reresolved_files.insert(w.clone());
                                        invalidation_map
                                            .entry(w.clone())
                                            .or_default()
                                            .insert(InvalidationReason::MissingModuleAppeared);
                                    }
                                }
                            }
                        }
                    }
                }
            }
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

        let report = IncrementalUpdateReport {
            parsed_file_count: reparsed_files.len() as u64,
            parse_reused_file_count: unchanged_reused_files.len() as u64,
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
            let resolved_dto = CsResolvedFileDto::from_resolved(rf);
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
            let parsed_inner = unframe_csirv_payload(
                &h.parsed_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
                &h.rel_path,
            )?;
            let resolved_inner = unframe_csirv_payload(
                &h.resolved_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
                &h.rel_path,
            )?;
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
            let extract = parsed_dto.extract.into_extraction();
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

fn unframe_csirv_payload<'a>(
    bytes: &'a [u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    rel_path: &str,
) -> Result<&'a [u8], IrCacheError> {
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
        return Err(IrCacheError::IncompatiblePartition(format!(
            "C# cache payload missing CSIRV magic for '{rel_path}'"
        )));
    }
    let ver = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if ver != CSHARP_IR_CACHE_FORMAT_VER {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "C# cache payload version {ver} != expected {CSHARP_IR_CACHE_FORMAT_VER} for '{rel_path}'"
        )));
    }
    *decoded_acc = next_acc;
    Ok(&bytes[CSHARP_IR_CACHE_HEADER_LEN..])
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsParamDto {
    name: Option<String>,
    norm_src: String,
    pass_mode: u8,
    is_params: bool,
    has_default_value: bool,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsCallableDto {
    params: Vec<CsParamDto>,
    is_params: bool,
    is_partial: bool,
    has_body: bool,
    method_generic_arity: u8,
    normalized_full_sig: String,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsTypeMetaDto {
    type_kind: u8,
    logical_fqn_with_arity: String,
    generic_arity: u8,
    is_partial: bool,
    is_file_local: bool,
    has_conditional_members: bool,
    has_unsupported_members: bool,
    decl_conflict: u8,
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
    decl_start_byte: usize,
    stmt_end_byte: usize,
    is_ord: bool,
    has_parse_error: bool,
    fp_hex: Option<String>,
    docstring: Option<String>,
    namespace_name: Option<String>,
    vis: u8,
    is_static: bool,
    is_abstract: bool,
    is_sealed: bool,
    is_override: bool,
    has_explicit_vis: bool,
    type_param_count: usize,
    type_meta: Option<CsTypeMetaDto>,
    callable: Option<CsCallableDto>,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsHeritageDto {
    owner_canonical_key: String,
    target_type: String,
    line: u32,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
struct CsFileExtractDto {
    rel_path: String,
    has_extern_alias: bool,
    parse_error_count: u32,
    body_fp: String,
    resolution_fp: String,
    symbols: Vec<CsSymbolDto>,
    heritage: Vec<CsHeritageDto>,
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

fn decode_vis(v: u8) -> CsVisibility {
    match v {
        0 => CsVisibility::Public,
        1 => CsVisibility::Internal,
        2 => CsVisibility::Protected,
        3 => CsVisibility::ProtectedInternal,
        4 => CsVisibility::PrivateProtected,
        6 => CsVisibility::File,
        _ => CsVisibility::Private,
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

fn decode_type_kind(k: u8) -> CsTypeKind {
    match k {
        1 => CsTypeKind::Struct,
        2 => CsTypeKind::Interface,
        3 => CsTypeKind::Enum,
        4 => CsTypeKind::RecordClass,
        5 => CsTypeKind::RecordStruct,
        6 => CsTypeKind::Delegate,
        _ => CsTypeKind::Class,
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

fn decode_decl_conflict(c: u8) -> CsTypeDeclConflict {
    match c {
        0 => CsTypeDeclConflict::Unique,
        1 => CsTypeDeclConflict::SameFileCompatiblePartial,
        2 => CsTypeDeclConflict::UnresolvedPartialCompatibility,
        3 => CsTypeDeclConflict::DuplicateNonPartial,
        _ => CsTypeDeclConflict::IncompatibleDeclarationConflict,
    }
}

impl CsFileExtractDto {
    fn from_extraction(ext: &CSharpFileExtraction) -> Self {
        Self {
            rel_path: ext.rel_path.clone(),
            has_extern_alias: ext.has_extern_alias,
            parse_error_count: ext.parse_error_count,
            body_fp: ext.body_fp.clone(),
            resolution_fp: ext.resolution_fp.clone(),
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
                    decl_start_byte: s.decl_start_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    is_ord: s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly,
                    has_parse_error: s.has_parse_error,
                    fp_hex: fp_to_opt_string(s.fingerprint.as_ref()),
                    docstring: s.docstring.clone(),
                    namespace_name: s.namespace_name.clone(),
                    vis: encode_vis(s.modifiers.visibility),
                    is_static: s.modifiers.is_static,
                    is_abstract: s.modifiers.is_abstract,
                    is_sealed: s.modifiers.is_sealed,
                    is_override: s.modifiers.is_override,
                    has_explicit_vis: s.modifiers.has_explicit_visibility,
                    type_param_count: s.type_params.len(),
                    type_meta: s.type_meta.as_ref().map(|tm| CsTypeMetaDto {
                        type_kind: encode_type_kind(tm.type_kind),
                        logical_fqn_with_arity: tm.logical_fqn_with_arity.clone(),
                        generic_arity: tm.generic_arity,
                        is_partial: tm.is_partial,
                        is_file_local: tm.is_file_local,
                        has_conditional_members: tm.has_conditional_members,
                        has_unsupported_members: tm.has_unsupported_members,
                        decl_conflict: encode_decl_conflict(tm.decl_conflict),
                    }),
                    callable: s.callable.as_ref().map(|cm| CsCallableDto {
                        params: cm
                            .params
                            .iter()
                            .map(|p| CsParamDto {
                                name: p.name.clone(),
                                norm_src: p.ty.normalized_source.clone(),
                                pass_mode: encode_pass_mode(p.pass_mode),
                                is_params: p.is_params,
                                has_default_value: p.has_default_value,
                            })
                            .collect(),
                        is_params: cm.is_params,
                        is_partial: cm.is_partial,
                        has_body: cm.has_body,
                        method_generic_arity: cm.method_generic_arity,
                        normalized_full_sig: cm.normalized_full_sig.clone(),
                    }),
                })
                .collect(),
            heritage: ext
                .heritage
                .iter()
                .map(|h| CsHeritageDto {
                    owner_canonical_key: h.owner_canonical_key.clone(),
                    target_type: h.target_type.clone(),
                    line: h.line,
                })
                .collect(),
        }
    }

    fn into_extraction(self) -> CSharpFileExtraction {
        use crate::csharp_lang::{
            CSharpParseStatus, CsCallableMeta, CsHeritageSpec, CsModifiers, CsParamSpec,
            CsTypeCollisionShape, CsTypeIdentityConfidence, CsTypeMeta, CsTypeParamSpec, CsTypeSpec,
        };
        let symbols = self
            .symbols
            .into_iter()
            .map(|s| {
                let key = jev_symbol::SymbolKey::from_canonical_string(&s.canonical_key).unwrap_or(
                    jev_symbol::SymbolKey {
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
                        Some(jev_symbol::Fingerprint::AstV2 {
                            lang: "csharp".to_string(),
                            normalizer_ver: crate::ast_v2::AST_V2_NORMALIZER_VER,
                            grammar_epoch: crate::ast_v2::CSHARP_GRAMMAR_EPOCH,
                            blake3_128: fp_bytes,
                        })
                    } else {
                        None
                    }
                });
                let type_params = (0..s.type_param_count)
                    .map(|i| CsTypeParamSpec {
                        name: format!("T{i}"),
                        variance: None,
                        constraints: Vec::new(),
                    })
                    .collect();
                CsSymbol {
                    key,
                    owner_type_symbol_idx: s.owner_type_symbol_idx,
                    name: s.name,
                    container: s.container,
                    qualified_name: s.qualified_name,
                    kind: s.kind,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    header_start_byte: s.decl_start_byte,
                    decl_start_byte: s.decl_start_byte,
                    decl_end_byte: s.stmt_end_byte,
                    stmt_end_byte: s.stmt_end_byte,
                    name_start_byte: s.decl_start_byte,
                    name_end_byte: s.decl_start_byte,
                    identity_stability: if s.is_ord {
                        IrIdentityStability::SnapshotOrdinalOnly
                    } else {
                        IrIdentityStability::DurableCanonical
                    },
                    has_parse_error: s.has_parse_error,
                    fingerprint: fp,
                    docstring: s.docstring,
                    namespace_name: s.namespace_name,
                    explicit_interface: None,
                    explicit_interface_spec: None,
                    modifiers: CsModifiers {
                        visibility: decode_vis(s.vis),
                        is_static: s.is_static,
                        is_partial: s.type_meta.as_ref().is_some_and(|t| t.is_partial),
                        is_abstract: s.is_abstract,
                        is_sealed: s.is_sealed,
                        is_override: s.is_override,
                        is_file_local: s.type_meta.as_ref().is_some_and(|t| t.is_file_local),
                        has_explicit_visibility: s.has_explicit_vis,
                        ..Default::default()
                    },
                    type_params,
                    type_meta: s.type_meta.map(|tm| CsTypeMeta {
                        type_kind: decode_type_kind(tm.type_kind),
                        namespace_name: None,
                        type_path_with_arity: tm.logical_fqn_with_arity.clone(),
                        logical_fqn_with_arity: tm.logical_fqn_with_arity,
                        generic_arity: tm.generic_arity,
                        is_partial: tm.is_partial,
                        is_file_local: tm.is_file_local,
                        has_primary_constructor: false,
                        primary_constructor_params: Vec::new(),
                        has_conditional_members: tm.has_conditional_members,
                        has_unsupported_members: tm.has_unsupported_members,
                        decl_conflict: decode_decl_conflict(tm.decl_conflict),
                    }),
                    callable: s.callable.map(|cm| CsCallableMeta {
                        params: cm
                            .params
                            .into_iter()
                            .map(|p| CsParamSpec {
                                name: p.name,
                                ty: CsTypeSpec {
                                    normalized_source: p.norm_src.clone(),
                                    semantic_collision_norm: p.norm_src.clone(),
                                    raw_spelling: p.norm_src.clone(),
                                    is_predefined_value_type: false,
                                    is_predefined_ref_type: false,
                                    contains_dynamic: false,
                                    contains_nullable_annotation: false,
                                    identity_confidence: CsTypeIdentityConfidence::Proven,
                                    collision_shape: CsTypeCollisionShape::Raw(p.norm_src),
                                },
                                pass_mode: decode_pass_mode(p.pass_mode),
                                is_params: p.is_params,
                                is_this_extension: false,
                                is_scoped: false,
                                has_default_value: p.has_default_value,
                            })
                            .collect(),
                        is_params: cm.is_params,
                        is_extension_method: false,
                        is_static_constructor: false,
                        is_partial: cm.is_partial,
                        has_body: cm.has_body,
                        method_generic_arity: cm.method_generic_arity,
                        explicit_interface: None,
                        explicit_interface_spec: None,
                        return_type: None,
                        normalized_full_sig: cm.normalized_full_sig,
                    }),
                    member_type: None,
                    semantic_collision_detected: false,
                }
            })
            .collect();
        let heritage = self
            .heritage
            .into_iter()
            .enumerate()
            .map(|(i, h)| CsHeritageSpec {
                owner_symbol_idx: 0,
                owner_canonical_key: h.owner_canonical_key,
                owner_qualified_name: String::new(),
                owner_logical_fqn: String::new(),
                target_type: h.target_type,
                base_list_index: i,
                is_primary_ctor_base: false,
                line: h.line,
            })
            .collect();
        CSharpFileExtraction {
            rel_path: self.rel_path,
            usings: Vec::new(),
            has_extern_alias: self.has_extern_alias,
            has_top_level_statements: false,
            has_conditional_compilation: false,
            conditional_region_lines: Vec::new(),
            symbols,
            heritage,
            scope_barriers: Vec::new(),
            parse_status: if self.parse_error_count == 0 {
                CSharpParseStatus::Ok
            } else {
                CSharpParseStatus::PartialError
            },
            parse_error_count: self.parse_error_count,
            body_fp: self.body_fp,
            resolution_fp: self.resolution_fp,
        }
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

fn encode_cs_prov(kind: EdgeProvenanceKind) -> u8 {
    match kind {
        EdgeProvenanceKind::ExplicitClassBase => 0,
        EdgeProvenanceKind::TypeAnnotationReference => 1,
        EdgeProvenanceKind::ImportedDirectCall => 2,
        _ => 3,
    }
}

fn decode_cs_prov(v: u8) -> EdgeProvenanceKind {
    match v {
        0 => EdgeProvenanceKind::ExplicitClassBase,
        1 => EdgeProvenanceKind::TypeAnnotationReference,
        2 => EdgeProvenanceKind::ImportedDirectCall,
        _ => EdgeProvenanceKind::LexicalDirectCall,
    }
}

impl CsResolvedFileDto {
    fn from_resolved(rf: &CSharpResolvedFile) -> Self {
        Self {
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
            edges: rf
                .edges
                .iter()
                .map(|e| {
                    (
                        e.src.clone(),
                        e.dst.clone(),
                        e.relation as u8,
                        encode_cs_prov(e.provenance.kind),
                        e.provenance.site_file.clone(),
                        e.provenance.site_line,
                        e.provenance.evidence.clone(),
                    )
                })
                .collect(),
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
        }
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
        let edges = self
            .edges
            .into_iter()
            .map(|(src, dst, rel, pk, sfile, sline, ev)| {
                let relation = match rel {
                    0 => RelationKind::Calls,
                    1 => RelationKind::ImportsFrom,
                    2 => RelationKind::Inherits,
                    3 => RelationKind::References,
                    4 => RelationKind::IndirectCall,
                    _ => RelationKind::RationaleFor,
                };
                IrEdge::new(src, dst, relation, decode_cs_prov(pk), sfile, sline, ev)
            })
            .collect();
        let unresolved = self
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
                    parse_status: self.cap_parse_status,
                    symbol_resolution: "ast_v2_local".to_string(),
                    call_graph: "csharp_ast_v2_cross_file".to_string(),
                    unresolved_references: self.cap_unresolved,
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
}
