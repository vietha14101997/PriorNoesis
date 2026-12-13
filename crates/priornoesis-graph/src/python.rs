use crate::partition_driver::{add_work, RustBatchScratch};
use crate::resource::ResourceBudgetError;
use crate::ast_v2::{
    ast_v2_metadata_compatible, compute_python_ast_v2, extract_python_docstring_literal_node,
    hash_canonical_ast_tokens, has_parse_error_in_subtree_or_scope, AST_V2_NORMALIZER_VER,
    PYTHON_GRAMMAR_EPOCH,
};
use crate::FileCapability;
use blake3::Hasher;
use priornoesis_symbol::{
    AnchorState, Fingerprint, ResolveError, ResolvedSymbol, SymbolKey, SymbolResolver,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tree_sitter::{Node, Parser, Tree};

static PYTHON_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static PYTHON_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonParseStats {
    pub parser_inits: u64,
    pub parse_calls: u64,
}

pub fn reset_python_parse_stats() {
    PYTHON_PARSER_INITS.store(0, Ordering::SeqCst);
    PYTHON_PARSE_CALLS.store(0, Ordering::SeqCst);
}

pub fn python_parse_stats() -> PythonParseStats {
    PythonParseStats {
        parser_inits: PYTHON_PARSER_INITS.load(Ordering::SeqCst),
        parse_calls: PYTHON_PARSE_CALLS.load(Ordering::SeqCst),
    }
}

pub fn new_python_parser() -> Parser {
    PYTHON_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
    let mut parser = Parser::new();
    let lang = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&lang)
        .expect("tree-sitter-python ABI must load");
    parser
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl ParseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonImport {
    pub module: Option<String>,
    pub names: Vec<(String, Option<String>)>,
    pub relative_level: usize,
    pub line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Module,
    Class,
    Function,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingKind {
    Parameter,
    LocalVar,
    AnnotatedVar,
    Import,
    Function,
    Class,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonParamKind {
    PositionalOnly,
    PositionalOrKeyword,
    VarPositional,
    KeywordOnly,
    VarKeyword,
}

impl PythonParamKind {
    fn tag(self) -> u8 {
        match self {
            Self::PositionalOnly => b'P',
            Self::PositionalOrKeyword => b'N',
            Self::VarPositional => b'V',
            Self::KeywordOnly => b'K',
            Self::VarKeyword => b'W',
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonParam {
    pub name: String,
    pub kind: PythonParamKind,
    pub annotation: Option<String>,
    pub has_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_canonical_hash: Option<String>,
}

/// Completeness of `resolution_fp` for reverse-dependency invalidation.
///
/// Phase 2A.1 emits `ConservativeApproximate` for every symbol. Phase 2A.3's incremental
/// graph builder MUST enforce conservative reverse-dependency invalidation whenever this
/// marker is `ConservativeApproximate` (never skip invalidation solely on `resolution_fp`
/// equality without proving safety).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionMetadataCompleteness {
    ConservativeApproximate,
    Complete,
}

/// Whether a symbol's canonical `SymbolKey` is durable across revisions or relies on a
/// snapshot-local ordinal discriminator (`_<idx>`) that MUST NOT be used as durable identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStability {
    DurableCanonical,
    SnapshotOrdinalOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBinding {
    pub name: String,
    pub kind: BindingKind,
    pub type_hint: Option<String>,
    pub inferred_call: Option<String>,
    pub defined_line: u32,
    pub defined_byte: usize,
    pub is_conditional: bool,
    pub is_overload: bool,
    pub symbol_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonScope {
    pub id: usize,
    pub parent: Option<usize>,
    pub kind: ScopeKind,
    pub name: String,
    pub start_line: u32,
    pub end_line: u32,
    pub start_byte: usize,
    pub end_byte: usize,
    pub bindings: Vec<LocalBinding>,
    pub global_names: Vec<String>,
    pub nonlocal_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnresolvedReason {
    NotFound,
    UnboundBeforeDefinition {
        scope_id: usize,
        first_binding_line: u32,
        first_binding_byte: usize,
    },
    DeclaredGlobalNotFound,
    DeclaredNonlocalNotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameResolution<'a> {
    Resolved(&'a LocalBinding),
    Ambiguous(Vec<&'a LocalBinding>),
    Unresolved(UnresolvedReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonSymbol {
    pub key: SymbolKey,
    pub qualified_name: String,
    pub name: String,
    pub kind: String,
    pub container: Option<String>,
    pub is_async: bool,
    pub decorators: Vec<String>,
    pub parameters: Vec<String>,
    pub param_specs: Vec<PythonParam>,
    pub return_annotation: Option<String>,
    pub base_classes: Vec<String>,
    pub docstring: Option<String>,
    pub start_line: u32,
    pub def_line: u32,
    pub end_line: u32,
    pub start_byte: usize,
    pub end_byte: usize,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
    pub resolution_fp: String,
    pub resolution_metadata: ResolutionMetadataCompleteness,
    pub identity_stability: IdentityStability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonFileExtraction {
    pub rel_path: String,
    pub parse_status: ParseStatus,
    pub symbols: Vec<PythonSymbol>,
    pub imports: Vec<PythonImport>,
    pub scopes: Vec<PythonScope>,
    pub capability: FileCapability,
    pub parse_error_count: u32,
}

#[derive(Debug, Clone, Copy)]
enum AvailabilityFilter {
    MaxByte(usize),
    MaxLine(u32),
    All,
}

impl AvailabilityFilter {
    fn allows(self, b: &LocalBinding) -> bool {
        match self {
            Self::MaxByte(byte) => b.defined_byte <= byte,
            Self::MaxLine(line) => b.defined_line <= line,
            Self::All => true,
        }
    }
}

fn collapse_candidates<'a>(matching: Vec<&'a LocalBinding>) -> NameResolution<'a> {
    if matching.is_empty() {
        return NameResolution::Unresolved(UnresolvedReason::NotFound);
    }
    let mut active: Vec<&'a LocalBinding> = Vec::new();
    for b in matching {
        if !b.is_conditional && !b.is_overload {
            active.clear();
            active.push(b);
        } else {
            active.push(b);
        }
    }
    if active.len() == 1 {
        NameResolution::Resolved(active[0])
    } else {
        NameResolution::Ambiguous(active)
    }
}

impl PythonFileExtraction {
    /// Static lexical scope approximation (NOT a full Python runtime LEGB/CFG interpreter).
    ///
    /// Supported:
    /// - Lexical ownership vs availability: if a `Function` or `Module` scope owns a local
    ///   binding for `name` (declared anywhere in that scope), references before the first
    ///   binding return `Unresolved(UnboundBeforeDefinition)` and NEVER fall back to outer/global.
    /// - `global` and `nonlocal` declarations.
    /// - Enclosing `ScopeKind::Class` body skipping for nested functions/methods.
    /// - Conditional (`if`/`elif`/`else`/`try`/`match`/loops) and `@overload` ambiguity reporting.
    /// - Exact byte-offset ordering (`ref_byte`) for same-line multi-statement disambiguation.
    ///
    /// Unsupported (explicitly out of scope for 2A.1):
    /// - Comprehension scopes, walrus (`:=`), `del`, dynamic `exec`/`globals()`, full CFG dominance.
    pub fn resolve_local_name_at_byte(
        &self,
        scope_id: usize,
        name: &str,
        ref_byte: usize,
    ) -> NameResolution<'_> {
        self.resolve_local_name_impl(scope_id, name, AvailabilityFilter::MaxByte(ref_byte))
    }

    /// Line-based convenience wrapper around `resolve_local_name_at_byte`.
    /// Prefer `resolve_local_name_at_byte` when multiple statements share one line.
    pub fn resolve_local_name_at(
        &self,
        scope_id: usize,
        name: &str,
        ref_line: u32,
    ) -> NameResolution<'_> {
        self.resolve_local_name_impl(scope_id, name, AvailabilityFilter::MaxLine(ref_line))
    }

    fn resolve_in_module(&self, name: &str, filter: AvailabilityFilter) -> Option<NameResolution<'_>> {
        let mod_scope = self.scopes.first()?;
        let all_for_name: Vec<&LocalBinding> =
            mod_scope.bindings.iter().filter(|b| b.name == name).collect();
        if all_for_name.is_empty() {
            return None;
        }
        let avail: Vec<&LocalBinding> = all_for_name
            .iter()
            .copied()
            .filter(|b| filter.allows(b))
            .collect();
        if avail.is_empty() {
            let first = all_for_name[0];
            return Some(NameResolution::Unresolved(
                UnresolvedReason::UnboundBeforeDefinition {
                    scope_id: mod_scope.id,
                    first_binding_line: first.defined_line,
                    first_binding_byte: first.defined_byte,
                },
            ));
        }
        Some(collapse_candidates(avail))
    }

    fn resolve_local_name_impl(
        &self,
        scope_id: usize,
        name: &str,
        filter: AvailabilityFilter,
    ) -> NameResolution<'_> {
        let Some(start) = self.scopes.get(scope_id) else {
            return NameResolution::Unresolved(UnresolvedReason::NotFound);
        };

        if start.global_names.iter().any(|g| g == name) {
            let mod_filter = if start.kind == ScopeKind::Function {
                AvailabilityFilter::All
            } else {
                filter
            };
            return self
                .resolve_in_module(name, mod_filter)
                .unwrap_or(NameResolution::Unresolved(
                    UnresolvedReason::DeclaredGlobalNotFound,
                ));
        }

        if start.nonlocal_names.iter().any(|n| n == name) {
            let mut cur_parent = start.parent;
            while let Some(pid) = cur_parent {
                let Some(scope) = self.scopes.get(pid) else {
                    break;
                };
                if scope.kind == ScopeKind::Module {
                    break;
                }
                if scope.kind == ScopeKind::Function {
                    if scope.global_names.iter().any(|g| g == name) {
                        break;
                    }
                    let matching: Vec<&LocalBinding> =
                        scope.bindings.iter().filter(|b| b.name == name).collect();
                    if !matching.is_empty() {
                        return collapse_candidates(matching);
                    }
                }
                cur_parent = scope.parent;
            }
            return NameResolution::Unresolved(UnresolvedReason::DeclaredNonlocalNotFound);
        }

        let start_all: Vec<&LocalBinding> =
            start.bindings.iter().filter(|b| b.name == name).collect();
        if !start_all.is_empty() {
            let avail: Vec<&LocalBinding> = start_all
                .iter()
                .copied()
                .filter(|b| filter.allows(b))
                .collect();
            if avail.is_empty() {
                if matches!(start.kind, ScopeKind::Function | ScopeKind::Module) {
                    let first = start_all[0];
                    return NameResolution::Unresolved(UnresolvedReason::UnboundBeforeDefinition {
                        scope_id: start.id,
                        first_binding_line: first.defined_line,
                        first_binding_byte: first.defined_byte,
                    });
                }
            } else {
                return collapse_candidates(avail);
            }
        }

        let mut cur_parent = start.parent;
        while let Some(pid) = cur_parent {
            let Some(scope) = self.scopes.get(pid) else {
                break;
            };
            if scope.kind != ScopeKind::Class {
                if scope.global_names.iter().any(|g| g == name) {
                    return self
                        .resolve_in_module(name, AvailabilityFilter::All)
                        .unwrap_or(NameResolution::Unresolved(
                            UnresolvedReason::DeclaredGlobalNotFound,
                        ));
                }
                let matching: Vec<&LocalBinding> =
                    scope.bindings.iter().filter(|b| b.name == name).collect();
                if !matching.is_empty() {
                    if scope.kind == ScopeKind::Module {
                        let avail: Vec<&LocalBinding> = matching
                            .iter()
                            .copied()
                            .filter(|b| {
                                if start.kind == ScopeKind::Module {
                                    filter.allows(b)
                                } else {
                                    true
                                }
                            })
                            .collect();
                        if avail.is_empty() {
                            let first = matching[0];
                            return NameResolution::Unresolved(
                                UnresolvedReason::UnboundBeforeDefinition {
                                    scope_id: scope.id,
                                    first_binding_line: first.defined_line,
                                    first_binding_byte: first.defined_byte,
                                },
                            );
                        }
                        return collapse_candidates(avail);
                    }
                    return collapse_candidates(matching);
                }
            }
            cur_parent = scope.parent;
        }

        NameResolution::Unresolved(UnresolvedReason::NotFound)
    }
}

fn node_text(node: Node<'_>, source: &[u8]) -> String {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .to_string()
}

fn canonical_node_hash(node: Node<'_>, source: &[u8]) -> String {
    let mut hasher = Hasher::new();
    hash_canonical_ast_tokens(node, source, &mut hasher);
    hex::encode(&hasher.finalize().as_bytes()[..16])
}

fn count_parse_errors(node: Node<'_>) -> u32 {
    let mut count = u32::from(node.is_error() || node.is_missing());
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            count += count_parse_errors(cursor.node());
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    count
}

fn strip_string_quotes(raw: &str) -> String {
    let mut s = raw.trim();
    for prefix in ["r", "u", "R", "U"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if rest.starts_with('"') || rest.starts_with('\'') {
                s = rest;
                break;
            }
        }
    }
    for delim in ["\"\"\"", "'''", "\"", "'"] {
        if s.len() >= delim.len() * 2 && s.starts_with(delim) && s.ends_with(delim) {
            return s[delim.len()..s.len() - delim.len()].trim().to_string();
        }
    }
    s.to_string()
}

fn extract_block_docstring(block_node: Node<'_>, source: &[u8]) -> Option<String> {
    let mut cursor = block_node.walk();
    for child in block_node.named_children(&mut cursor) {
        if child.kind() == "comment" {
            continue;
        }
        if let Some(lit) = extract_python_docstring_literal_node(child, source) {
            let cleaned = match lit.kind() {
                "concatenated_string" => {
                    let mut parts = Vec::new();
                    let mut c = lit.walk();
                    for part in lit.named_children(&mut c) {
                        if part.kind() == "string" {
                            let seg = strip_string_quotes(&node_text(part, source));
                            if !seg.is_empty() {
                                parts.push(seg);
                            }
                        }
                    }
                    parts.join(" ")
                }
                _ => strip_string_quotes(&node_text(lit, source)),
            };
            return (!cleaned.is_empty()).then_some(cleaned);
        }
        break;
    }
    None
}

fn extract_parameters(params_node: Node<'_>, source: &[u8]) -> Vec<PythonParam> {
    let mut out: Vec<PythonParam> = Vec::new();
    let mut seen_kw_sep = false;
    let mut cursor = params_node.walk();
    for child in params_node.named_children(&mut cursor) {
        match child.kind() {
            "positional_separator" => {
                for p in &mut out {
                    if p.kind == PythonParamKind::PositionalOrKeyword {
                        p.kind = PythonParamKind::PositionalOnly;
                    }
                }
            }
            "keyword_separator" => {
                seen_kw_sep = true;
            }
            "identifier" => {
                let name = node_text(child, source);
                if !name.is_empty() {
                    out.push(PythonParam {
                        name,
                        kind: if seen_kw_sep {
                            PythonParamKind::KeywordOnly
                        } else {
                            PythonParamKind::PositionalOrKeyword
                        },
                        annotation: None,
                        has_default: false,
                        annotation_canonical_hash: None,
                    });
                }
            }
            "typed_parameter" => {
                let mut pname = String::new();
                let mut kind = if seen_kw_sep {
                    PythonParamKind::KeywordOnly
                } else {
                    PythonParamKind::PositionalOrKeyword
                };
                let type_node = child.child_by_field_name("type").or_else(|| {
                    let mut c2 = child.walk();
                    let found = child.named_children(&mut c2).find(|s| s.kind() == "type");
                    found
                });
                let ptype = type_node.map(|t| node_text(t, source).trim().to_string());
                let ptype_hash = type_node.map(|t| canonical_node_hash(t, source));

                let mut c2 = child.walk();
                for sub in child.named_children(&mut c2) {
                    match sub.kind() {
                        "identifier" if pname.is_empty() => {
                            pname = node_text(sub, source);
                        }
                        "list_splat_pattern" if pname.is_empty() => {
                            pname = node_text(sub, source).trim_start_matches('*').trim().to_string();
                            kind = PythonParamKind::VarPositional;
                            seen_kw_sep = true;
                        }
                        "dictionary_splat_pattern" if pname.is_empty() => {
                            pname = node_text(sub, source).trim_start_matches('*').trim().to_string();
                            kind = PythonParamKind::VarKeyword;
                        }
                        _ => {}
                    }
                }
                if !pname.is_empty() {
                    out.push(PythonParam {
                        name: pname,
                        kind,
                        annotation: ptype,
                        has_default: false,
                        annotation_canonical_hash: ptype_hash,
                    });
                }
            }
            "default_parameter" | "typed_default_parameter" => {
                let pname = child
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source))
                    .unwrap_or_default();
                let type_node = child.child_by_field_name("type");
                let ptype = type_node.map(|t| node_text(t, source).trim().to_string());
                let ptype_hash = type_node.map(|t| canonical_node_hash(t, source));
                if !pname.is_empty() {
                    out.push(PythonParam {
                        name: pname,
                        kind: if seen_kw_sep {
                            PythonParamKind::KeywordOnly
                        } else {
                            PythonParamKind::PositionalOrKeyword
                        },
                        annotation: ptype,
                        has_default: true,
                        annotation_canonical_hash: ptype_hash,
                    });
                }
            }
            "list_splat_pattern" => {
                let clean = node_text(child, source)
                    .trim_start_matches('*')
                    .trim()
                    .to_string();
                seen_kw_sep = true;
                if !clean.is_empty() {
                    out.push(PythonParam {
                        name: clean,
                        kind: PythonParamKind::VarPositional,
                        annotation: None,
                        has_default: false,
                        annotation_canonical_hash: None,
                    });
                }
            }
            "dictionary_splat_pattern" => {
                let clean = node_text(child, source)
                    .trim_start_matches('*')
                    .trim()
                    .to_string();
                if !clean.is_empty() {
                    out.push(PythonParam {
                        name: clean,
                        kind: PythonParamKind::VarKeyword,
                        annotation: None,
                        has_default: false,
                        annotation_canonical_hash: None,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_return_callee_hints(block_node: Node<'_>, source: &[u8]) -> Vec<String> {
    fn walk_stmt(node: Node<'_>, source: &[u8], out: &mut Vec<String>) {
        if matches!(node.kind(), "function_definition" | "class_definition") {
            return;
        }
        if node.kind() == "return_statement" {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if ch.kind() == "call" {
                    if let Some(fn_node) = ch.child_by_field_name("function") {
                        let txt = node_text(fn_node, source).trim().to_string();
                        if !txt.is_empty() && !out.contains(&txt) {
                            out.push(txt);
                        }
                    }
                }
            }
            return;
        }
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            walk_stmt(ch, source, out);
        }
    }
    let mut hints = Vec::new();
    walk_stmt(block_node, source, &mut hints);
    hints
}

fn update_len_prefixed(h: &mut Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn compute_resolution_fp(
    kind: &str,
    qualified_name: &str,
    decorator_hashes: &[String],
    param_specs: &[PythonParam],
    return_annotation_hash: Option<&str>,
    base_classes: &[String],
    return_hints: &[String],
) -> String {
    let mut h = Hasher::new();
    for part in [kind, qualified_name, return_annotation_hash.unwrap_or("")] {
        update_len_prefixed(&mut h, part.as_bytes());
    }
    h.update(&(param_specs.len() as u32).to_le_bytes());
    for p in param_specs {
        h.update(&[p.kind.tag(), u8::from(p.has_default)]);
        update_len_prefixed(&mut h, p.name.as_bytes());
        update_len_prefixed(
            &mut h,
            p.annotation_canonical_hash.as_deref().unwrap_or("").as_bytes(),
        );
    }
    for slice in [decorator_hashes, base_classes, return_hints] {
        h.update(&(slice.len() as u32).to_le_bytes());
        for item in slice {
            update_len_prefixed(&mut h, item.as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

struct SymbolSigInputs {
    decorator_hashes: Vec<String>,
    return_annotation_hash: Option<String>,
}

fn collect_scope_declarations(
    node: Node<'_>,
    source: &[u8],
    global_names: &mut Vec<String>,
    nonlocal_names: &mut Vec<String>,
) {
    if matches!(node.kind(), "function_definition" | "class_definition") {
        return;
    }
    match node.kind() {
        "global_statement" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if ch.kind() == "identifier" {
                    let name = node_text(ch, source);
                    if !name.is_empty() && !global_names.contains(&name) {
                        global_names.push(name);
                    }
                }
            }
            return;
        }
        "nonlocal_statement" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if ch.kind() == "identifier" {
                    let name = node_text(ch, source);
                    if !name.is_empty() && !nonlocal_names.contains(&name) {
                        nonlocal_names.push(name);
                    }
                }
            }
            return;
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        collect_scope_declarations(ch, source, global_names, nonlocal_names);
    }
}

fn collect_assignment_target_names(node: Node<'_>, source: &[u8], out: &mut Vec<String>) {
    match node.kind() {
        "identifier" => {
            let name = node_text(node, source);
            if !name.is_empty() {
                out.push(name);
            }
        }
        "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                collect_assignment_target_names(ch, source, out);
            }
        }
        _ => {}
    }
}

struct Extractor<'a> {
    rel_path: &'a str,
    source: &'a [u8],
    symbols: Vec<PythonSymbol>,
    sig_inputs: Vec<SymbolSigInputs>,
    imports: Vec<PythonImport>,
    scopes: Vec<PythonScope>,
    container_stack: Vec<(String, ScopeKind)>,
    scope_stack: Vec<usize>,
    branch_depth_stack: Vec<usize>,
    binding_symbol_links: Vec<(usize, usize, usize)>,
}

impl<'a> Extractor<'a> {
    fn current_scope_id(&self) -> usize {
        *self.scope_stack.last().unwrap_or(&0)
    }

    fn is_conditional(&self) -> bool {
        self.branch_depth_stack.last().copied().unwrap_or(0) > 0
    }

    fn current_scope_declares_outer(&self, name: &str) -> bool {
        self.scopes
            .get(self.current_scope_id())
            .is_some_and(|sc| {
                sc.global_names.iter().any(|g| g == name)
                    || sc.nonlocal_names.iter().any(|n| n == name)
            })
    }

    fn current_container(&self) -> Option<String> {
        if self.container_stack.is_empty() {
            None
        } else {
            Some(
                self.container_stack
                    .iter()
                    .map(|(n, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join("."),
            )
        }
    }

    fn push_binding(&mut self, binding: LocalBinding) -> Option<(usize, usize)> {
        let sid = self.current_scope_id();
        let scope = self.scopes.get_mut(sid)?;
        let idx = scope.bindings.len();
        scope.bindings.push(binding);
        Some((sid, idx))
    }

    fn walk_block_or_module(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "decorated_definition" => self.visit_decorated(child),
                "class_definition" => self.visit_class(child, child, Vec::new(), Vec::new()),
                "function_definition" => self.visit_function(child, child, Vec::new(), Vec::new()),
                "import_statement" => self.visit_import(child),
                "import_from_statement" => self.visit_import_from(child),
                "expression_statement" => self.visit_expr_stmt(child),
                "if_statement" | "for_statement" | "while_statement" | "try_statement"
                | "with_statement" | "match_statement" | "elif_clause" | "else_clause"
                | "except_clause" | "finally_clause" | "case_clause" => {
                    let is_branch = !matches!(child.kind(), "with_statement");
                    if is_branch {
                        if let Some(d) = self.branch_depth_stack.last_mut() {
                            *d += 1;
                        }
                    }
                    self.walk_block_or_module(child);
                    if is_branch {
                        if let Some(d) = self.branch_depth_stack.last_mut() {
                            *d = d.saturating_sub(1);
                        }
                    }
                }
                "block" => self.walk_block_or_module(child),
                _ => {}
            }
        }
    }

    fn visit_decorated(&mut self, dec_node: Node<'_>) {
        let mut decorators = Vec::new();
        let mut decorator_hashes = Vec::new();
        let mut inner_def = None;
        let mut cursor = dec_node.walk();
        for child in dec_node.named_children(&mut cursor) {
            match child.kind() {
                "decorator" => {
                    let txt = node_text(child, self.source)
                        .trim()
                        .trim_start_matches('@')
                        .trim()
                        .to_string();
                    if !txt.is_empty() {
                        decorators.push(txt);
                        decorator_hashes.push(canonical_node_hash(child, self.source));
                    }
                }
                "class_definition" | "function_definition" => {
                    inner_def = Some(child);
                }
                _ => {}
            }
        }
        if let Some(def_node) = inner_def {
            if def_node.kind() == "class_definition" {
                self.visit_class(def_node, dec_node, decorators, decorator_hashes);
            } else {
                self.visit_function(def_node, dec_node, decorators, decorator_hashes);
            }
        }
    }

    fn visit_class(
        &mut self,
        cls_node: Node<'_>,
        span_node: Node<'_>,
        decorators: Vec<String>,
        decorator_hashes: Vec<String>,
    ) {
        let Some(name_node) = cls_node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name_node, self.source);
        if name.is_empty() {
            return;
        }

        let mut base_classes = Vec::new();
        if let Some(supers) = cls_node.child_by_field_name("superclasses") {
            let mut c = supers.walk();
            for ch in supers.named_children(&mut c) {
                let txt = node_text(ch, self.source).trim().to_string();
                if !txt.is_empty() {
                    base_classes.push(txt);
                }
            }
        }

        let body_node = cls_node.child_by_field_name("body");
        let docstring = body_node.and_then(|b| extract_block_docstring(b, self.source));
        let container = self.current_container();
        let qualified_name = match &container {
            Some(c) => format!("{c}.{name}"),
            None => name.clone(),
        };
        let key = SymbolKey {
            rel_path: self.rel_path.to_string(),
            container: container.clone(),
            name: name.clone(),
            kind: "class".to_string(),
            sig_hash: None,
        };

        let fp_res = compute_python_ast_v2(cls_node, self.source);
        let (has_parse_error, fingerprint) = match fp_res {
            Ok(fp) => (false, Some(fp)),
            Err(_) => (true, None),
        };
        let resolution_fp = compute_resolution_fp(
            "class",
            &qualified_name,
            &decorator_hashes,
            &[],
            None,
            &base_classes,
            &[],
        );

        let start_line = (span_node.start_position().row + 1) as u32;
        let def_line = (cls_node.start_position().row + 1) as u32;
        let end_line = (span_node.end_position().row + 1) as u32;
        let defined_byte = span_node.start_byte();
        let is_conditional = self.is_conditional();

        let sym_idx = self.symbols.len();
        if !self.current_scope_declares_outer(&name) {
            if let Some((sid, bidx)) = self.push_binding(LocalBinding {
                name: name.clone(),
                kind: BindingKind::Class,
                type_hint: None,
                inferred_call: None,
                defined_line: start_line,
                defined_byte,
                is_conditional,
                is_overload: false,
                symbol_key: None,
            }) {
                self.binding_symbol_links.push((sid, bidx, sym_idx));
            }
        }

        self.sig_inputs.push(SymbolSigInputs {
            decorator_hashes,
            return_annotation_hash: None,
        });
        self.symbols.push(PythonSymbol {
            key,
            qualified_name,
            name: name.clone(),
            kind: "class".to_string(),
            container,
            is_async: false,
            decorators,
            parameters: Vec::new(),
            param_specs: Vec::new(),
            return_annotation: None,
            base_classes,
            docstring,
            start_line,
            def_line,
            end_line,
            start_byte: span_node.start_byte(),
            end_byte: span_node.end_byte(),
            has_parse_error,
            fingerprint,
            resolution_fp,
            resolution_metadata: ResolutionMetadataCompleteness::ConservativeApproximate,
            identity_stability: IdentityStability::DurableCanonical,
        });

        let mut global_names = Vec::new();
        let mut nonlocal_names = Vec::new();
        if let Some(b) = body_node {
            collect_scope_declarations(b, self.source, &mut global_names, &mut nonlocal_names);
        }

        let new_scope_id = self.scopes.len();
        self.scopes.push(PythonScope {
            id: new_scope_id,
            parent: Some(self.current_scope_id()),
            kind: ScopeKind::Class,
            name: name.clone(),
            start_line,
            end_line,
            start_byte: span_node.start_byte(),
            end_byte: span_node.end_byte(),
            bindings: Vec::new(),
            global_names,
            nonlocal_names,
        });
        self.container_stack.push((name, ScopeKind::Class));
        self.scope_stack.push(new_scope_id);
        self.branch_depth_stack.push(0);

        if let Some(b) = body_node {
            self.walk_block_or_module(b);
        }

        self.branch_depth_stack.pop();
        self.scope_stack.pop();
        self.container_stack.pop();
    }

    fn visit_function(
        &mut self,
        fn_node: Node<'_>,
        span_node: Node<'_>,
        decorators: Vec<String>,
        decorator_hashes: Vec<String>,
    ) {
        let Some(name_node) = fn_node.child_by_field_name("name") else {
            return;
        };
        let name = node_text(name_node, self.source);
        if name.is_empty() {
            return;
        }

        let mut is_async = false;
        let mut c0 = fn_node.walk();
        for ch in fn_node.children(&mut c0) {
            if ch.kind() == "async" {
                is_async = true;
                break;
            }
        }

        let param_specs = fn_node
            .child_by_field_name("parameters")
            .map(|p| extract_parameters(p, self.source))
            .unwrap_or_default();
        let parameters: Vec<String> = param_specs.iter().map(|p| p.name.clone()).collect();
        let return_node = fn_node.child_by_field_name("return_type");
        let return_annotation = return_node
            .map(|r| node_text(r, self.source).trim().to_string())
            .filter(|s| !s.is_empty());
        let return_annotation_hash = return_node.map(|r| canonical_node_hash(r, self.source));

        let body_node = fn_node.child_by_field_name("body");
        let docstring = body_node.and_then(|b| extract_block_docstring(b, self.source));
        let return_hints = body_node
            .map(|b| extract_return_callee_hints(b, self.source))
            .unwrap_or_default();

        let container = self.current_container();
        let kind = match self.container_stack.last().map(|(_, k)| *k) {
            Some(ScopeKind::Class) => "method".to_string(),
            _ => "function".to_string(),
        };
        let qualified_name = match &container {
            Some(c) => format!("{c}.{name}"),
            None => name.clone(),
        };
        let key = SymbolKey {
            rel_path: self.rel_path.to_string(),
            container: container.clone(),
            name: name.clone(),
            kind: kind.clone(),
            sig_hash: None,
        };

        let fp_res = compute_python_ast_v2(fn_node, self.source);
        let (has_parse_error, fingerprint) = match fp_res {
            Ok(fp) => (false, Some(fp)),
            Err(_) => (true, None),
        };
        let resolution_fp = compute_resolution_fp(
            &kind,
            &qualified_name,
            &decorator_hashes,
            &param_specs,
            return_annotation_hash.as_deref(),
            &[],
            &return_hints,
        );

        let start_line = (span_node.start_position().row + 1) as u32;
        let def_line = (fn_node.start_position().row + 1) as u32;
        let end_line = (span_node.end_position().row + 1) as u32;
        let defined_byte = span_node.start_byte();
        let is_conditional = self.is_conditional();
        let is_overload = decorators
            .iter()
            .any(|d| d == "overload" || d.ends_with(".overload"));

        let sym_idx = self.symbols.len();
        if !self.current_scope_declares_outer(&name) {
            if let Some((sid, bidx)) = self.push_binding(LocalBinding {
                name: name.clone(),
                kind: BindingKind::Function,
                type_hint: return_annotation.clone(),
                inferred_call: None,
                defined_line: start_line,
                defined_byte,
                is_conditional,
                is_overload,
                symbol_key: None,
            }) {
                self.binding_symbol_links.push((sid, bidx, sym_idx));
            }
        }

        self.sig_inputs.push(SymbolSigInputs {
            decorator_hashes,
            return_annotation_hash,
        });
        self.symbols.push(PythonSymbol {
            key,
            qualified_name,
            name: name.clone(),
            kind,
            container,
            is_async,
            decorators,
            parameters,
            param_specs: param_specs.clone(),
            return_annotation,
            base_classes: Vec::new(),
            docstring,
            start_line,
            def_line,
            end_line,
            start_byte: span_node.start_byte(),
            end_byte: span_node.end_byte(),
            has_parse_error,
            fingerprint,
            resolution_fp,
            resolution_metadata: ResolutionMetadataCompleteness::ConservativeApproximate,
            identity_stability: IdentityStability::DurableCanonical,
        });

        let new_scope_id = self.scopes.len();
        let mut bindings = Vec::new();
        for p in param_specs {
            bindings.push(LocalBinding {
                name: p.name,
                kind: BindingKind::Parameter,
                type_hint: p.annotation,
                inferred_call: None,
                defined_line: def_line,
                defined_byte: fn_node.start_byte(),
                is_conditional: false,
                is_overload: false,
                symbol_key: None,
            });
        }
        let mut global_names = Vec::new();
        let mut nonlocal_names = Vec::new();
        if let Some(b) = body_node {
            collect_scope_declarations(b, self.source, &mut global_names, &mut nonlocal_names);
        }

        self.scopes.push(PythonScope {
            id: new_scope_id,
            parent: Some(self.current_scope_id()),
            kind: ScopeKind::Function,
            name: name.clone(),
            start_line,
            end_line,
            start_byte: span_node.start_byte(),
            end_byte: span_node.end_byte(),
            bindings,
            global_names,
            nonlocal_names,
        });
        self.container_stack.push((name, ScopeKind::Function));
        self.scope_stack.push(new_scope_id);
        self.branch_depth_stack.push(0);

        if let Some(b) = body_node {
            self.walk_block_or_module(b);
        }

        self.branch_depth_stack.pop();
        self.scope_stack.pop();
        self.container_stack.pop();
    }

    fn visit_import(&mut self, node: Node<'_>) {
        let line = (node.start_position().row + 1) as u32;
        let defined_byte = node.start_byte();
        let is_conditional = self.is_conditional();
        let mut names = Vec::new();
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            match ch.kind() {
                "dotted_name" => {
                    let mod_name = node_text(ch, self.source);
                    let bound = mod_name.split('.').next().unwrap_or(&mod_name).to_string();
                    names.push((mod_name.clone(), None));
                    if !self.current_scope_declares_outer(&bound) {
                        self.push_binding(LocalBinding {
                            name: bound,
                            kind: BindingKind::Import,
                            type_hint: None,
                            inferred_call: None,
                            defined_line: line,
                            defined_byte,
                            is_conditional,
                            is_overload: false,
                            symbol_key: None,
                        });
                    }
                }
                "aliased_import" => {
                    let orig = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, self.source))
                        .unwrap_or_default();
                    let alias = ch
                        .child_by_field_name("alias")
                        .map(|n| node_text(n, self.source));
                    let bound = alias
                        .clone()
                        .unwrap_or_else(|| orig.split('.').next().unwrap_or(&orig).to_string());
                    if !orig.is_empty() {
                        names.push((orig, alias));
                        if !self.current_scope_declares_outer(&bound) {
                            self.push_binding(LocalBinding {
                                name: bound,
                                kind: BindingKind::Import,
                                type_hint: None,
                                inferred_call: None,
                                defined_line: line,
                                defined_byte,
                                is_conditional,
                                is_overload: false,
                                symbol_key: None,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        self.imports.push(PythonImport {
            module: None,
            names,
            relative_level: 0,
            line,
        });
    }

    fn visit_import_from(&mut self, node: Node<'_>) {
        let line = (node.start_position().row + 1) as u32;
        let defined_byte = node.start_byte();
        let is_conditional = self.is_conditional();
        let mut relative_level = 0usize;
        let mut module: Option<String> = None;
        let mut names = Vec::new();

        if let Some(mod_node) = node.child_by_field_name("module_name") {
            let raw = node_text(mod_node, self.source);
            relative_level = raw.chars().take_while(|c| *c == '.').count();
            let trimmed = raw.trim_start_matches('.').to_string();
            if !trimmed.is_empty() {
                module = Some(trimmed);
            }
        }

        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            if Some(ch.id()) == node.child_by_field_name("module_name").map(|m| m.id()) {
                continue;
            }
            match ch.kind() {
                "dotted_name" => {
                    let item = node_text(ch, self.source);
                    names.push((item.clone(), None));
                    if !self.current_scope_declares_outer(&item) {
                        self.push_binding(LocalBinding {
                            name: item,
                            kind: BindingKind::Import,
                            type_hint: None,
                            inferred_call: None,
                            defined_line: line,
                            defined_byte,
                            is_conditional,
                            is_overload: false,
                            symbol_key: None,
                        });
                    }
                }
                "aliased_import" => {
                    let orig = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, self.source))
                        .unwrap_or_default();
                    let alias = ch
                        .child_by_field_name("alias")
                        .map(|n| node_text(n, self.source));
                    let bound = alias.clone().unwrap_or_else(|| orig.clone());
                    if !orig.is_empty() {
                        names.push((orig, alias));
                        if !self.current_scope_declares_outer(&bound) {
                            self.push_binding(LocalBinding {
                                name: bound,
                                kind: BindingKind::Import,
                                type_hint: None,
                                inferred_call: None,
                                defined_line: line,
                                defined_byte,
                                is_conditional,
                                is_overload: false,
                                symbol_key: None,
                            });
                        }
                    }
                }
                "wildcard_import" => {
                    names.push(("*".to_string(), None));
                }
                _ => {}
            }
        }
        self.imports.push(PythonImport {
            module,
            names,
            relative_level,
            line,
        });
    }

    fn visit_assignment_node(&mut self, assign_node: Node<'_>) {
        let line = (assign_node.start_position().row + 1) as u32;
        let defined_byte = assign_node.start_byte();
        let is_conditional = self.is_conditional();
        let left = assign_node.child_by_field_name("left");
        let right = assign_node.child_by_field_name("right");
        let type_hint = assign_node
            .child_by_field_name("type")
            .map(|t| node_text(t, self.source).trim().to_string());
        let inferred_call = right.and_then(|r| {
            if r.kind() == "call" {
                r.child_by_field_name("function")
                    .map(|f| node_text(f, self.source).trim().to_string())
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        });

        if let Some(lhs) = left {
            if lhs.kind() == "identifier" {
                let name = node_text(lhs, self.source);
                if !name.is_empty() && !self.current_scope_declares_outer(&name) {
                    self.push_binding(LocalBinding {
                        name,
                        kind: if type_hint.is_some() {
                            BindingKind::AnnotatedVar
                        } else {
                            BindingKind::LocalVar
                        },
                        type_hint,
                        inferred_call,
                        defined_line: line,
                        defined_byte,
                        is_conditional,
                        is_overload: false,
                        symbol_key: None,
                    });
                }
            } else {
                let mut targets = Vec::new();
                collect_assignment_target_names(lhs, self.source, &mut targets);
                for name in targets {
                    if !self.current_scope_declares_outer(&name) {
                        self.push_binding(LocalBinding {
                            name,
                            kind: BindingKind::LocalVar,
                            type_hint: None,
                            inferred_call: None,
                            defined_line: line,
                            defined_byte,
                            is_conditional,
                            is_overload: false,
                            symbol_key: None,
                        });
                    }
                }
            }
        }

        if let Some(rhs) = right {
            if rhs.kind() == "assignment" {
                self.visit_assignment_node(rhs);
            }
        }
    }

    fn visit_expr_stmt(&mut self, expr_stmt: Node<'_>) {
        let mut cursor = expr_stmt.walk();
        for ch in expr_stmt.named_children(&mut cursor) {
            if ch.kind() == "assignment" {
                self.visit_assignment_node(ch);
            }
        }
    }
}

/// Disambiguate duplicate `(container, name, kind)` symbols within one file.
///
/// Signatures include `is_async`, AST-canonicalized `decorators`, structured `param_specs`
/// (kind, name, default flag, literal-safe canonical annotation hash), and canonicalized
/// `return_annotation`. When two symbols have identical signatures (for example, conditional
/// `if/else` definitions), an occurrence ordinal (`_1`, `_2`, ...) is appended; this ordinal
/// guarantees snapshot-local identity only, not durable cross-revision identity.
fn disambiguate_duplicate_symbols(symbols: &mut [PythonSymbol], sig_inputs: &[SymbolSigInputs]) {
    let mut counts: HashMap<(Option<String>, String, String), usize> = HashMap::new();
    for sym in symbols.iter() {
        let k = (sym.container.clone(), sym.name.clone(), sym.kind.clone());
        *counts.entry(k).or_insert(0) += 1;
    }

    let mut base_sigs: Vec<Option<String>> = vec![None; symbols.len()];
    let mut sig_group_totals: HashMap<String, usize> = HashMap::new();
    for (idx, sym) in symbols.iter().enumerate() {
        let k = (sym.container.clone(), sym.name.clone(), sym.kind.clone());
        if counts.get(&k).copied().unwrap_or(0) > 1 {
            let mut h = Hasher::new();
            h.update(&[u8::from(sym.is_async)]);
            if let Some(inp) = sig_inputs.get(idx) {
                h.update(&(inp.decorator_hashes.len() as u32).to_le_bytes());
                for dh in &inp.decorator_hashes {
                    update_len_prefixed(&mut h, dh.as_bytes());
                }
                h.update(&(sym.param_specs.len() as u32).to_le_bytes());
                for p in &sym.param_specs {
                    h.update(&[p.kind.tag(), u8::from(p.has_default)]);
                    update_len_prefixed(&mut h, p.name.as_bytes());
                    update_len_prefixed(
                        &mut h,
                        p.annotation_canonical_hash.as_deref().unwrap_or("").as_bytes(),
                    );
                }
                update_len_prefixed(
                    &mut h,
                    inp.return_annotation_hash
                        .as_deref()
                        .unwrap_or("")
                        .as_bytes(),
                );
            }
            let base_sig = hex::encode(&h.finalize().as_bytes()[..4]);
            let group_key = format!("{}:{}:{}", sym.qualified_name, sym.kind, base_sig);
            *sig_group_totals.entry(group_key).or_insert(0) += 1;
            base_sigs[idx] = Some(base_sig);
        }
    }

    let mut seen_sigs: HashMap<String, usize> = HashMap::new();
    for (idx, sym) in symbols.iter_mut().enumerate() {
        if let Some(ref base_sig) = base_sigs[idx] {
            let group_key = format!("{}:{}:{}", sym.qualified_name, sym.kind, base_sig);
            let total = sig_group_totals.get(&group_key).copied().unwrap_or(1);
            let cur = {
                let entry = seen_sigs.entry(group_key).or_insert(0);
                let c = *entry;
                *entry += 1;
                c
            };
            sym.key.sig_hash = Some(if cur == 0 {
                base_sig.clone()
            } else {
                format!("{base_sig}_{cur}")
            });
            if total > 1 {
                sym.identity_stability = IdentityStability::SnapshotOrdinalOnly;
            }
        }
    }
}

#[derive(Default)]
struct PythonExtractionRows {
    symbols: usize,
    imports: usize,
    scope_depth: usize,
}

impl PythonExtractionRows {
    /// Each visited definition can emit one symbol, signature, scope and link.
    /// A visited import emits one import row. Decorated definitions consume
    /// their child definition once. Only lexical definitions grow the stacks.
    fn count(root: Node<'_>) -> Result<Self, ResourceBudgetError> {
        const RESOURCE: &str = "python-extraction-census";
        let is_definition = |kind: &str| matches!(kind, "class_definition" | "function_definition");
        let mut rows = Self::default();
        let mut cursor = root.walk();
        let mut active_scopes = 0;
        loop {
            let node = cursor.node();
            let defines_scope = is_definition(node.kind());
            if defines_scope {
                rows.symbols = add_work(rows.symbols, 1, RESOURCE)?;
                rows.scope_depth = rows.scope_depth.max(add_work(active_scopes, 1, RESOURCE)?);
            }
            if matches!(node.kind(), "import_statement" | "import_from_statement") {
                rows.imports = add_work(rows.imports, 1, RESOURCE)?;
            }
            if cursor.goto_first_child() {
                if defines_scope {
                    active_scopes = add_work(active_scopes, 1, RESOURCE)?;
                }
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(rows);
                }
                if is_definition(cursor.node().kind()) {
                    active_scopes -= 1;
                }
            }
        }
    }
}

pub fn extract_python_file_from_tree(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
) -> PythonFileExtraction {
    extract_python_file_in_batch(rel_path, source_bytes, tree, None)
        .expect("unmetered Python extraction")
}

fn extract_python_file_in_batch(
    rel_path: &str, source_bytes: &[u8], tree: Option<&Tree>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<PythonFileExtraction, ResourceBudgetError> {
    let Some(tree) = tree else {
        return Ok(PythonFileExtraction {
            rel_path: rel_path.to_string(),
            parse_status: ParseStatus::Failed,
            symbols: Vec::new(),
            imports: Vec::new(),
            scopes: Vec::new(),
            capability: FileCapability {
                language: "python".to_string(),
                analysis_tier: 1,
                parse_status: ParseStatus::Failed.as_str().to_string(),
                symbol_resolution: "ast_v2_local".to_string(),
                call_graph: "pending_2a3".to_string(),
                unresolved_references: 1,
            },
            parse_error_count: 1,
        });
    };

    let root = tree.root_node();
    let parse_error_count = count_parse_errors(root);
    let total_lines = String::from_utf8_lossy(source_bytes).lines().count().max(1) as u32;

    let mut mod_global = Vec::new();
    let mut mod_nonlocal = Vec::new();
    collect_scope_declarations(root, source_bytes, &mut mod_global, &mut mod_nonlocal);

    let rows = scratch.as_ref().filter(|scratch| scratch.uses_exact_extraction_layouts())
        .map(|_| PythonExtractionRows::count(root)).transpose()?.unwrap_or_default();
    let scope_rows = add_work(rows.symbols, 1, "python-extraction-scopes")?;
    let stack_rows = add_work(rows.scope_depth, 1, "python-extraction-stack")?;
    // Rust owns the emitted vectors. The active scratch lease precedes each
    // backing allocation and spans the caller's use of the extraction.
    macro_rules! rows {
        ($capacity:expr, $site:literal) => {
            match scratch.as_deref_mut() {
                Some(scratch) => scratch.preallocate_extraction($capacity, $site)?,
                None => Vec::new(),
            }
        };
    }
    let mut extractor = Extractor {
        rel_path,
        source: source_bytes,
        symbols: rows!(rows.symbols, "python-extraction-symbols"),
        sig_inputs: rows!(rows.symbols, "python-extraction-signatures"),
        imports: rows!(rows.imports, "python-extraction-imports"),
        scopes: rows!(scope_rows, "python-extraction-scopes"),
        container_stack: rows!(rows.scope_depth, "python-extraction-containers"),
        scope_stack: rows!(stack_rows, "python-extraction-scope-stack"),
        branch_depth_stack: rows!(stack_rows, "python-extraction-branch-stack"),
        binding_symbol_links: rows!(rows.symbols, "python-extraction-binding-links"),
    };
    extractor.scopes.push(PythonScope {
        id: 0,
        parent: None,
        kind: ScopeKind::Module,
        name: "<module>".to_string(),
        start_line: 1,
        end_line: total_lines,
        start_byte: 0,
        end_byte: source_bytes.len(),
        bindings: Vec::new(),
        global_names: mod_global,
        nonlocal_names: mod_nonlocal,
    });
    extractor.scope_stack.push(0);
    extractor.branch_depth_stack.push(0);

    extractor.walk_block_or_module(root);
    disambiguate_duplicate_symbols(&mut extractor.symbols, &extractor.sig_inputs);

    // Sync canonical post-disambiguation SymbolKey onto every linked LocalBinding.
    for (scope_id, binding_idx, sym_idx) in extractor.binding_symbol_links {
        if let (Some(scope), Some(sym)) = (
            extractor.scopes.get_mut(scope_id),
            extractor.symbols.get(sym_idx),
        ) {
            if let Some(binding) = scope.bindings.get_mut(binding_idx) {
                binding.symbol_key = Some(sym.key.to_canonical_string());
            }
        }
    }

    let parse_status = if parse_error_count == 0 {
        ParseStatus::Ok
    } else if extractor.symbols.is_empty() && extractor.imports.is_empty() {
        ParseStatus::Failed
    } else {
        ParseStatus::PartialError
    };

    let has_any_error = has_parse_error_in_subtree_or_scope(root);
    let _ = has_any_error;

    Ok(PythonFileExtraction {
        rel_path: rel_path.to_string(),
        parse_status,
        symbols: extractor.symbols,
        imports: extractor.imports,
        scopes: extractor.scopes,
        capability: FileCapability {
            language: "python".to_string(),
            analysis_tier: 1,
            parse_status: parse_status.as_str().to_string(),
            symbol_resolution: "ast_v2_local".to_string(),
            call_graph: "pending_2a3".to_string(),
            unresolved_references: parse_error_count,
        },
        parse_error_count,
    })
}

pub fn extract_python_file_with_parser(
    rel_path: &str,
    source_bytes: &[u8],
    parser: &mut Parser,
) -> (PythonFileExtraction, Option<Tree>) {
    extract_python_file_with_syntax(rel_path, source_bytes, parser, None, |_, _| Ok(()))
        .expect("unmetered Python extraction")
}

pub(crate) fn extract_python_file_with_syntax(
    rel_path: &str,
    source_bytes: &[u8],
    parser: &mut Parser,
    mut scratch: Option<&mut RustBatchScratch>,
    admit_syntax: impl FnOnce(&Tree, &mut RustBatchScratch) -> Result<(), ResourceBudgetError>,
) -> Result<(PythonFileExtraction, Option<Tree>), ResourceBudgetError> {
    PYTHON_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
    let tree = parser.parse(source_bytes, None);
    if let (Some(tree), Some(scratch)) = (&tree, scratch.as_deref_mut()) {
        admit_syntax(tree, scratch)?;
    }
    let extraction = extract_python_file_in_batch(rel_path, source_bytes, tree.as_ref(), scratch)?;
    Ok((extraction, tree))
}

pub fn extract_python_file_with_tree(
    rel_path: &str,
    source_bytes: &[u8],
) -> (PythonFileExtraction, Option<Tree>) {
    let mut parser = new_python_parser();
    extract_python_file_with_parser(rel_path, source_bytes, &mut parser)
}

pub fn extract_python_file(rel_path: &str, source_bytes: &[u8]) -> PythonFileExtraction {
    extract_python_file_with_tree(rel_path, source_bytes).0
}

fn find_matching_symbols<'a>(
    extraction: &'a PythonFileExtraction,
    key: &SymbolKey,
) -> Vec<&'a PythonSymbol> {
    extraction
        .symbols
        .iter()
        .filter(|sym| {
            sym.name == key.name
                && sym.container == key.container
                && (key.kind.is_empty() || sym.kind == key.kind)
                && (key.sig_hash.is_none() || sym.key.sig_hash == key.sig_hash)
        })
        .collect()
}

pub fn verify_python_symbol_ast_v2(
    rel_path: &str,
    source_bytes: &[u8],
    key: &SymbolKey,
    saved_fp: Option<&str>,
) -> AnchorState {
    let extraction = extract_python_file(rel_path, source_bytes);
    let matches = find_matching_symbols(&extraction, key);

    if matches.is_empty() {
        return if extraction.parse_status != ParseStatus::Ok {
            AnchorState::VerificationUnavailable
        } else {
            AnchorState::CodeModifiedSinceSaved
        };
    }
    if matches.len() > 1 {
        return AnchorState::AmbiguousTarget;
    }

    let sym = matches[0];
    if sym.has_parse_error {
        return AnchorState::VerificationUnavailable;
    }
    let Some(ref cur_fp) = sym.fingerprint else {
        return AnchorState::VerificationUnavailable;
    };
    let Some(sfp) = saved_fp.map(str::trim).filter(|s| !s.is_empty()) else {
        return AnchorState::VerificationUnavailable;
    };
    if !ast_v2_metadata_compatible(sfp, "python", AST_V2_NORMALIZER_VER, PYTHON_GRAMMAR_EPOCH) {
        return AnchorState::VerificationUnavailable;
    }
    if sfp == cur_fp.as_storage_string() {
        AnchorState::AnchorUnchanged
    } else {
        AnchorState::CodeModifiedSinceSaved
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PythonAstResolver;

impl SymbolResolver for PythonAstResolver {
    fn resolve(&self, code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
        if key.has_ordinal_discriminator() {
            return Err(ResolveError::Ambiguous {
                target: key.to_canonical_string(),
                candidates: vec![key.to_canonical_string()],
            });
        }
        let path = code_root.join(&key.rel_path);
        if !path.is_file() {
            return Err(ResolveError::NotFound(key.rel_path.clone()));
        }
        let bytes =
            std::fs::read(&path).map_err(|e| ResolveError::Unavailable(e.to_string()))?;
        let extraction = extract_python_file(&key.rel_path, &bytes);
        let matches = find_matching_symbols(&extraction, key);
        if matches.is_empty() {
            return if extraction.parse_status != ParseStatus::Ok {
                Err(ResolveError::Unavailable(format!(
                    "parse_error in {}",
                    key.rel_path
                )))
            } else {
                Err(ResolveError::NotFound(key.to_canonical_string()))
            };
        }
        if matches.len() > 1 || matches[0].identity_stability == IdentityStability::SnapshotOrdinalOnly {
            let candidates = matches
                .into_iter()
                .map(|m| m.key.to_canonical_string())
                .collect();
            return Err(ResolveError::Ambiguous {
                target: key.to_canonical_string(),
                candidates,
            });
        }
        let sym = matches[0];
        Ok(ResolvedSymbol {
            key: sym.key.clone(),
            start_line: sym.start_line,
            end_line: sym.end_line,
        })
    }

    fn fingerprint(&self, key: &SymbolKey, source_bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
        if key.has_ordinal_discriminator() {
            return Err(ResolveError::Ambiguous {
                target: key.to_canonical_string(),
                candidates: vec![key.to_canonical_string()],
            });
        }
        let extraction = extract_python_file(&key.rel_path, source_bytes);
        let matches = find_matching_symbols(&extraction, key);
        if matches.is_empty() {
            return if extraction.parse_status != ParseStatus::Ok {
                Err(ResolveError::Unavailable(format!(
                    "parse_error in {}",
                    key.rel_path
                )))
            } else {
                Err(ResolveError::NotFound(key.to_canonical_string()))
            };
        }
        if matches.len() > 1 || matches[0].identity_stability == IdentityStability::SnapshotOrdinalOnly {
            let candidates = matches
                .into_iter()
                .map(|m| m.key.to_canonical_string())
                .collect();
            return Err(ResolveError::Ambiguous {
                target: key.to_canonical_string(),
                candidates,
            });
        }
        let sym = matches[0];
        sym.fingerprint.clone().ok_or_else(|| {
            ResolveError::Unavailable(format!("parse_error in {}", sym.key.to_canonical_string()))
        })
    }
}
