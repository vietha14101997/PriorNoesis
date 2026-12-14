use crate::ast_v2::{
    assign_sig_hashes_admitted, compute_csharp_ast_v2_reusing, has_csharp_parse_error_in_subtree_or_scope,
    CSharpAstContext, SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use crate::partition_driver::{count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::ResourceBudgetError;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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

thread_local! {
    static CSHARP_THREAD_PARSER_INITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static CSHARP_THREAD_FILE_PARSE_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub fn reset_csharp_thread_parse_stats() {
    CSHARP_THREAD_PARSER_INITS.with(|c| c.set(0));
    CSHARP_THREAD_FILE_PARSE_CALLS.with(|c| c.set(0));
}

pub fn csharp_thread_parse_stats() -> CSharpParseStats {
    CSharpParseStats {
        parser_inits: CSHARP_THREAD_PARSER_INITS.with(|c| c.get()),
        file_parse_calls: CSHARP_THREAD_FILE_PARSE_CALLS.with(|c| c.get()),
    }
}

pub fn new_csharp_parser() -> Option<Parser> {
    CSHARP_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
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
    pub has_explicit_visibility: bool,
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
            has_explicit_visibility: false,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsTypeIdentityConfidence {
    Proven,
    UnresolvedContextual,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsTypeCollisionShape {
    Predef(String),
    NullablePredef(String),
    Binder(String),
    Named {
        alias: Option<String>,
        qualifier: Option<Box<CsTypeCollisionShape>>,
        name: String,
    },
    Generic {
        alias: Option<String>,
        qualifier: Option<Box<CsTypeCollisionShape>>,
        name: String,
        args: Vec<CsTypeCollisionShape>,
    },
    Array {
        elem: Box<CsTypeCollisionShape>,
        ranks: String,
    },
    Tuple(Vec<CsTypeCollisionShape>),
    Ref {
        readonly: bool,
        elem: Box<CsTypeCollisionShape>,
    },
    UnresolvedAlias(String),
    Raw(String),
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
    pub identity_confidence: CsTypeIdentityConfidence,
    pub collision_shape: CsTypeCollisionShape,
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
    pub explicit_interface_spec: Option<CsTypeSpec>,
    pub return_type: Option<CsTypeSpec>,
    pub normalized_full_sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsTypeDeclConflict {
    Unique,
    SameFileCompatiblePartial,
    UnresolvedPartialCompatibility,
    DuplicateNonPartial,
    IncompatibleDeclarationConflict,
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
    pub decl_conflict: CsTypeDeclConflict,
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
    pub owner_symbol_idx: usize,
    pub owner_canonical_key: String,
    pub owner_qualified_name: String,
    pub owner_logical_fqn: String,
    pub target_type: String,
    pub base_list_index: usize,
    pub is_primary_ctor_base: bool,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CsScopeBarrier {
    pub owner_symbol_idx: Option<usize>,
    pub enclosing_symbol: Option<String>,
    pub kind: String,
    pub bound_names: Vec<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsSymbol {
    pub key: SymbolKey,
    pub owner_type_symbol_idx: Option<usize>,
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
    pub explicit_interface_spec: Option<CsTypeSpec>,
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
    /// Conservative CS-A extraction resolution fingerprint.
    /// Future CS-B obligation: audit all resolution-relevant fields (including structured
    /// `collision_shape` trees and CS-B cross-file consumer dependencies) before certifying
    /// `resolution_fp` as a complete CS-B workspace cache invalidation contract.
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
struct FileLocalTypeIndex {
    types_by_ns: BTreeMap<Option<String>, BTreeSet<String>>,
}

impl FileLocalTypeIndex {
    fn from_root(root: Node<'_>, source: &[u8]) -> Self {
        let mut types_by_ns: BTreeMap<Option<String>, BTreeSet<String>> = BTreeMap::new();
        fn walk_ns(
            node: Node<'_>,
            source: &[u8],
            cur_ns: Option<&str>,
            out: &mut BTreeMap<Option<String>, BTreeSet<String>>,
        ) {
            let mut active_ns = cur_ns.map(ToString::to_string);
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                match ch.kind() {
                    "file_scoped_namespace_declaration" => {
                        active_ns = ch
                            .child_by_field_name("name")
                            .map(|n| clean_text_no_comments(n, source).replace(' ', ""))
                            .filter(|s| !s.is_empty());
                    }
                    "namespace_declaration" => {
                        let seg = ch
                            .child_by_field_name("name")
                            .map(|n| clean_text_no_comments(n, source).replace(' ', ""))
                            .unwrap_or_default();
                        let next_ns = match (active_ns.as_deref(), seg.is_empty()) {
                            (Some(o), false) if !o.is_empty() => Some(format!("{o}.{seg}")),
                            (Some(o), _) if !o.is_empty() => Some(o.to_string()),
                            (None, false) => Some(seg),
                            _ => None,
                        };
                        if let Some(body) = ch.child_by_field_name("body") {
                            walk_ns(body, source, next_ns.as_deref(), out);
                        }
                    }
                    "class_declaration"
                    | "struct_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration"
                    | "delegate_declaration" => {
                        if let Some(nm) = ch.child_by_field_name("name") {
                            let s = node_text(nm, source).trim();
                            if !s.is_empty() {
                                out.entry(active_ns.clone())
                                    .or_default()
                                    .insert(s.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        walk_ns(root, source, None, &mut types_by_ns);
        Self { types_by_ns }
    }
}

#[derive(Debug, Clone)]
struct UsingAliasEntry<'a> {
    target_node: Node<'a>,
    raw_target: String,
    alias_ns_scope: Option<String>,
}

#[derive(Debug)]
struct CsEnclosingTypePrefix {
    /// Candidate qualification shapes ending at this enclosing type, e.g. for `Outer<T>.Inner<U>`:
    /// `[Inner<^T1:0>, Outer<^T0:0>.Inner<^T1:0>]`.
    suffix_shapes: Vec<CsTypeCollisionShape>,
    /// Direct nested type names declared inside this enclosing type's body in this file.
    declared_nested: Arc<BTreeSet<String>>,
}

/// Enclosing-type prefixes are immutable once built for a type declaration;
/// child scopes and per-symbol collision contexts share them instead of deep
/// cloning the boxed qualifier chains.
#[derive(Debug, Clone, Default)]
struct CsScopeCollisionCtx {
    ns_prefixes: Vec<String>,
    enclosing_types: Vec<Arc<CsEnclosingTypePrefix>>,
}

#[derive(Debug, Clone, Default)]
struct CsLexicalScope<'a> {
    namespace_path: Option<String>,
    using_namespaces: Vec<String>,
    using_static_types: Vec<String>,
    using_aliases: BTreeMap<String, UsingAliasEntry<'a>>,
    enclosing_type_names: Vec<Arc<str>>,
    enclosing_nested_type_names: Vec<Arc<BTreeSet<String>>>,
    enclosing_type_prefixes: Vec<Arc<CsEnclosingTypePrefix>>,
}

impl<'a> CsLexicalScope<'a> {
    fn is_global_system_shadowed(&self, index: &FileLocalTypeIndex) -> bool {
        index
            .types_by_ns
            .get(&None)
            .is_some_and(|s| s.contains("System"))
    }

    fn is_name_declared_in_enclosing_ns(&self, name: &str, index: &FileLocalTypeIndex) -> bool {
        if let Some(ns) = &self.namespace_path {
            let mut parts: Vec<&str> = ns.split('.').collect();
            while !parts.is_empty() {
                let prefix = parts.join(".");
                if index
                    .types_by_ns
                    .get(&Some(prefix))
                    .is_some_and(|s| s.contains(name))
                {
                    return true;
                }
                parts.pop();
            }
        }
        index
            .types_by_ns
            .get(&None)
            .is_some_and(|s| s.contains(name))
    }

    fn is_name_shadowed_locally(&self, name: &str, index: &FileLocalTypeIndex) -> bool {
        self.enclosing_type_names.iter().any(|t| &**t == name)
            || self
                .enclosing_nested_type_names
                .iter()
                .any(|set| set.contains(name))
            || self.is_name_declared_in_enclosing_ns(name, index)
    }

    fn is_unqualified_system_shadowed(&self, index: &FileLocalTypeIndex) -> bool {
        if self.is_name_shadowed_locally("System", index) {
            return true;
        }
        self.using_aliases
            .get("System")
            .is_some_and(|a| a.raw_target != "System" && a.raw_target != "global::System")
    }

    fn has_using_system(&self) -> bool {
        self.using_namespaces
            .iter()
            .any(|u| u == "System" || u == "global::System")
    }

    fn collision_ctx(&self) -> CsScopeCollisionCtx {
        let mut ns_prefixes = Vec::new();
        for u in self.using_namespaces.iter().chain(self.using_static_types.iter()) {
            let stripped = u.strip_prefix("global::").unwrap_or(u);
            if !stripped.is_empty() && !ns_prefixes.iter().any(|x| x == stripped) {
                ns_prefixes.push(stripped.to_string());
            }
        }
        if let Some(ns) = &self.namespace_path {
            let parts: Vec<&str> = ns.split('.').collect();
            for end in 1..=parts.len() {
                let p = parts[..end].join(".");
                if !ns_prefixes.iter().any(|x| x == &p) {
                    ns_prefixes.push(p);
                }
            }
        }
        CsScopeCollisionCtx {
            ns_prefixes,
            enclosing_types: self.enclosing_type_prefixes.clone(),
        }
    }

    fn child_scope_for_type(
        &self,
        type_name: &str,
        type_depth: usize,
        generic_arity: usize,
        type_body: Option<Node<'a>>,
        source: &[u8],
    ) -> Self {
        let mut next = self.clone();
        next.enclosing_type_names.push(Arc::from(type_name));
        let mut nested = BTreeSet::new();
        if let Some(body) = type_body {
            let mut cur = body.walk();
            for ch in body.children(&mut cur) {
                if matches!(
                    ch.kind(),
                    "class_declaration"
                        | "struct_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "record_declaration"
                        | "delegate_declaration"
                ) {
                    if let Some(nm) = ch.child_by_field_name("name") {
                        let s = node_text(nm, source).trim();
                        if !s.is_empty() {
                            nested.insert(s.to_string());
                        }
                    }
                }
            }
        }
        let self_shape = if generic_arity == 0 {
            CsTypeCollisionShape::Named {
                alias: None,
                qualifier: None,
                name: type_name.to_string(),
            }
        } else {
            let args = (0..generic_arity)
                .map(|idx| CsTypeCollisionShape::Binder(format!("^T{type_depth}:{idx}")))
                .collect();
            CsTypeCollisionShape::Generic {
                alias: None,
                qualifier: None,
                name: type_name.to_string(),
                args,
            }
        };
        let parent_shapes = self.enclosing_type_prefixes.last().map_or(0, |parent| parent.suffix_shapes.len());
        let mut suffix_shapes = Vec::with_capacity(1 + parent_shapes);
        suffix_shapes.push(self_shape.clone());
        if let Some(parent) = self.enclosing_type_prefixes.last() {
            for p_shape in &parent.suffix_shapes {
                suffix_shapes.push(attach_qualifier_to_shape(p_shape.clone(), self_shape.clone()));
            }
        }
        let nested = Arc::new(nested);
        next.enclosing_nested_type_names.push(Arc::clone(&nested));
        next.enclosing_type_prefixes.push(Arc::new(CsEnclosingTypePrefix {
            suffix_shapes,
            declared_nested: nested,
        }));
        next
    }
}

#[derive(Debug, Clone)]
struct NormTypeAcc {
    src: String,
    col: String,
    is_predef_val: bool,
    is_predef_ref: bool,
    has_dynamic: bool,
    has_nullable: bool,
    has_contextual_predef: bool,
    confidence: CsTypeIdentityConfidence,
    shape: CsTypeCollisionShape,
}

fn attach_qualifier_to_shape(
    qual: CsTypeCollisionShape,
    name_shape: CsTypeCollisionShape,
) -> CsTypeCollisionShape {
    match name_shape {
        CsTypeCollisionShape::Named { alias: None, qualifier: None, name } => {
            CsTypeCollisionShape::Named {
                alias: None,
                qualifier: Some(Box::new(qual)),
                name,
            }
        }
        CsTypeCollisionShape::Generic { alias: None, qualifier: None, name, args } => {
            CsTypeCollisionShape::Generic {
                alias: None,
                qualifier: Some(Box::new(qual)),
                name,
                args,
            }
        }
        other => CsTypeCollisionShape::Raw(format!("{qual:?}.{other:?}")),
    }
}

fn attach_alias_to_shape(alias_str: String, name_shape: CsTypeCollisionShape) -> CsTypeCollisionShape {
    match name_shape {
        CsTypeCollisionShape::Named { alias: None, qualifier: None, name } => {
            CsTypeCollisionShape::Named {
                alias: Some(alias_str),
                qualifier: None,
                name,
            }
        }
        CsTypeCollisionShape::Generic { alias: None, qualifier: None, name, args } => {
            CsTypeCollisionShape::Generic {
                alias: Some(alias_str),
                qualifier: None,
                name,
                args,
            }
        }
        other => other,
    }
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

#[allow(clippy::too_many_arguments)]
fn normalize_csharp_type_node<'a>(
    node: Node<'a>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    scope: &CsLexicalScope<'a>,
    index: &FileLocalTypeIndex,
    depth: u8,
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
                has_contextual_predef: false,
                confidence: CsTypeIdentityConfidence::Proven,
                shape: CsTypeCollisionShape::Predef(col.clone()),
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
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::Proven,
                    shape: CsTypeCollisionShape::Predef("object".to_string()),
                };
            }
            if let Some(b) = resolve_binder(id, type_scopes, method_tparams) {
                return NormTypeAcc {
                    src: b.clone(),
                    col: b.clone(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::Proven,
                    shape: CsTypeCollisionShape::Binder(b),
                };
            }
            if depth < 4 && !scope.is_name_shadowed_locally(id, index) {
                if let Some(alias_entry) = scope.using_aliases.get(id) {
                    if alias_entry.target_node.has_error() {
                        return NormTypeAcc {
                            src: id.to_string(),
                            col: id.to_string(),
                            is_predef_val: false,
                            is_predef_ref: false,
                            has_dynamic: false,
                            has_nullable: false,
                            has_contextual_predef: false,
                            confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                            shape: CsTypeCollisionShape::UnresolvedAlias(id.to_string()),
                        };
                    }
                    let alias_scope = CsLexicalScope {
                        namespace_path: alias_entry.alias_ns_scope.clone(),
                        ..Default::default()
                    };
                    let expanded = normalize_csharp_type_node(
                        alias_entry.target_node,
                        source,
                        &[],
                        &[],
                        &alias_scope,
                        index,
                        depth + 1,
                    );
                    return NormTypeAcc {
                        src: id.to_string(),
                        col: expanded.col,
                        is_predef_val: expanded.is_predef_val,
                        is_predef_ref: expanded.is_predef_ref,
                        has_dynamic: expanded.has_dynamic,
                        has_nullable: expanded.has_nullable,
                        has_contextual_predef: expanded.has_contextual_predef,
                        confidence: if expanded.confidence == CsTypeIdentityConfidence::Proven {
                            CsTypeIdentityConfidence::Proven
                        } else {
                            CsTypeIdentityConfidence::UnresolvedContextual
                        },
                        shape: expanded.shape,
                    };
                }
                if scope.has_using_system() {
                    if let Some(kw) = system_type_to_predefined_keyword(id) {
                        return NormTypeAcc {
                            src: id.to_string(),
                            col: kw.to_string(),
                            is_predef_val: is_predefined_value_keyword(kw),
                            is_predef_ref: is_predefined_ref_keyword(kw),
                            has_dynamic: false,
                            has_nullable: false,
                            has_contextual_predef: true,
                            confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                            shape: CsTypeCollisionShape::Predef(kw.to_string()),
                        };
                    }
                }
            }
            NormTypeAcc {
                src: id.to_string(),
                col: id.to_string(),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: false,
                has_nullable: false,
                has_contextual_predef: false,
                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                shape: CsTypeCollisionShape::Named {
                    alias: None,
                    qualifier: None,
                    name: id.to_string(),
                },
            }
        }
        "alias_qualified_name" => {
            let (Some(alias_node), Some(name_node)) = (
                node.child_by_field_name("alias"),
                node.child_by_field_name("name"),
            ) else {
                let raw = clean_text_no_comments(node, source).replace(' ', "");
                return NormTypeAcc {
                    src: raw.clone(),
                    col: raw.clone(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Raw(raw),
                };
            };
            let alias_str = clean_text_no_comments(alias_node, source).replace(' ', "");
            let name_acc = if name_node.kind() == "generic_name" {
                normalize_csharp_type_node(
                    name_node,
                    source,
                    type_scopes,
                    method_tparams,
                    scope,
                    index,
                    depth,
                )
            } else {
                let v = clean_text_no_comments(name_node, source).replace(' ', "");
                NormTypeAcc {
                    src: v.clone(),
                    col: v.clone(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Named {
                        alias: None,
                        qualifier: None,
                        name: v,
                    },
                }
            };
            if alias_str != "global" && depth < 4 {
                if let Some(ae) = scope.using_aliases.get(&alias_str) {
                    if !ae.target_node.has_error() {
                        let alias_scope = CsLexicalScope {
                            namespace_path: ae.alias_ns_scope.clone(),
                            ..Default::default()
                        };
                        let base_acc = normalize_csharp_type_node(
                            ae.target_node,
                            source,
                            &[],
                            &[],
                            &alias_scope,
                            index,
                            depth + 1,
                        );
                        return NormTypeAcc {
                            src: format!("{alias_str}::{}", name_acc.src),
                            col: format!("{}.{}", base_acc.col, name_acc.col),
                            is_predef_val: false,
                            is_predef_ref: false,
                            has_dynamic: base_acc.has_dynamic || name_acc.has_dynamic,
                            has_nullable: base_acc.has_nullable || name_acc.has_nullable,
                            has_contextual_predef: base_acc.has_contextual_predef
                                || name_acc.has_contextual_predef,
                            confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                            shape: attach_qualifier_to_shape(base_acc.shape, name_acc.shape),
                        };
                    }
                }
            }
            NormTypeAcc {
                src: format!("{alias_str}::{}", name_acc.src),
                col: format!("{alias_str}::{}", name_acc.col),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: name_acc.has_dynamic,
                has_nullable: name_acc.has_nullable,
                has_contextual_predef: name_acc.has_contextual_predef,
                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                shape: attach_alias_to_shape(alias_str, name_acc.shape),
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
                    col: raw.clone(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Raw(raw),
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
                    scope,
                    index,
                    depth,
                )
            } else {
                let v = clean_text_no_comments(qual_node, source).replace(' ', "");
                if qual_node.kind() == "identifier"
                    && depth < 4
                    && !scope.is_name_shadowed_locally(&v, index)
                {
                    if let Some(ae) = scope.using_aliases.get(&v) {
                        if !ae.target_node.has_error() {
                            let alias_scope = CsLexicalScope {
                                namespace_path: ae.alias_ns_scope.clone(),
                                ..Default::default()
                            };
                            let exp = normalize_csharp_type_node(
                                ae.target_node,
                                source,
                                &[],
                                &[],
                                &alias_scope,
                                index,
                                depth + 1,
                            );
                            NormTypeAcc {
                                src: v,
                                col: exp.col,
                                is_predef_val: false,
                                is_predef_ref: false,
                                has_dynamic: exp.has_dynamic,
                                has_nullable: exp.has_nullable,
                                has_contextual_predef: exp.has_contextual_predef,
                                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                                shape: exp.shape,
                            }
                        } else {
                            NormTypeAcc {
                                src: v.clone(),
                                col: v.clone(),
                                is_predef_val: false,
                                is_predef_ref: false,
                                has_dynamic: false,
                                has_nullable: false,
                                has_contextual_predef: false,
                                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                                shape: CsTypeCollisionShape::UnresolvedAlias(v),
                            }
                        }
                    } else {
                        NormTypeAcc {
                            src: v.clone(),
                            col: v.clone(),
                            is_predef_val: false,
                            is_predef_ref: false,
                            has_dynamic: false,
                            has_nullable: false,
                            has_contextual_predef: false,
                            confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                            shape: CsTypeCollisionShape::Named {
                                alias: None,
                                qualifier: None,
                                name: v,
                            },
                        }
                    }
                } else {
                    NormTypeAcc {
                        src: v.clone(),
                        col: v.clone(),
                        is_predef_val: false,
                        is_predef_ref: false,
                        has_dynamic: false,
                        has_nullable: false,
                        has_contextual_predef: false,
                        confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                        shape: CsTypeCollisionShape::Named {
                            alias: None,
                            qualifier: None,
                            name: v,
                        },
                    }
                }
            };
            let name_acc = if name_node.kind() == "generic_name" {
                normalize_csharp_type_node(
                    name_node,
                    source,
                    type_scopes,
                    method_tparams,
                    scope,
                    index,
                    depth,
                )
            } else {
                let v = clean_text_no_comments(name_node, source).replace(' ', "");
                NormTypeAcc {
                    src: v.clone(),
                    col: v.clone(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Named {
                        alias: None,
                        qualifier: None,
                        name: v,
                    },
                }
            };

            let is_proven_global_system =
                qual_acc.src == "global::System" && !scope.is_global_system_shadowed(index);
            if is_proven_global_system {
                if name_node.kind() != "generic_name" {
                    if let Some(kw) = system_type_to_predefined_keyword(&name_acc.src) {
                        return NormTypeAcc {
                            src: kw.to_string(),
                            col: kw.to_string(),
                            is_predef_val: is_predefined_value_keyword(kw),
                            is_predef_ref: is_predefined_ref_keyword(kw),
                            has_dynamic: false,
                            has_nullable: false,
                            has_contextual_predef: false,
                            confidence: CsTypeIdentityConfidence::Proven,
                            shape: CsTypeCollisionShape::Predef(kw.to_string()),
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
                            scope,
                            index,
                            depth,
                        );
                        let (col, shape) = if inner.is_predef_val {
                            (
                                format!("{}?", inner.col),
                                CsTypeCollisionShape::NullablePredef(inner.col.clone()),
                            )
                        } else {
                            (inner.col.clone(), inner.shape.clone())
                        };
                        return NormTypeAcc {
                            src: format!("{}?", inner.src),
                            col,
                            is_predef_val: false,
                            is_predef_ref: false,
                            has_dynamic: inner.has_dynamic,
                            has_nullable: true,
                            has_contextual_predef: inner.has_contextual_predef,
                            confidence: inner.confidence,
                            shape,
                        };
                    }
                }
            }

            let is_potential_system = (qual_acc.col == "System"
                && !scope.is_unqualified_system_shadowed(index))
                || (qual_acc.col == "global::System" && !scope.is_global_system_shadowed(index));
            if is_potential_system {
                let physical_src = format!("{}.{}", qual_acc.src, name_acc.src);
                if name_node.kind() != "generic_name" {
                    if let Some(kw) = system_type_to_predefined_keyword(&name_acc.src) {
                        return NormTypeAcc {
                            src: physical_src,
                            col: kw.to_string(),
                            is_predef_val: is_predefined_value_keyword(kw),
                            is_predef_ref: is_predefined_ref_keyword(kw),
                            has_dynamic: false,
                            has_nullable: false,
                            has_contextual_predef: true,
                            confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                            shape: CsTypeCollisionShape::Predef(kw.to_string()),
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
                            scope,
                            index,
                            depth,
                        );
                        let (col, shape) = if inner.is_predef_val {
                            (
                                format!("{}?", inner.col),
                                CsTypeCollisionShape::NullablePredef(inner.col.clone()),
                            )
                        } else {
                            (inner.col.clone(), inner.shape.clone())
                        };
                        return NormTypeAcc {
                            src: format!("{}.Nullable<{}>", qual_acc.src, inner.src),
                            col,
                            is_predef_val: false,
                            is_predef_ref: false,
                            has_dynamic: inner.has_dynamic,
                            has_nullable: true,
                            has_contextual_predef: true,
                            confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                            shape,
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
                has_contextual_predef: qual_acc.has_contextual_predef || name_acc.has_contextual_predef,
                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                shape: attach_qualifier_to_shape(qual_acc.shape, name_acc.shape),
            }
        }
        "generic_name" => {
            let mut base_name = String::new();
            let mut arg_srcs = Vec::new();
            let mut arg_cols = Vec::new();
            let mut arg_shapes = Vec::new();
            let mut has_dynamic = false;
            let mut has_nullable = false;
            let mut has_contextual_predef = false;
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
                                scope,
                                index,
                                depth,
                            );
                            has_dynamic |= nt.has_dynamic;
                            has_nullable |= nt.has_nullable;
                            has_contextual_predef |= nt.has_contextual_predef;
                            arg_srcs.push(nt.src);
                            arg_cols.push(nt.col);
                            arg_shapes.push(nt.shape);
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
                has_contextual_predef,
                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                shape: CsTypeCollisionShape::Generic {
                    alias: None,
                    qualifier: None,
                    name: base_name,
                    args: arg_shapes,
                },
            }
        }
        "array_type" => {
            let elem = node.child_by_field_name("type").map(|t| {
                normalize_csharp_type_node(
                    t,
                    source,
                    type_scopes,
                    method_tparams,
                    scope,
                    index,
                    depth,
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
                    has_contextual_predef: e.has_contextual_predef,
                    confidence: e.confidence,
                    shape: CsTypeCollisionShape::Array {
                        elem: Box::new(e.shape),
                        ranks: rank_suffix,
                    },
                },
                None => NormTypeAcc {
                    src: rank_suffix.clone(),
                    col: rank_suffix.clone(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Raw(rank_suffix),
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
                        scope,
                        index,
                        depth,
                    )
                });
            match inner {
                Some(i) => {
                    let (col, shape, confidence) = if i.is_predef_val {
                        (
                            format!("{}?", i.col),
                            CsTypeCollisionShape::NullablePredef(i.col.clone()),
                            i.confidence,
                        )
                    } else {
                        (
                            i.col.clone(),
                            i.shape.clone(),
                            CsTypeIdentityConfidence::UnresolvedContextual,
                        )
                    };
                    NormTypeAcc {
                        src: format!("{}?", i.src),
                        col,
                        is_predef_val: false,
                        is_predef_ref: false,
                        has_dynamic: i.has_dynamic,
                        has_nullable: true,
                        has_contextual_predef: i.has_contextual_predef,
                        confidence,
                        shape,
                    }
                }
                None => NormTypeAcc {
                    src: "?".to_string(),
                    col: "?".to_string(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: true,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Raw("?".to_string()),
                },
            }
        }
        "tuple_type" => {
            let mut elems_src = Vec::new();
            let mut elems_col = Vec::new();
            let mut elems_shape = Vec::new();
            let mut has_dynamic = false;
            let mut has_nullable = false;
            let mut has_contextual_predef = false;
            let mut all_proven = true;
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                if ch.kind() == "tuple_element" {
                    if let Some(ty_node) = ch.child_by_field_name("type") {
                        let nt = normalize_csharp_type_node(
                            ty_node,
                            source,
                            type_scopes,
                            method_tparams,
                            scope,
                            index,
                            depth,
                        );
                        has_dynamic |= nt.has_dynamic;
                        has_nullable |= nt.has_nullable;
                        has_contextual_predef |= nt.has_contextual_predef;
                        if nt.confidence != CsTypeIdentityConfidence::Proven {
                            all_proven = false;
                        }
                        elems_src.push(nt.src);
                        elems_col.push(nt.col);
                        elems_shape.push(nt.shape);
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
                has_contextual_predef,
                confidence: if all_proven {
                    CsTypeIdentityConfidence::Proven
                } else {
                    CsTypeIdentityConfidence::UnresolvedContextual
                },
                shape: CsTypeCollisionShape::Tuple(elems_shape),
            }
        }
        "scoped_type" => match node.child_by_field_name("type") {
            Some(t) => normalize_csharp_type_node(
                t,
                source,
                type_scopes,
                method_tparams,
                scope,
                index,
                depth,
            ),
            None => NormTypeAcc {
                src: String::new(),
                col: String::new(),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: false,
                has_nullable: false,
                has_contextual_predef: false,
                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                shape: CsTypeCollisionShape::Raw(String::new()),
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
                    scope,
                    index,
                    depth,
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
                    has_contextual_predef: i.has_contextual_predef,
                    confidence: i.confidence,
                    shape: CsTypeCollisionShape::Ref {
                        readonly: is_readonly,
                        elem: Box::new(i.shape),
                    },
                },
                None => NormTypeAcc {
                    src: prefix.trim().to_string(),
                    col: prefix.trim().to_string(),
                    is_predef_val: false,
                    is_predef_ref: false,
                    has_dynamic: false,
                    has_nullable: false,
                    has_contextual_predef: false,
                    confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                    shape: CsTypeCollisionShape::Raw(prefix.trim().to_string()),
                },
            }
        }
        _ => {
            let raw = clean_text_no_comments(node, source);
            NormTypeAcc {
                src: raw.clone(),
                col: raw.clone(),
                is_predef_val: false,
                is_predef_ref: false,
                has_dynamic: false,
                has_nullable: false,
                has_contextual_predef: false,
                confidence: CsTypeIdentityConfidence::UnresolvedContextual,
                shape: CsTypeCollisionShape::Raw(raw),
            }
        }
    }
}

fn build_type_spec_with_contextual_predef<'a>(
    node: Node<'a>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    scope: &CsLexicalScope<'a>,
    index: &FileLocalTypeIndex,
) -> (CsTypeSpec, bool) {
    let raw_spelling = clean_text_no_comments(node, source);
    let acc = normalize_csharp_type_node(node, source, type_scopes, method_tparams, scope, index, 0);
    (
        CsTypeSpec {
            normalized_source: acc.src,
            semantic_collision_norm: acc.col,
            raw_spelling,
            is_predefined_value_type: acc.is_predef_val,
            is_predefined_ref_type: acc.is_predef_ref,
            contains_dynamic: acc.has_dynamic,
            contains_nullable_annotation: acc.has_nullable,
            identity_confidence: acc.confidence,
            collision_shape: acc.shape,
        },
        acc.has_contextual_predef,
    )
}

fn build_type_spec<'a>(
    node: Node<'a>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    scope: &CsLexicalScope<'a>,
    index: &FileLocalTypeIndex,
) -> CsTypeSpec {
    build_type_spec_with_contextual_predef(node, source, type_scopes, method_tparams, scope, index).0
}

fn flatten_qual_chain<'a>(
    mut shape: &'a CsTypeCollisionShape,
) -> Option<(Option<&'a str>, Vec<&'a str>)> {
    let mut parts: Vec<&'a str> = Vec::new();
    let mut root_alias: Option<&'a str> = None;
    loop {
        match shape {
            CsTypeCollisionShape::Named {
                alias,
                qualifier,
                name,
            } => {
                parts.push(name.as_str());
                if alias.is_some() {
                    root_alias = alias.as_deref();
                }
                match qualifier {
                    Some(q) => shape = q,
                    None => break,
                }
            }
            _ => return None,
        }
    }
    parts.reverse();
    Some((root_alias, parts))
}

fn strip_global_root(shape: &CsTypeCollisionShape) -> CsTypeCollisionShape {
    use CsTypeCollisionShape as S;
    match shape {
        S::Named {
            alias,
            qualifier,
            name,
        } => {
            let new_alias = if alias.as_deref() == Some("global") {
                None
            } else {
                alias.clone()
            };
            let new_q = qualifier.as_ref().map(|q| Box::new(strip_global_root(q)));
            S::Named {
                alias: new_alias,
                qualifier: new_q,
                name: name.clone(),
            }
        }
        S::Generic {
            alias,
            qualifier,
            name,
            args,
        } => {
            let new_alias = if alias.as_deref() == Some("global") {
                None
            } else {
                alias.clone()
            };
            let new_q = qualifier.as_ref().map(|q| Box::new(strip_global_root(q)));
            S::Generic {
                alias: new_alias,
                qualifier: new_q,
                name: name.clone(),
                args: args.clone(),
            }
        }
        other => other.clone(),
    }
}

fn strip_ns_from_chain(
    shape: &CsTypeCollisionShape,
    segs: &[&str],
) -> (bool, Option<CsTypeCollisionShape>) {
    use CsTypeCollisionShape as S;
    match shape {
        S::Named {
            alias: None,
            qualifier: None,
            name,
        } => {
            if segs == [name.as_str()] {
                (true, None)
            } else {
                (false, None)
            }
        }
        S::Named {
            alias: None,
            qualifier: Some(q),
            name,
        } => {
            let (matched_q, rest_q) = strip_ns_from_chain(q, segs);
            if matched_q {
                return (
                    true,
                    Some(S::Named {
                        alias: None,
                        qualifier: rest_q.map(Box::new),
                        name: name.clone(),
                    }),
                );
            }
            if segs.len() > 1 && segs.last() == Some(&name.as_str()) {
                let (matched_prefix, rest_prefix) = strip_ns_from_chain(q, &segs[..segs.len() - 1]);
                if matched_prefix && rest_prefix.is_none() {
                    return (true, None);
                }
            }
            (false, None)
        }
        S::Generic {
            alias: None,
            qualifier: Some(q),
            name,
            args,
        } => {
            let (matched_q, rest_q) = strip_ns_from_chain(q, segs);
            if matched_q {
                return (
                    true,
                    Some(S::Generic {
                        alias: None,
                        qualifier: rest_q.map(Box::new),
                        name: name.clone(),
                        args: args.clone(),
                    }),
                );
            }
            (false, None)
        }
        _ => (false, None),
    }
}

fn strip_leading_ns_prefix(shape: &CsTypeCollisionShape, ns: &str) -> Option<CsTypeCollisionShape> {
    let segs: Vec<&str> = ns.split('.').collect();
    if segs.is_empty() {
        return None;
    }
    let (matched, rest) = strip_ns_from_chain(shape, &segs);
    if matched {
        rest
    } else {
        None
    }
}

const MAX_COLLISION_DEPTH: u8 = 8;
const MAX_COLLISION_STEPS: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CsCollisionCmp {
    ProvenDistinct,
    MayCollide,
    IndeterminateBudgetExhausted,
}

impl CsCollisionCmp {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::ProvenDistinct, _) | (_, Self::ProvenDistinct) => Self::ProvenDistinct,
            (Self::IndeterminateBudgetExhausted, _) | (_, Self::IndeterminateBudgetExhausted) => {
                Self::IndeterminateBudgetExhausted
            }
            (Self::MayCollide, Self::MayCollide) => Self::MayCollide,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::MayCollide, _) | (_, Self::MayCollide) => Self::MayCollide,
            (Self::IndeterminateBudgetExhausted, _) | (_, Self::IndeterminateBudgetExhausted) => {
                Self::IndeterminateBudgetExhausted
            }
            (Self::ProvenDistinct, Self::ProvenDistinct) => Self::ProvenDistinct,
        }
    }

    fn fails_closed_collides(self) -> bool {
        !matches!(self, Self::ProvenDistinct)
    }
}

fn prefix_shapes_equal(
    a: &CsTypeCollisionShape,
    b: &CsTypeCollisionShape,
    ctx: &CsScopeCollisionCtx,
    depth: u8,
    steps: &mut u32,
) -> CsCollisionCmp {
    use CsTypeCollisionShape as S;
    if depth > MAX_COLLISION_DEPTH || *steps >= MAX_COLLISION_STEPS {
        return CsCollisionCmp::IndeterminateBudgetExhausted;
    }
    *steps += 1;
    match (a, b) {
        (
            S::Named {
                alias: None,
                qualifier: qa,
                name: na,
            },
            S::Named {
                alias: None,
                qualifier: qb,
                name: nb,
            },
        ) => {
            if na != nb {
                return CsCollisionCmp::ProvenDistinct;
            }
            match (qa, qb) {
                (None, None) => CsCollisionCmp::MayCollide,
                (Some(xa), Some(xb)) => prefix_shapes_equal(xa, xb, ctx, depth + 1, steps),
                _ => CsCollisionCmp::ProvenDistinct,
            }
        }
        (
            S::Generic {
                alias: None,
                qualifier: qa,
                name: na,
                args: args_a,
            },
            S::Generic {
                alias: None,
                qualifier: qb,
                name: nb,
                args: args_b,
            },
        ) => {
            if na != nb || args_a.len() != args_b.len() {
                return CsCollisionCmp::ProvenDistinct;
            }
            let mut res = match (qa, qb) {
                (None, None) => CsCollisionCmp::MayCollide,
                (Some(xa), Some(xb)) => prefix_shapes_equal(xa, xb, ctx, depth + 1, steps),
                _ => CsCollisionCmp::ProvenDistinct,
            };
            if res == CsCollisionCmp::ProvenDistinct {
                return CsCollisionCmp::ProvenDistinct;
            }
            for (xa, xb) in args_a.iter().zip(args_b.iter()) {
                res = res.and(shapes_may_collide_inner(xa, xb, ctx, depth + 1, steps));
                if res == CsCollisionCmp::ProvenDistinct {
                    return CsCollisionCmp::ProvenDistinct;
                }
            }
            res
        }
        _ => CsCollisionCmp::ProvenDistinct,
    }
}

fn qualifier_matches_in_scope(
    q: &CsTypeCollisionShape,
    ctx: &CsScopeCollisionCtx,
    member_name: &str,
    depth: u8,
    steps: &mut u32,
) -> CsCollisionCmp {
    if depth > MAX_COLLISION_DEPTH || *steps >= MAX_COLLISION_STEPS {
        return CsCollisionCmp::IndeterminateBudgetExhausted;
    }
    *steps += 1;
    let q_clean = strip_global_root(q);
    let mut candidates = vec![q_clean.clone()];
    for ns in &ctx.ns_prefixes {
        if let Some(stripped) = strip_leading_ns_prefix(&q_clean, ns) {
            candidates.push(stripped);
        }
    }

    let mut res = CsCollisionCmp::ProvenDistinct;
    for (k, enc) in ctx.enclosing_types.iter().enumerate().rev() {
        let shadowed_by_inner = ctx.enclosing_types[k + 1..]
            .iter()
            .any(|inner| inner.declared_nested.contains(member_name));
        if shadowed_by_inner {
            continue;
        }
        for cand in &candidates {
            for ps in &enc.suffix_shapes {
                res = res.or(prefix_shapes_equal(cand, ps, ctx, depth + 1, steps));
                if res == CsCollisionCmp::MayCollide {
                    return CsCollisionCmp::MayCollide;
                }
            }
        }
    }

    let shadowed_by_enclosing = ctx
        .enclosing_types
        .iter()
        .any(|t| t.declared_nested.contains(member_name));
    if !shadowed_by_enclosing {
        if let Some((_root_alias, parts)) = flatten_qual_chain(&q_clean) {
            let joined = parts.join(".");
            if ctx.ns_prefixes.iter().any(|p| p == &joined) {
                return CsCollisionCmp::MayCollide;
            }
        }
    }
    res
}

fn shapes_may_collide_cmp(
    a: &CsTypeCollisionShape,
    b: &CsTypeCollisionShape,
    ctx: &CsScopeCollisionCtx,
) -> CsCollisionCmp {
    let mut steps = 0u32;
    shapes_may_collide_inner(a, b, ctx, 0, &mut steps)
}

fn shapes_may_collide_inner(
    a: &CsTypeCollisionShape,
    b: &CsTypeCollisionShape,
    ctx: &CsScopeCollisionCtx,
    depth: u8,
    steps: &mut u32,
) -> CsCollisionCmp {
    use CsTypeCollisionShape as S;
    if depth > MAX_COLLISION_DEPTH || *steps >= MAX_COLLISION_STEPS {
        return CsCollisionCmp::IndeterminateBudgetExhausted;
    }
    *steps += 1;
    if matches!(a, S::UnresolvedAlias(_)) || matches!(b, S::UnresolvedAlias(_)) {
        return CsCollisionCmp::MayCollide;
    }
    match (a, b) {
        (S::Predef(ka), S::Predef(kb)) => {
            if ka == kb {
                CsCollisionCmp::MayCollide
            } else {
                CsCollisionCmp::ProvenDistinct
            }
        }
        (S::NullablePredef(ka), S::NullablePredef(kb)) => {
            if ka == kb {
                CsCollisionCmp::MayCollide
            } else {
                CsCollisionCmp::ProvenDistinct
            }
        }
        (S::Predef(_), S::NullablePredef(_)) | (S::NullablePredef(_), S::Predef(_)) => {
            CsCollisionCmp::ProvenDistinct
        }
        (S::Binder(ba), S::Binder(bb)) => {
            if ba == bb {
                CsCollisionCmp::MayCollide
            } else {
                CsCollisionCmp::ProvenDistinct
            }
        }
        (S::Binder(_), _) | (_, S::Binder(_)) => CsCollisionCmp::ProvenDistinct,
        (S::Array { elem: ea, ranks: ra }, S::Array { elem: eb, ranks: rb }) => {
            if ra != rb {
                CsCollisionCmp::ProvenDistinct
            } else {
                shapes_may_collide_inner(ea, eb, ctx, depth + 1, steps)
            }
        }
        (S::Tuple(ta), S::Tuple(tb)) => {
            if ta.len() != tb.len() {
                return CsCollisionCmp::ProvenDistinct;
            }
            let mut res = CsCollisionCmp::MayCollide;
            for (x, y) in ta.iter().zip(tb.iter()) {
                res = res.and(shapes_may_collide_inner(x, y, ctx, depth + 1, steps));
                if res == CsCollisionCmp::ProvenDistinct {
                    return CsCollisionCmp::ProvenDistinct;
                }
            }
            res
        }
        (S::Ref { elem: ea, .. }, S::Ref { elem: eb, .. }) => {
            shapes_may_collide_inner(ea, eb, ctx, depth + 1, steps)
        }
        (S::Predef(kw), other) | (other, S::Predef(kw)) => {
            if let Some((Some(al), parts)) = flatten_qual_chain(other) {
                if al != "global" && parts.len() == 2 && parts[0] == "System" {
                    return if system_type_to_predefined_keyword(parts[1]) == Some(kw.as_str()) {
                        CsCollisionCmp::MayCollide
                    } else {
                        CsCollisionCmp::ProvenDistinct
                    };
                }
            }
            CsCollisionCmp::ProvenDistinct
        }
        (
            S::NullablePredef(kw),
            S::Generic {
                alias: _,
                qualifier: Some(q),
                name,
                args,
            },
        )
        | (
            S::Generic {
                alias: _,
                qualifier: Some(q),
                name,
                args,
            },
            S::NullablePredef(kw),
        ) => {
            if name == "Nullable" && args.len() == 1 {
                if let Some((Some(al), parts)) = flatten_qual_chain(q) {
                    if al != "global" && parts == ["System"] {
                        return shapes_may_collide_inner(
                            &args[0],
                            &S::Predef(kw.clone()),
                            ctx,
                            depth + 1,
                            steps,
                        );
                    }
                }
            }
            CsCollisionCmp::ProvenDistinct
        }
        (
            S::Named {
                alias: aa,
                qualifier: qa,
                name: na,
            },
            S::Named {
                alias: ab,
                qualifier: qb,
                name: nb,
            },
        ) => {
            if na != nb {
                CsCollisionCmp::ProvenDistinct
            } else {
                qualifiers_may_collide(aa, qa, ab, qb, ctx, na, depth + 1, steps)
            }
        }
        (
            S::Generic {
                alias: aa,
                qualifier: qa,
                name: na,
                args: args_a,
            },
            S::Generic {
                alias: ab,
                qualifier: qb,
                name: nb,
                args: args_b,
            },
        ) => {
            if na != nb || args_a.len() != args_b.len() {
                return CsCollisionCmp::ProvenDistinct;
            }
            let mut res = qualifiers_may_collide(aa, qa, ab, qb, ctx, na, depth + 1, steps);
            if res == CsCollisionCmp::ProvenDistinct {
                return CsCollisionCmp::ProvenDistinct;
            }
            for (xa, xb) in args_a.iter().zip(args_b.iter()) {
                res = res.and(shapes_may_collide_inner(xa, xb, ctx, depth + 1, steps));
                if res == CsCollisionCmp::ProvenDistinct {
                    return CsCollisionCmp::ProvenDistinct;
                }
            }
            res
        }
        (S::Raw(ra), S::Raw(rb)) => {
            if ra == rb {
                CsCollisionCmp::MayCollide
            } else {
                CsCollisionCmp::ProvenDistinct
            }
        }
        _ => CsCollisionCmp::ProvenDistinct,
    }
}

#[allow(clippy::too_many_arguments)]
fn qualifiers_may_collide(
    _aa: &Option<String>,
    qa: &Option<Box<CsTypeCollisionShape>>,
    _ab: &Option<String>,
    qb: &Option<Box<CsTypeCollisionShape>>,
    ctx: &CsScopeCollisionCtx,
    member_name: &str,
    depth: u8,
    steps: &mut u32,
) -> CsCollisionCmp {
    if depth > MAX_COLLISION_DEPTH || *steps >= MAX_COLLISION_STEPS {
        return CsCollisionCmp::IndeterminateBudgetExhausted;
    }
    *steps += 1;
    match (qa, qb) {
        (None, None) => CsCollisionCmp::MayCollide,
        (Some(q), None) | (None, Some(q)) => {
            qualifier_matches_in_scope(q, ctx, member_name, depth + 1, steps)
        }
        (Some(xa), Some(xb)) => {
            let mut res = shapes_may_collide_inner(xa, xb, ctx, depth + 1, steps);
            if res == CsCollisionCmp::MayCollide {
                return CsCollisionCmp::MayCollide;
            }
            let xa_clean = strip_global_root(xa);
            let xb_clean = strip_global_root(xb);
            for ns in &ctx.ns_prefixes {
                if let Some(sa) = strip_leading_ns_prefix(&xa_clean, ns) {
                    res = res.or(shapes_may_collide_inner(&sa, &xb_clean, ctx, depth + 1, steps));
                    if res == CsCollisionCmp::MayCollide {
                        return CsCollisionCmp::MayCollide;
                    }
                }
                if let Some(sb) = strip_leading_ns_prefix(&xb_clean, ns) {
                    res = res.or(shapes_may_collide_inner(&xa_clean, &sb, ctx, depth + 1, steps));
                    if res == CsCollisionCmp::MayCollide {
                        return CsCollisionCmp::MayCollide;
                    }
                }
            }
            res
        }
    }
}

fn merge_collision_ctxs(a: &CsScopeCollisionCtx, b: &CsScopeCollisionCtx) -> CsScopeCollisionCtx {
    let mut ns_prefixes = a.ns_prefixes.clone();
    for p in &b.ns_prefixes {
        if !ns_prefixes.iter().any(|x| x == p) {
            ns_prefixes.push(p.clone());
        }
    }
    CsScopeCollisionCtx {
        ns_prefixes,
        enclosing_types: a.enclosing_types.clone(),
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
        mods.has_explicit_visibility = true;
    } else if has_public {
        mods.visibility = CsVisibility::Public;
        mods.has_explicit_visibility = true;
    } else if has_protected && has_internal {
        mods.visibility = CsVisibility::ProtectedInternal;
        mods.has_explicit_visibility = true;
    } else if has_private && has_protected {
        mods.visibility = CsVisibility::PrivateProtected;
        mods.has_explicit_visibility = true;
    } else if has_protected {
        mods.visibility = CsVisibility::Protected;
        mods.has_explicit_visibility = true;
    } else if has_internal {
        mods.visibility = CsVisibility::Internal;
        mods.has_explicit_visibility = true;
    } else if has_private {
        mods.visibility = CsVisibility::Private;
        mods.has_explicit_visibility = true;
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

fn empty_type_spec() -> CsTypeSpec {
    CsTypeSpec {
        normalized_source: String::new(),
        semantic_collision_norm: String::new(),
        raw_spelling: String::new(),
        is_predefined_value_type: false,
        is_predefined_ref_type: false,
        contains_dynamic: false,
        contains_nullable_annotation: false,
        identity_confidence: CsTypeIdentityConfidence::UnresolvedContextual,
        collision_shape: CsTypeCollisionShape::Raw(String::new()),
    }
}

fn extract_parameters<'a>(
    plist_opt: Option<Node<'a>>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    scope: &CsLexicalScope<'a>,
    index: &FileLocalTypeIndex,
) -> Vec<CsParamSpec> {
    let Some(plist) = plist_opt else {
        return Vec::new();
    };
    let mut cur = plist.walk();
    let children: Vec<Node<'a>> = plist.children(&mut cur).collect();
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
                Some(tn) => build_type_spec(tn, source, type_scopes, method_tparams, scope, index),
                None => empty_type_spec(),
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
            let mut type_node: Option<Node<'a>> = None;
            let mut name_node: Option<Node<'a>> = None;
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
                let ty = build_type_spec(tn, source, type_scopes, method_tparams, scope, index);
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

fn extract_explicit_interface<'a>(
    node: Node<'a>,
    source: &[u8],
    type_scopes: &[Vec<String>],
    method_tparams: &[String],
    scope: &CsLexicalScope<'a>,
    index: &FileLocalTypeIndex,
) -> Option<CsTypeSpec> {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "explicit_interface_specifier" {
            let mut sub_cur = ch.walk();
            let t_node_opt = ch
                .children(&mut sub_cur)
                .find(|n| n.is_named() && n.kind() != "comment");
            if let Some(t_node) = t_node_opt {
                let spec = build_type_spec(t_node, source, type_scopes, method_tparams, scope, index);
                if !spec.normalized_source.is_empty() {
                    return Some(spec);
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
    type_index: FileLocalTypeIndex,
    usings: Vec<CsUsingDirective>,
    has_extern_alias: bool,
    has_top_level_statements: bool,
    has_conditional_compilation: bool,
    conditional_region_lines: Vec<u32>,
    raw_symbols: Vec<CsSymbol>,
    symbol_scope_ctxs: Vec<CsScopeCollisionCtx>,
    sig_candidates: Vec<SigCandidate>,
    heritage: Vec<CsHeritageSpec>,
    heritage_specs: Vec<CsTypeSpec>,
    heritage_has_contextual_predef: Vec<bool>,
    scope_barriers: Vec<CsScopeBarrier>,
}

fn record_conditional_region(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    owner_symbol_idx: Option<usize>,
) {
    ctx.has_conditional_compilation = true;
    let line = node.start_position().row as u32 + 1;
    ctx.conditional_region_lines.push(line);
    ctx.scope_barriers.push(CsScopeBarrier {
        owner_symbol_idx,
        enclosing_symbol: None,
        kind: "preproc_conditional".to_string(),
        bound_names: Vec::new(),
        line,
    });
}

fn scan_body_barriers(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    owner_symbol_idx: usize,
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
                    owner_symbol_idx: Some(owner_symbol_idx),
                    enclosing_symbol: None,
                    kind: "local_function".to_string(),
                    bound_names: bname.into_iter().collect(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "lambda_expression" => {
                ctx.scope_barriers.push(CsScopeBarrier {
                    owner_symbol_idx: Some(owner_symbol_idx),
                    enclosing_symbol: None,
                    kind: "lambda_expression".to_string(),
                    bound_names: Vec::new(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "anonymous_method_expression" => {
                ctx.scope_barriers.push(CsScopeBarrier {
                    owner_symbol_idx: Some(owner_symbol_idx),
                    enclosing_symbol: None,
                    kind: "anonymous_method".to_string(),
                    bound_names: Vec::new(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "query_expression" => {
                ctx.scope_barriers.push(CsScopeBarrier {
                    owner_symbol_idx: Some(owner_symbol_idx),
                    enclosing_symbol: None,
                    kind: "linq_query".to_string(),
                    bound_names: Vec::new(),
                    line: n.start_position().row as u32 + 1,
                });
            }
            "preproc_if" | "preproc_elif" | "preproc_else" => {
                record_conditional_region(ctx, n, Some(owner_symbol_idx));
            }
            _ => {}
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn collect_using_into_scope<'a>(
    node: Node<'a>,
    source: &[u8],
    ns_scope: Option<&str>,
    scope: &mut CsLexicalScope<'a>,
) -> CsUsingDirective {
    let mut is_global = false;
    let mut is_static = false;
    let mut alias = node
        .child_by_field_name("name")
        .map(|n| node_text(n, source).trim().to_string())
        .filter(|s| !s.is_empty());

    let mut target_node: Option<Node<'a>> = None;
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

    if let Some(ref alias_name) = alias {
        if !is_unsupported_alias {
            if let Some(tn) = target_node {
                scope.using_aliases.insert(
                    alias_name.clone(),
                    UsingAliasEntry {
                        target_node: tn,
                        raw_target: raw_target.clone(),
                        alias_ns_scope: ns_scope.map(ToString::to_string),
                    },
                );
            }
        }
    } else if !is_static && !raw_target.is_empty() && !scope.using_namespaces.contains(&raw_target) {
        scope.using_namespaces.push(raw_target.clone());
    } else if is_static && !raw_target.is_empty() && !scope.using_static_types.contains(&raw_target) {
        scope.using_static_types.push(raw_target.clone());
    }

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
    scope: &CsLexicalScope<'a>,
    owner_type_symbol_idx: Option<usize>,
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
    let body_opt = node.child_by_field_name("body");
    let member_scope =
        scope.child_scope_for_type(raw_name, next_scopes.len() - 1, arity, body_opt, ctx.source);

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
    let primary_constructor_params = extract_parameters(
        primary_plist,
        ctx.source,
        &next_scopes,
        &[],
        &member_scope,
        &ctx.type_index,
    );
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

    let type_idx = ctx.raw_symbols.len();
    let mut has_conditional_members = false;
    let mut has_unsupported_members = false;
    let is_partial_flag = mods.is_partial;
    let is_file_local_flag = mods.is_file_local;

    ctx.raw_symbols.push(CsSymbol {
        key: key.clone(),
        owner_type_symbol_idx,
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
        explicit_interface_spec: None,
        modifiers: mods,
        type_params,
        type_meta: Some(CsTypeMeta {
            type_kind,
            namespace_name: ns_opt.map(ToString::to_string),
            type_path_with_arity: type_path_with_arity.clone(),
            logical_fqn_with_arity: logical_fqn.clone(),
            generic_arity: arity as u8,
            is_partial: is_partial_flag,
            is_file_local: is_file_local_flag,
            has_primary_constructor,
            primary_constructor_params: primary_constructor_params.clone(),
            has_conditional_members: false,
            has_unsupported_members: false,
            decl_conflict: CsTypeDeclConflict::Unique,
        }),
        callable: None,
        member_type: None,
        semantic_collision_detected: false,
    });
    ctx.symbol_scope_ctxs.push(scope.collision_ctx());
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            ctx.raw_symbols[type_idx].container.clone(),
            ctx.raw_symbols[type_idx].name.clone(),
            ctx.raw_symbols[type_idx].kind.clone(),
        ),
        always_hash: false,
        full_sig: logical_fqn.clone(),
    });

    // Extract base_list heritage bound to physical type_idx
    let mut bl_cur = node.walk();
    for ch in node.children(&mut bl_cur) {
        if ch.kind() == "base_list" {
            let mut base_list_index = 0usize;
            let mut bc = ch.walk();
            for bch in ch.children(&mut bc) {
                if !bch.is_named() || bch.kind() == "comment" {
                    continue;
                }
                let is_primary_ctor_base = bch.kind() == "primary_constructor_base_type";
                let target_node = if is_primary_ctor_base {
                    bch.child_by_field_name("type")
                } else {
                    Some(bch)
                };
                if let Some(tn) = target_node {
                    let t_str = clean_text_no_comments(tn, ctx.source).replace(' ', "");
                    if !t_str.is_empty() {
                        let (target_spec, has_ctx_predef) = build_type_spec_with_contextual_predef(
                            tn,
                            ctx.source,
                            &next_scopes,
                            &[],
                            scope,
                            &ctx.type_index,
                        );
                        ctx.heritage.push(CsHeritageSpec {
                            owner_symbol_idx: type_idx,
                            owner_canonical_key: String::new(),
                            owner_qualified_name: type_path_with_arity.clone(),
                            owner_logical_fqn: logical_fqn.clone(),
                            target_type: t_str,
                            base_list_index,
                            is_primary_ctor_base,
                            line: bch.start_position().row as u32 + 1,
                        });
                        ctx.heritage_specs.push(target_spec);
                        ctx.heritage_has_contextual_predef.push(has_ctx_predef);
                        base_list_index += 1;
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
            owner_symbol_idx: Some(type_idx),
            enclosing_symbol: None,
            kind: "primary_constructor_params".to_string(),
            bound_names,
            line: primary_plist.map_or(node.start_position().row as u32 + 1, |p| {
                p.start_position().row as u32 + 1
            }),
        });
    }

    let member_container = Some(logical_fqn.clone());
    let member_default_vis = if matches!(type_kind, CsTypeKind::Interface | CsTypeKind::Enum) {
        CsVisibility::Public
    } else {
        CsVisibility::Private
    };

    if let Some(body) = body_opt {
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
                        &member_scope,
                        Some(type_idx),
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
                        &member_scope,
                        type_idx,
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
                        &member_scope,
                        type_idx,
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
                        &member_scope,
                        type_idx,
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
                        &member_scope,
                        type_idx,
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
                        &member_scope,
                        type_idx,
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
                                owner_type_symbol_idx: Some(type_idx),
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
                                explicit_interface_spec: None,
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
                            ctx.symbol_scope_ctxs
                                .push(member_scope.collision_ctx());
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
                        owner_symbol_idx: Some(type_idx),
                        enclosing_symbol: None,
                        kind: ch.kind().to_string(),
                        bound_names: Vec::new(),
                        line: ch.start_position().row as u32 + 1,
                    });
                }
                "preproc_if" | "preproc_elif" | "preproc_else" => {
                    has_conditional_members = true;
                    record_conditional_region(ctx, ch, Some(type_idx));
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
    scope: &CsLexicalScope<'a>,
    owner_type_symbol_idx: usize,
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
    let explicit_iface_spec = extract_explicit_interface(
        node,
        ctx.source,
        type_scopes,
        &tp_names,
        scope,
        &ctx.type_index,
    );
    let explicit_iface = explicit_iface_spec
        .as_ref()
        .map(|s| s.normalized_source.clone());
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
        scope,
        &ctx.type_index,
    );
    let return_type = node.child_by_field_name("returns").map(|rt| {
        build_type_spec(
            rt,
            ctx.source,
            type_scopes,
            &tp_names,
            scope,
            &ctx.type_index,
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
    let sym_idx = ctx.raw_symbols.len();

    ctx.raw_symbols.push(CsSymbol {
        key,
        owner_type_symbol_idx: Some(owner_type_symbol_idx),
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
        explicit_interface_spec: explicit_iface_spec.clone(),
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
            explicit_interface_spec: explicit_iface_spec,
            return_type,
            normalized_full_sig: full_sig.clone(),
        }),
        member_type: None,
        semantic_collision_detected: false,
    });
    ctx.symbol_scope_ctxs.push(scope.collision_ctx());
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            container.map(ToString::to_string),
            mname,
            kind.to_string(),
        ),
        always_hash: true,
        full_sig,
    });
    if let Some(body) = node.child_by_field_name("body") {
        scan_body_barriers(ctx, body, sym_idx);
    }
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
    scope: &CsLexicalScope<'a>,
    owner_type_symbol_idx: usize,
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
        scope,
        &ctx.type_index,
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
    let sym_idx = ctx.raw_symbols.len();

    ctx.raw_symbols.push(CsSymbol {
        key,
        owner_type_symbol_idx: Some(owner_type_symbol_idx),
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
        explicit_interface_spec: None,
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
            explicit_interface_spec: None,
            return_type: None,
            normalized_full_sig: full_sig.clone(),
        }),
        member_type: None,
        semantic_collision_detected: false,
    });
    ctx.symbol_scope_ctxs.push(scope.collision_ctx());
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            container.map(ToString::to_string),
            cname,
            kind.to_string(),
        ),
        always_hash: true,
        full_sig,
    });
    if let Some(body) = node.child_by_field_name("body") {
        scan_body_barriers(ctx, body, sym_idx);
    }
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
    scope: &CsLexicalScope<'a>,
    owner_type_symbol_idx: usize,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let pname = node_text(name_node, ctx.source).trim().to_string();
    if pname.is_empty() {
        return;
    }
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let explicit_iface_spec = extract_explicit_interface(
        node,
        ctx.source,
        type_scopes,
        &[],
        scope,
        &ctx.type_index,
    );
    let explicit_iface = explicit_iface_spec
        .as_ref()
        .map(|s| s.normalized_source.clone());
    let kind = if explicit_iface.is_some() {
        "explicit_interface_property"
    } else {
        "property"
    };
    let member_type = node
        .child_by_field_name("type")
        .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], scope, &ctx.type_index));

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
    let full_sig = explicit_iface
        .as_ref()
        .map(|i| format!("iface:{i}"))
        .unwrap_or_else(|| pname.clone());
    let sym_idx = ctx.raw_symbols.len();

    ctx.raw_symbols.push(CsSymbol {
        key,
        owner_type_symbol_idx: Some(owner_type_symbol_idx),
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
        explicit_interface_spec: explicit_iface_spec,
        modifiers: mods,
        type_params: Vec::new(),
        type_meta: None,
        callable: None,
        member_type,
        semantic_collision_detected: false,
    });
    ctx.symbol_scope_ctxs.push(scope.collision_ctx());
    ctx.sig_candidates.push(SigCandidate {
        group_key: (
            container.map(ToString::to_string),
            pname,
            kind.to_string(),
        ),
        always_hash: explicit_iface.is_some(),
        full_sig,
    });
    scan_body_barriers(ctx, node, sym_idx);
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
    scope: &CsLexicalScope<'a>,
    owner_type_symbol_idx: usize,
) {
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let explicit_iface_spec = extract_explicit_interface(
        node,
        ctx.source,
        type_scopes,
        &[],
        scope,
        &ctx.type_index,
    );
    let explicit_iface = explicit_iface_spec
        .as_ref()
        .map(|s| s.normalized_source.clone());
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
            .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], scope, &ctx.type_index));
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
        let sym_idx = ctx.raw_symbols.len();
        ctx.raw_symbols.push(CsSymbol {
            key,
            owner_type_symbol_idx: Some(owner_type_symbol_idx),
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
            explicit_interface_spec: explicit_iface_spec,
            modifiers: mods,
            type_params: Vec::new(),
            type_meta: None,
            callable: None,
            member_type,
            semantic_collision_detected: false,
        });
        ctx.symbol_scope_ctxs.push(scope.collision_ctx());
        ctx.sig_candidates.push(SigCandidate {
            group_key: (
                container.map(ToString::to_string),
                ename,
                kind.to_string(),
            ),
            always_hash: explicit_iface.is_some(),
            full_sig,
        });
        scan_body_barriers(ctx, node, sym_idx);
        return;
    }

    // event_field_declaration -> variable_declaration -> variable_declarator*
    let mut cur = node.walk();
    let Some(vdecl) = node.children(&mut cur).find(|c| c.kind() == "variable_declaration") else {
        return;
    };
    let ftype_node = vdecl.child_by_field_name("type");
    let member_type = ftype_node
        .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], scope, &ctx.type_index));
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
        let sym_idx = ctx.raw_symbols.len();
        ctx.raw_symbols.push(CsSymbol {
            key: SymbolKey {
                rel_path: ctx.rel_path.to_string(),
                container: container.map(ToString::to_string),
                name: ename.clone(),
                kind: kind.to_string(),
                sig_hash: None,
            },
            owner_type_symbol_idx: Some(owner_type_symbol_idx),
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
            explicit_interface_spec: None,
            modifiers: mods.clone(),
            type_params: Vec::new(),
            type_meta: None,
            callable: None,
            member_type: member_type.clone(),
            semantic_collision_detected: false,
        });
        ctx.symbol_scope_ctxs.push(scope.collision_ctx());
        ctx.sig_candidates.push(SigCandidate {
            group_key: (
                container.map(ToString::to_string),
                ename.clone(),
                kind.to_string(),
            ),
            always_hash: false,
            full_sig: ename,
        });
        scan_body_barriers(ctx, declor, sym_idx);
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
    scope: &CsLexicalScope<'a>,
    owner_type_symbol_idx: usize,
) {
    let (mods, mod_nodes) = collect_modifiers(node, ctx.source, default_vis);
    let mut cur = node.walk();
    let Some(vdecl) = node.children(&mut cur).find(|c| c.kind() == "variable_declaration") else {
        return;
    };
    let ftype_node = vdecl.child_by_field_name("type");
    let member_type = ftype_node
        .map(|t| build_type_spec(t, ctx.source, type_scopes, &[], scope, &ctx.type_index));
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
        let sym_idx = ctx.raw_symbols.len();
        ctx.raw_symbols.push(CsSymbol {
            key: SymbolKey {
                rel_path: ctx.rel_path.to_string(),
                container: container.map(ToString::to_string),
                name: fname.clone(),
                kind: "field".to_string(),
                sig_hash: None,
            },
            owner_type_symbol_idx: Some(owner_type_symbol_idx),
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
            explicit_interface_spec: None,
            modifiers: mods.clone(),
            type_params: Vec::new(),
            type_meta: None,
            callable: None,
            member_type: member_type.clone(),
            semantic_collision_detected: false,
        });
        ctx.symbol_scope_ctxs.push(scope.collision_ctx());
        ctx.sig_candidates.push(SigCandidate {
            group_key: (
                container.map(ToString::to_string),
                fname.clone(),
                "field".to_string(),
            ),
            always_hash: false,
            full_sig: fname,
        });
        scan_body_barriers(ctx, declor, sym_idx);
    }
}

fn walk_namespace_block<'a>(
    ctx: &mut ExtractCtx<'a>,
    node: Node<'a>,
    outer_ns: Option<&str>,
    outer_scope: &CsLexicalScope<'a>,
) {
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
    let mut ns_scope = outer_scope.clone();
    ns_scope.namespace_path = ns_arg.map(ToString::to_string);

    let mut cur = body.walk();
    for ch in body.children(&mut cur) {
        match ch.kind() {
            "using_directive" => {
                let u = collect_using_into_scope(ch, ctx.source, ns_arg, &mut ns_scope);
                ctx.usings.push(u);
            }
            "extern_alias_directive" => {
                ctx.has_extern_alias = true;
            }
            "namespace_declaration" => {
                walk_namespace_block(ctx, ch, ns_arg, &ns_scope);
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "delegate_declaration" => {
                walk_type_decl(ctx, ch, ns_arg, &[], &[], &ns_scope, None, false);
            }
            "preproc_if" | "preproc_elif" | "preproc_else" => {
                record_conditional_region(ctx, ch, None);
            }
            _ => {}
        }
    }
}

const MAX_BASE_COMPAT_DEPTH: u8 = 8;
const MAX_BASE_COMPAT_STEPS: u32 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CsPartialBaseCompat {
    Compatible,
    Unresolved,
    Conflicting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CsSameFileResolution {
    /// Resolved directly via `global::` or enclosing container/namespace chain (no `using` indirection).
    Direct(String, CsTypeKind),
    /// Resolved uniquely via a `using` directive in the physical declaration's own lexical scope.
    ViaUsing(String, CsTypeKind),
    /// Not uniquely resolved in this file.
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CsBaseTypeCompat {
    ProvenEqual,
    ProvenDistinct,
    Unresolved,
}

fn qualifier_has_generic(shape: &CsTypeCollisionShape) -> bool {
    let mut cur = match shape {
        CsTypeCollisionShape::Named { qualifier, .. }
        | CsTypeCollisionShape::Generic { qualifier, .. } => qualifier.as_deref(),
        _ => None,
    };
    while let Some(q) = cur {
        match q {
            CsTypeCollisionShape::Generic { .. } => return true,
            CsTypeCollisionShape::Named { qualifier, .. } => cur = qualifier.as_deref(),
            _ => return false,
        }
    }
    false
}

fn extract_type_fqn_chain(shape: &CsTypeCollisionShape) -> Option<(Option<&str>, Vec<String>)> {
    match shape {
        CsTypeCollisionShape::Named {
            alias,
            qualifier,
            name,
        } => {
            if let Some(q) = qualifier {
                let (q_alias, mut parts) = extract_type_fqn_chain(q)?;
                parts.push(name.clone());
                Some((alias.as_deref().or(q_alias), parts))
            } else {
                Some((alias.as_deref(), vec![name.clone()]))
            }
        }
        CsTypeCollisionShape::Generic {
            alias,
            qualifier,
            name,
            args,
        } => {
            let name_with_arity = format_type_name_with_arity(name, args.len());
            if let Some(q) = qualifier {
                let (q_alias, mut parts) = extract_type_fqn_chain(q)?;
                parts.push(name_with_arity);
                Some((alias.as_deref().or(q_alias), parts))
            } else {
                Some((alias.as_deref(), vec![name_with_arity]))
            }
        }
        _ => None,
    }
}

fn resolve_same_file_base_resolution(
    shape: &CsTypeCollisionShape,
    part_container: Option<&str>,
    part_scope_ctx: &CsScopeCollisionCtx,
    same_file_kinds: &BTreeMap<String, BTreeSet<CsTypeKind>>,
) -> CsSameFileResolution {
    let Some((alias, segs)) = extract_type_fqn_chain(shape) else {
        return CsSameFileResolution::Unresolved;
    };
    if let Some(al) = alias {
        if al != "global" {
            return CsSameFileResolution::Unresolved;
        }
    }
    let rel_path = segs.join(".");
    if alias == Some("global") {
        let Some(kinds) = same_file_kinds.get(&rel_path) else {
            return CsSameFileResolution::Unresolved;
        };
        if kinds.len() == 1 {
            if let Some(&k) = kinds.iter().next() {
                return CsSameFileResolution::Direct(rel_path, k);
            }
        }
        return CsSameFileResolution::Unresolved;
    }

    if let Some(cont) = part_container {
        let parts: Vec<&str> = cont.split('.').collect();
        for end in (1..=parts.len()).rev() {
            let prefix = parts[..end].join(".");
            let cand = format!("{prefix}.{rel_path}");
            if let Some(kinds) = same_file_kinds.get(&cand) {
                if kinds.len() == 1 {
                    if let Some(&k) = kinds.iter().next() {
                        return CsSameFileResolution::Direct(cand, k);
                    }
                }
                return CsSameFileResolution::Unresolved;
            }
        }
    }
    if let Some(kinds) = same_file_kinds.get(&rel_path) {
        if kinds.len() == 1 {
            if let Some(&k) = kinds.iter().next() {
                return CsSameFileResolution::Direct(rel_path, k);
            }
        }
        return CsSameFileResolution::Unresolved;
    }

    let mut ns_matches: Vec<(String, CsTypeKind)> = Vec::new();
    for ns in &part_scope_ctx.ns_prefixes {
        let cand = format!("{ns}.{rel_path}");
        if let Some(kinds) = same_file_kinds.get(&cand) {
            if kinds.len() != 1 {
                return CsSameFileResolution::Unresolved;
            }
            if let Some(&k) = kinds.iter().next() {
                if !ns_matches.iter().any(|(f, _)| f == &cand) {
                    ns_matches.push((cand, k));
                }
            }
        }
    }
    if ns_matches.len() == 1 {
        let (cand, k) = ns_matches.into_iter().next().unwrap();
        CsSameFileResolution::ViaUsing(cand, k)
    } else {
        CsSameFileResolution::Unresolved
    }
}

fn is_grounded_base_shape(
    shape: &CsTypeCollisionShape,
    part_container: Option<&str>,
    part_scope_ctx: &CsScopeCollisionCtx,
    same_file_kinds: &BTreeMap<String, BTreeSet<CsTypeKind>>,
) -> bool {
    use CsTypeCollisionShape as S;
    match shape {
        S::Predef(_) | S::NullablePredef(_) | S::Binder(_) => true,
        S::Array { elem, .. } | S::Ref { elem, .. } => {
            is_grounded_base_shape(elem, part_container, part_scope_ctx, same_file_kinds)
        }
        S::Tuple(elems) => elems
            .iter()
            .all(|e| is_grounded_base_shape(e, part_container, part_scope_ctx, same_file_kinds)),
        S::Named { .. } => {
            !qualifier_has_generic(shape)
                && matches!(
                    resolve_same_file_base_resolution(
                        shape,
                        part_container,
                        part_scope_ctx,
                        same_file_kinds
                    ),
                    CsSameFileResolution::Direct(_, _)
                )
        }
        S::Generic { args, .. } => {
            !qualifier_has_generic(shape)
                && matches!(
                    resolve_same_file_base_resolution(
                        shape,
                        part_container,
                        part_scope_ctx,
                        same_file_kinds
                    ),
                    CsSameFileResolution::Direct(_, _)
                )
                && args.iter().all(|a| {
                    is_grounded_base_shape(a, part_container, part_scope_ctx, same_file_kinds)
                })
        }
        S::UnresolvedAlias(_) | S::Raw(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_base_type_shapes(
    sa: &CsTypeCollisionShape,
    cont_a: Option<&str>,
    scope_a: &CsScopeCollisionCtx,
    sb: &CsTypeCollisionShape,
    cont_b: Option<&str>,
    scope_b: &CsScopeCollisionCtx,
    same_file_kinds: &BTreeMap<String, BTreeSet<CsTypeKind>>,
    depth: u8,
    steps: &mut u32,
) -> CsBaseTypeCompat {
    use CsTypeCollisionShape as S;
    if depth > MAX_BASE_COMPAT_DEPTH || *steps >= MAX_BASE_COMPAT_STEPS {
        return CsBaseTypeCompat::Unresolved;
    }
    *steps += 1;
    if matches!(sa, S::UnresolvedAlias(_) | S::Raw(_))
        || matches!(sb, S::UnresolvedAlias(_) | S::Raw(_))
    {
        return CsBaseTypeCompat::Unresolved;
    }
    match (sa, sb) {
        (S::Predef(ka), S::Predef(kb)) | (S::NullablePredef(ka), S::NullablePredef(kb)) => {
            if ka == kb {
                CsBaseTypeCompat::ProvenEqual
            } else {
                CsBaseTypeCompat::ProvenDistinct
            }
        }
        (S::Predef(_), S::NullablePredef(_)) | (S::NullablePredef(_), S::Predef(_)) => {
            CsBaseTypeCompat::ProvenDistinct
        }
        (S::Binder(ba), S::Binder(bb)) => {
            if ba == bb {
                CsBaseTypeCompat::ProvenEqual
            } else {
                CsBaseTypeCompat::ProvenDistinct
            }
        }
        (S::Binder(_), _) | (_, S::Binder(_)) => CsBaseTypeCompat::ProvenDistinct,
        (S::Array { elem: ea, ranks: ra }, S::Array { elem: eb, ranks: rb }) => {
            if ra != rb {
                CsBaseTypeCompat::ProvenDistinct
            } else {
                compare_base_type_shapes(
                    ea,
                    cont_a,
                    scope_a,
                    eb,
                    cont_b,
                    scope_b,
                    same_file_kinds,
                    depth + 1,
                    steps,
                )
            }
        }
        (S::Tuple(ta), S::Tuple(tb)) => {
            if ta.len() != tb.len() {
                return CsBaseTypeCompat::ProvenDistinct;
            }
            let mut all_equal = true;
            for (xa, xb) in ta.iter().zip(tb.iter()) {
                match compare_base_type_shapes(
                    xa,
                    cont_a,
                    scope_a,
                    xb,
                    cont_b,
                    scope_b,
                    same_file_kinds,
                    depth + 1,
                    steps,
                ) {
                    CsBaseTypeCompat::ProvenDistinct => return CsBaseTypeCompat::ProvenDistinct,
                    CsBaseTypeCompat::Unresolved => all_equal = false,
                    CsBaseTypeCompat::ProvenEqual => {}
                }
            }
            if all_equal {
                CsBaseTypeCompat::ProvenEqual
            } else {
                CsBaseTypeCompat::Unresolved
            }
        }
        (S::Ref { readonly: ra, elem: ea }, S::Ref { readonly: rb, elem: eb }) => {
            if ra != rb {
                CsBaseTypeCompat::ProvenDistinct
            } else {
                compare_base_type_shapes(
                    ea,
                    cont_a,
                    scope_a,
                    eb,
                    cont_b,
                    scope_b,
                    same_file_kinds,
                    depth + 1,
                    steps,
                )
            }
        }
        (S::Named { .. } | S::Generic { .. }, S::Named { .. } | S::Generic { .. }) => {
            let args_a: &[CsTypeCollisionShape] = match sa {
                S::Generic { args, .. } => args,
                _ => &[],
            };
            let args_b: &[CsTypeCollisionShape] = match sb {
                S::Generic { args, .. } => args,
                _ => &[],
            };
            let res_a =
                resolve_same_file_base_resolution(sa, cont_a, scope_a, same_file_kinds);
            let res_b =
                resolve_same_file_base_resolution(sb, cont_b, scope_b, same_file_kinds);

            match (res_a, res_b) {
                (CsSameFileResolution::Direct(fa, _), CsSameFileResolution::Direct(fb, _)) => {
                    if fa != fb {
                        return CsBaseTypeCompat::ProvenDistinct;
                    }
                    if qualifier_has_generic(sa) || qualifier_has_generic(sb) {
                        return CsBaseTypeCompat::Unresolved;
                    }
                    if args_a.len() != args_b.len() {
                        return CsBaseTypeCompat::ProvenDistinct;
                    }
                    let mut all_equal = true;
                    for (xa, xb) in args_a.iter().zip(args_b.iter()) {
                        match compare_base_type_shapes(
                            xa,
                            cont_a,
                            scope_a,
                            xb,
                            cont_b,
                            scope_b,
                            same_file_kinds,
                            depth + 1,
                            steps,
                        ) {
                            CsBaseTypeCompat::ProvenDistinct => {
                                return CsBaseTypeCompat::ProvenDistinct;
                            }
                            CsBaseTypeCompat::Unresolved => all_equal = false,
                            CsBaseTypeCompat::ProvenEqual => {}
                        }
                    }
                    if all_equal {
                        CsBaseTypeCompat::ProvenEqual
                    } else {
                        CsBaseTypeCompat::Unresolved
                    }
                }
                _ => CsBaseTypeCompat::Unresolved,
            }
        }
        _ => {
            if is_grounded_base_shape(sa, cont_a, scope_a, same_file_kinds)
                && is_grounded_base_shape(sb, cont_b, scope_b, same_file_kinds)
            {
                CsBaseTypeCompat::ProvenDistinct
            } else {
                CsBaseTypeCompat::Unresolved
            }
        }
    }
}

fn classify_partial_base_compat(
    first_kind: CsTypeKind,
    indices: &[usize],
    ctx: &ExtractCtx<'_>,
    same_file_kinds: &BTreeMap<String, BTreeSet<CsTypeKind>>,
    heritage_by_owner: &BTreeMap<usize, Vec<usize>>,
) -> CsPartialBaseCompat {
    if !matches!(first_kind, CsTypeKind::Class | CsTypeKind::RecordClass) {
        return CsPartialBaseCompat::Compatible;
    }

    let mut known_bases: Vec<(usize, usize, &CsTypeSpec)> = Vec::new();
    let mut unresolved: Vec<usize> = Vec::new();

    for &part_idx in indices {
        let Some(h_indices) = heritage_by_owner.get(&part_idx) else {
            continue;
        };
        let Some(&h_idx) = h_indices
            .iter()
            .find(|&&hi| ctx.heritage[hi].base_list_index == 0 || ctx.heritage[hi].is_primary_ctor_base)
        else {
            continue;
        };
        let h = &ctx.heritage[h_idx];
        let spec = &ctx.heritage_specs[h_idx];
        let part_container = ctx.raw_symbols[part_idx].container.as_deref();
        let part_scope = &ctx.symbol_scope_ctxs[part_idx];

        if h.is_primary_ctor_base {
            known_bases.push((part_idx, h_idx, spec));
            continue;
        }

        match &spec.collision_shape {
            CsTypeCollisionShape::Predef(_) => {
                known_bases.push((part_idx, h_idx, spec));
            }
            CsTypeCollisionShape::Named { .. } | CsTypeCollisionShape::Generic { .. } => {
                match resolve_same_file_base_resolution(
                    &spec.collision_shape,
                    part_container,
                    part_scope,
                    same_file_kinds,
                ) {
                    CsSameFileResolution::Direct(_, CsTypeKind::Interface) => {}
                    CsSameFileResolution::Direct(_, _) => {
                        known_bases.push((part_idx, h_idx, spec));
                    }
                    CsSameFileResolution::ViaUsing(_, CsTypeKind::Interface) => {
                        unresolved.push(part_idx);
                    }
                    CsSameFileResolution::ViaUsing(_, _) => {
                        known_bases.push((part_idx, h_idx, spec));
                    }
                    CsSameFileResolution::Unresolved => {
                        unresolved.push(part_idx);
                    }
                }
            }
            _ => {
                unresolved.push(part_idx);
            }
        }
    }

    if known_bases.is_empty() && unresolved.len() <= 1 {
        return CsPartialBaseCompat::Compatible;
    }
    if known_bases.len() == 1 && unresolved.is_empty() {
        return CsPartialBaseCompat::Compatible;
    }

    let mut any_unresolved = !unresolved.is_empty();
    for i in 0..known_bases.len() {
        for j in (i + 1)..known_bases.len() {
            let (ia, ha, spec_a) = known_bases[i];
            let (ib, hb, spec_b) = known_bases[j];
            let mut steps = 0u32;
            match compare_base_type_shapes(
                &spec_a.collision_shape,
                ctx.raw_symbols[ia].container.as_deref(),
                &ctx.symbol_scope_ctxs[ia],
                &spec_b.collision_shape,
                ctx.raw_symbols[ib].container.as_deref(),
                &ctx.symbol_scope_ctxs[ib],
                same_file_kinds,
                0,
                &mut steps,
            ) {
                CsBaseTypeCompat::ProvenDistinct => return CsPartialBaseCompat::Conflicting,
                CsBaseTypeCompat::Unresolved => any_unresolved = true,
                CsBaseTypeCompat::ProvenEqual => {
                    if spec_a.contains_dynamic
                        || spec_b.contains_dynamic
                        || ctx.heritage_has_contextual_predef[ha]
                        || ctx.heritage_has_contextual_predef[hb]
                    {
                        any_unresolved = true;
                    }
                }
            }
        }
    }

    if !known_bases.is_empty() {
        if any_unresolved {
            CsPartialBaseCompat::Unresolved
        } else {
            CsPartialBaseCompat::Compatible
        }
    } else {
        CsPartialBaseCompat::Unresolved
    }
}

fn csharp_semantic_signatures_cmp(
    a: &CsCallableMeta,
    b: &CsCallableMeta,
    ctx_a: &CsScopeCollisionCtx,
    ctx_b: &CsScopeCollisionCtx,
) -> CsCollisionCmp {
    if a.params.len() != b.params.len()
        || a.method_generic_arity != b.method_generic_arity
        || a.is_static_constructor != b.is_static_constructor
    {
        return CsCollisionCmp::ProvenDistinct;
    }
    if a.params
        .iter()
        .zip(b.params.iter())
        .any(|(pa, pb)| pa.pass_mode.is_by_ref() != pb.pass_mode.is_by_ref())
    {
        return CsCollisionCmp::ProvenDistinct;
    }
    let merged_ctx = merge_collision_ctxs(ctx_a, ctx_b);
    let mut res = match (&a.explicit_interface_spec, &b.explicit_interface_spec) {
        (None, None) => CsCollisionCmp::MayCollide,
        (Some(ia), Some(ib)) => {
            shapes_may_collide_cmp(&ia.collision_shape, &ib.collision_shape, &merged_ctx)
        }
        _ => CsCollisionCmp::ProvenDistinct,
    };
    if res == CsCollisionCmp::ProvenDistinct {
        return CsCollisionCmp::ProvenDistinct;
    }
    for (pa, pb) in a.params.iter().zip(b.params.iter()) {
        res = res.and(shapes_may_collide_cmp(
            &pa.ty.collision_shape,
            &pb.ty.collision_shape,
            &merged_ctx,
        ));
        if res == CsCollisionCmp::ProvenDistinct {
            return CsCollisionCmp::ProvenDistinct;
        }
    }
    res
}

fn ensure_ordinal_sig_hash(
    sym: &mut CsSymbol,
    full_sig: &str,
    ord_counts: &mut BTreeMap<(Option<String>, String, String, String), usize>,
) {
    if sym.key.has_ordinal_discriminator() {
        return;
    }
    let base = sym.key.sig_hash.clone().unwrap_or_else(|| {
        let h = blake3::hash(full_sig.as_bytes());
        hex::encode(&h.as_bytes()[..8])
    });
    let map_key = (
        sym.key.container.clone(),
        sym.key.name.clone(),
        sym.key.kind.clone(),
        base.clone(),
    );
    let ord = ord_counts.entry(map_key).or_insert(0);
    *ord += 1;
    sym.key.sig_hash = Some(format!("{base}_{ord}"));
}

pub fn extract_csharp_file(rel_path: &str, source_bytes: &[u8]) -> CSharpFileExtraction {
    let mut parser = new_csharp_parser();
    extract_csharp_file_with_parser(parser.as_mut(), rel_path, source_bytes)
}

pub(crate) fn parse_csharp_tree(
    parser_opt: Option<&mut Parser>,
    source_bytes: &[u8],
) -> Option<Tree> {
    parser_opt.and_then(|p| {
        CSHARP_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
        CSHARP_THREAD_FILE_PARSE_CALLS.with(|c| c.set(c.get() + 1));
        p.parse(source_bytes, None)
    })
}

pub fn extract_csharp_file_with_parser(
    parser_opt: Option<&mut Parser>,
    rel_path: &str,
    source_bytes: &[u8],
) -> CSharpFileExtraction {
    let tree = parse_csharp_tree(parser_opt, source_bytes);
    extract_csharp_file_from_tree(rel_path, source_bytes, tree.as_ref())
}

pub(crate) fn extract_csharp_file_from_tree(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
) -> CSharpFileExtraction {
    extract_csharp_file_from_tree_admitted(rel_path, source_bytes, tree, None)
        .unwrap_or_else(|never| unreachable!("ordinary C# extraction has no governor: {never}"))
}

/// One enclosing type level on the call stack of `collision_storage_bytes`;
/// `shape_bytes` is the heap owned by one copy of that level's own shape.
struct CollisionLevel<'p> {
    shape_bytes: usize,
    parent: Option<&'p CollisionLevel<'p>>,
}

/// Upper bound on the collision-context storage owned while extracting one
/// file, computed from the syntax tree before extraction allocates it:
/// per type declaration the shared enclosing prefix (suffix shapes with their
/// boxed qualifier chains, the nested-name set and their `Arc`s), the child
/// lexical scope clone, and one collision context per declared symbol
/// (namespace prefixes plus shared prefix handles). Lexical-scope text is
/// bounded by the file's using-directive and namespace text.
fn collision_storage_bytes(root: Node<'_>, source: &[u8]) -> Result<usize, ResourceBudgetError> {
    use crate::partition_driver::{add_work, mul_work};
    use std::mem::size_of;
    const RESOURCE: &str = "csharp-scope-collision-context";
    let shape = size_of::<CsTypeCollisionShape>();
    let handle = size_of::<Arc<CsEnclosingTypePrefix>>();

    let (mut using_count, mut using_bytes, mut ns_segments, mut ns_text) = (0usize, 0usize, 0usize, 0usize);
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        match node.kind() {
            "using_directive" => {
                using_count = add_work(using_count, 1, RESOURCE)?;
                using_bytes = add_work(using_bytes, node.end_byte() - node.start_byte(), RESOURCE)?;
            }
            "namespace_declaration" | "file_scoped_namespace_declaration" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let text = &source[name.start_byte()..name.end_byte()];
                    ns_text = add_work(ns_text, text.len(), RESOURCE)?;
                    ns_segments = add_work(ns_segments, 1 + text.iter().filter(|&&b| b == b'.').count(), RESOURCE)?;
                }
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break;
            }
        }
        if cursor.node() == root {
            break;
        }
    }
    // One lexical scope clone without its enclosing-type vectors: namespace
    // path, using namespace/static lists and the alias map (alias, raw target
    // and alias namespace strings plus tree rows).
    let scope_text = add_work(
        add_work(mul_work(3, using_bytes, RESOURCE)?, mul_work(2, ns_text, RESOURCE)?, RESOURCE)?,
        mul_work(using_count, 2 * size_of::<String>() + crate::ir_cache::cache_tree_row::<String, UsingAliasEntry<'_>>(), RESOURCE)?,
        RESOURCE,
    )?;
    // Namespace prefixes of one collision context, with push growth.
    let path_len = add_work(ns_text, ns_segments, RESOURCE)?;
    let ns_prefixes = add_work(
        add_work(using_bytes, mul_work(ns_segments, path_len, RESOURCE)?, RESOURCE)?,
        mul_work(add_work(using_count, ns_segments, RESOURCE)?, 2 * size_of::<String>(), RESOURCE)?,
        RESOURCE,
    )?;

    fn context(ns_prefixes: usize, depth: usize, handle: usize) -> Result<usize, ResourceBudgetError> {
        add_work(ns_prefixes, mul_work(depth, handle, RESOURCE)?, RESOURCE)
    }

    fn visit(
        node: Node<'_>, source: &[u8], level: Option<&CollisionLevel<'_>>, depth: usize,
        sizes: (usize, usize, usize, usize), total: &mut usize,
    ) -> Result<(), ResourceBudgetError> {
        let (shape, handle, scope_text, ns_prefixes) = sizes;
        let kind = node.kind();
        let is_type = matches!(kind, "class_declaration" | "struct_declaration" | "interface_declaration"
            | "enum_declaration" | "record_declaration" | "delegate_declaration");
        let is_symbol = matches!(kind, "method_declaration" | "constructor_declaration" | "property_declaration"
            | "event_declaration" | "enum_member_declaration")
            || (kind == "variable_declarator" && node.parent().and_then(|p| p.parent())
                .is_some_and(|p| matches!(p.kind(), "field_declaration" | "event_field_declaration")));
        if kind == "namespace_declaration" {
            *total = add_work(*total, scope_text, RESOURCE)?;
        }
        if is_symbol {
            *total = add_work(*total, context(ns_prefixes, depth, handle)?, RESOURCE)?;
        }
        if is_type {
            let name_len = node.child_by_field_name("name").map_or(0, |n| n.end_byte() - n.start_byte());
            let arity = find_type_parameter_list(node).map_or(0, |list| {
                let mut cur = list.walk();
                list.children(&mut cur).filter(|c| c.kind() == "type_parameter").count()
            });
            // `^T{depth}:{idx}` binder labels of a generic self shape.
            let mut binders = 0usize;
            for idx in 0..arity {
                binders = add_work(binders, 3 + decimal_len(depth) + decimal_len(idx), RESOURCE)?;
            }
            let own = add_work(add_work(name_len, mul_work(arity, shape, RESOURCE)?, RESOURCE)?, binders, RESOURCE)?;
            let this = CollisionLevel { shape_bytes: own, parent: level };
            let k = depth + 1;
            // Shape j at this level owns its own copy plus j boxed ancestors.
            let (mut chain, mut cur, mut i) = (0usize, Some(&this), 0usize);
            while let Some(l) = cur {
                chain = add_work(chain, mul_work(k - i, l.shape_bytes, RESOURCE)?, RESOURCE)?;
                cur = l.parent;
                i += 1;
            }
            chain = add_work(chain, mul_work(shape, k * (k - 1) / 2, RESOURCE)?, RESOURCE)?;
            let mut nested = 16 + size_of::<BTreeSet<String>>();
            if let Some(body) = node.child_by_field_name("body") {
                let mut cur = body.walk();
                for ch in body.children(&mut cur) {
                    if matches!(ch.kind(), "class_declaration" | "struct_declaration" | "interface_declaration"
                        | "enum_declaration" | "record_declaration" | "delegate_declaration")
                    {
                        let len = ch.child_by_field_name("name").map_or(0, |n| n.end_byte() - n.start_byte());
                        nested = add_work(nested, len + crate::ir_cache::cache_tree_row::<String, ()>(), RESOURCE)?;
                    }
                }
            }
            let prefix = add_work(add_work(16 + size_of::<CsEnclosingTypePrefix>(), mul_work(k, shape, RESOURCE)?, RESOURCE)?,
                add_work(chain, nested, RESOURCE)?, RESOURCE)?;
            // Child scope clone: lexical text plus the three enclosing vectors
            // after one push (capacity growth) and the new type-name `Arc<str>`.
            let scope = add_work(add_work(scope_text, mul_work(2 * k, size_of::<Arc<str>>() + 2 * handle, RESOURCE)?, RESOURCE)?,
                16 + name_len, RESOURCE)?;
            *total = add_work(add_work(*total, prefix, RESOURCE)?, add_work(scope, context(ns_prefixes, k, handle)?, RESOURCE)?, RESOURCE)?;
            let mut cur = node.walk();
            for ch in node.children(&mut cur) {
                visit(ch, source, Some(&this), k, sizes, total)?;
            }
            return Ok(());
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            visit(ch, source, level, depth, sizes, total)?;
        }
        Ok(())
    }

    fn decimal_len(mut value: usize) -> usize {
        let mut digits = 1;
        while value >= 10 {
            value /= 10;
            digits += 1;
        }
        digits
    }

    let mut total = mul_work(2, scope_text, RESOURCE)?;
    visit(root, source, None, 0, (shape, handle, scope_text, ns_prefixes), &mut total)?;
    // Pairwise collision checks merge two contexts transiently.
    add_work(total, mul_work(2, ns_prefixes, RESOURCE)?, RESOURCE)
}

pub(crate) fn extract_csharp_file_from_tree_admitted(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<CSharpFileExtraction, ResourceBudgetError> {
    let norm_path = normalize_csharp_rel_path(rel_path);

    let Some(tree) = tree else {
        return Ok(CSharpFileExtraction {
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
        });
    };

    let root = tree.root_node();
    let parse_error_count = count_parse_errors(root);
    let exact = scratch.as_ref().is_some_and(|scratch| scratch.uses_exact_extraction_layouts());
    let (declarations, using_sites) = if exact {
        const CENSUS: &str = "csharp-extraction-census";
        (
            count_extraction_sites(root, |kind| matches!(kind,
                "class_declaration" | "struct_declaration" | "interface_declaration"
                | "enum_declaration" | "record_declaration" | "delegate_declaration"
                | "method_declaration" | "constructor_declaration" | "property_declaration"
                | "event_declaration" | "variable_declarator" | "enum_member_declaration"
            ), CENSUS)?,
            count_extraction_sites(root, |kind| kind == "using_directive", CENSUS)?,
        )
    } else {
        (0, 0)
    };
    if let Some(scratch) = scratch.as_deref_mut() {
        // Collision contexts share enclosing prefixes; their remaining owned
        // storage is admitted before extraction builds it.
        let bytes = collision_storage_bytes(root, source_bytes)?;
        scratch.admit_extraction_payload("csharp-scope-collision-context", &[(1, bytes)])?;
    }
    let type_index = FileLocalTypeIndex::from_root(root, source_bytes);

    let mut ctx = ExtractCtx {
        rel_path: &norm_path,
        source: source_bytes,
        cursor: root.walk(),
        hash_buf: reserve_extraction_rows(scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "csharp-extraction-hash")?,
        type_index,
        usings: reserve_extraction_rows(scratch.as_deref_mut(), using_sites, "csharp-extraction-usings")?,
        has_extern_alias: false,
        has_top_level_statements: false,
        has_conditional_compilation: false,
        conditional_region_lines: Vec::new(),
        raw_symbols: reserve_extraction_rows(scratch.as_deref_mut(), declarations, "csharp-extraction-symbols")?,
        symbol_scope_ctxs: reserve_extraction_rows(scratch.as_deref_mut(), declarations, "csharp-extraction-scope-contexts")?,
        sig_candidates: reserve_extraction_rows(scratch.as_deref_mut(), declarations, "csharp-extraction-signatures")?,
        heritage: Vec::new(),
        heritage_specs: Vec::new(),
        heritage_has_contextual_predef: Vec::new(),
        scope_barriers: Vec::new(),
    };

    let mut root_scope = CsLexicalScope::default();
    let mut file_ns: Option<String> = None;
    let mut rcur = root.walk();
    for ch in root.children(&mut rcur) {
        match ch.kind() {
            "using_directive" => {
                let u = collect_using_into_scope(
                    ch,
                    source_bytes,
                    file_ns.as_deref(),
                    &mut root_scope,
                );
                ctx.usings.push(u);
            }
            "extern_alias_directive" => {
                ctx.has_extern_alias = true;
            }
            "file_scoped_namespace_declaration" => {
                let ns = ch
                    .child_by_field_name("name")
                    .map(|n| clean_text_no_comments(n, source_bytes).replace(' ', ""))
                    .filter(|s| !s.is_empty());
                file_ns = ns.clone();
                root_scope.namespace_path = ns;
            }
            "namespace_declaration" => {
                walk_namespace_block(&mut ctx, ch, file_ns.as_deref(), &root_scope);
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "delegate_declaration" => {
                walk_type_decl(
                    &mut ctx,
                    ch,
                    file_ns.as_deref(),
                    &[],
                    &[],
                    &root_scope,
                    None,
                    false,
                );
            }
            "global_statement" => {
                ctx.has_top_level_statements = true;
                ctx.scope_barriers.push(CsScopeBarrier {
                    owner_symbol_idx: None,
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
    let sig_res = assign_sig_hashes_admitted(&ctx.sig_candidates, scratch.as_deref_mut())?;
    for (idx, (sh, is_ord)) in sig_res.into_iter().enumerate() {
        ctx.raw_symbols[idx].key.sig_hash = sh;
        if is_ord {
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
        }
    }

    let mut ord_counts: BTreeMap<(Option<String>, String, String, String), usize> =
        BTreeMap::new();

    // 2. R04 + R08: Physical type declaration conflict classification & transitive member downgrade
    let mut same_file_kinds: BTreeMap<String, BTreeSet<CsTypeKind>> = BTreeMap::new();
    for sym in &ctx.raw_symbols {
        if let Some(tm) = &sym.type_meta {
            same_file_kinds
                .entry(tm.logical_fqn_with_arity.clone())
                .or_default()
                .insert(tm.type_kind);
        }
    }
    let mut heritage_by_owner: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (hi, h) in ctx.heritage.iter().enumerate() {
        heritage_by_owner.entry(h.owner_symbol_idx).or_default().push(hi);
    }

    let mut type_groups: BTreeMap<(Option<String>, String), Vec<usize>> = BTreeMap::new();
    for (idx, sym) in ctx.raw_symbols.iter().enumerate() {
        if sym.type_meta.is_some() {
            type_groups
                .entry((sym.container.clone(), sym.name.clone()))
                .or_default()
                .push(idx);
        }
    }
    let mut conflicting_type_indices = BTreeSet::new();
    for indices in type_groups.values() {
        if indices.len() <= 1 {
            continue;
        }
        let first_tm = ctx.raw_symbols[indices[0]].type_meta.as_ref().unwrap();
        let first_kind = first_tm.type_kind;
        let first_file_local = first_tm.is_file_local;
        let first_is_ref = ctx.raw_symbols[indices[0]].modifiers.is_ref;
        let first_is_readonly = ctx.raw_symbols[indices[0]].modifiers.is_readonly;
        let first_tps = &ctx.raw_symbols[indices[0]].type_params;

        let all_partial = indices.iter().all(|&i| {
            let tm = ctx.raw_symbols[i].type_meta.as_ref().unwrap();
            tm.is_partial && !matches!(tm.type_kind, CsTypeKind::Enum | CsTypeKind::Delegate)
        });
        let same_kind = indices
            .iter()
            .all(|&i| ctx.raw_symbols[i].type_meta.as_ref().unwrap().type_kind == first_kind);
        let same_file_local = indices.iter().all(|&i| {
            ctx.raw_symbols[i]
                .type_meta
                .as_ref()
                .unwrap()
                .is_file_local
                == first_file_local
        });
        let same_ref_struct = !matches!(first_kind, CsTypeKind::Struct | CsTypeKind::RecordStruct)
            || indices
                .iter()
                .all(|&i| ctx.raw_symbols[i].modifiers.is_ref == first_is_ref);
        let same_readonly_struct =
            !matches!(first_kind, CsTypeKind::Struct | CsTypeKind::RecordStruct)
                || indices
                    .iter()
                    .all(|&i| ctx.raw_symbols[i].modifiers.is_readonly == first_is_readonly);
        let explicit_vis: Vec<CsVisibility> = indices
            .iter()
            .filter(|&&i| ctx.raw_symbols[i].modifiers.has_explicit_visibility)
            .map(|&i| ctx.raw_symbols[i].modifiers.visibility)
            .collect();
        let no_vis_conflict = explicit_vis.windows(2).all(|w| w[0] == w[1]);

        let any_static = indices.iter().any(|&i| ctx.raw_symbols[i].modifiers.is_static);
        let any_abstract = indices.iter().any(|&i| ctx.raw_symbols[i].modifiers.is_abstract);
        let any_sealed = indices.iter().any(|&i| ctx.raw_symbols[i].modifiers.is_sealed);
        let primary_ctor_count = indices
            .iter()
            .filter(|&&i| {
                ctx.raw_symbols[i]
                    .type_meta
                    .as_ref()
                    .unwrap()
                    .has_primary_constructor
            })
            .count();
        let at_most_one_primary_ctor = primary_ctor_count <= 1;
        let no_mod_conflict = !(any_abstract && any_sealed)
            && !(any_static && (any_abstract || any_sealed))
            && !(any_static && primary_ctor_count > 0);

        let same_type_param_names_and_variance = indices.iter().all(|&i| {
            let tps = &ctx.raw_symbols[i].type_params;
            tps.len() == first_tps.len()
                && tps
                    .iter()
                    .zip(first_tps.iter())
                    .all(|(a, b)| a.name == b.name && a.variance == b.variance)
        });
        let compatible_constraints = same_type_param_names_and_variance
            && (0..first_tps.len()).all(|slot| {
                let non_empty: Vec<BTreeSet<&str>> = indices
                    .iter()
                    .filter_map(|&i| {
                        let cons = &ctx.raw_symbols[i].type_params[slot].constraints;
                        if cons.is_empty() {
                            None
                        } else {
                            Some(cons.iter().map(String::as_str).collect())
                        }
                    })
                    .collect();
                non_empty.len() <= 1 || non_empty.windows(2).all(|w| w[0] == w[1])
            });

        let base_compat = if same_kind {
            classify_partial_base_compat(
                first_kind,
                indices,
                &ctx,
                &same_file_kinds,
                &heritage_by_owner,
            )
        } else {
            CsPartialBaseCompat::Compatible
        };

        let conflict = if all_partial
            && same_kind
            && same_file_local
            && same_ref_struct
            && same_readonly_struct
            && no_vis_conflict
            && no_mod_conflict
            && same_type_param_names_and_variance
            && compatible_constraints
            && at_most_one_primary_ctor
        {
            match base_compat {
                CsPartialBaseCompat::Compatible => CsTypeDeclConflict::SameFileCompatiblePartial,
                CsPartialBaseCompat::Unresolved => CsTypeDeclConflict::UnresolvedPartialCompatibility,
                CsPartialBaseCompat::Conflicting => {
                    CsTypeDeclConflict::IncompatibleDeclarationConflict
                }
            }
        } else if same_kind
            && !all_partial
            && same_file_local
            && same_ref_struct
            && same_readonly_struct
            && no_vis_conflict
            && no_mod_conflict
            && same_type_param_names_and_variance
            && compatible_constraints
            && at_most_one_primary_ctor
            && base_compat != CsPartialBaseCompat::Conflicting
        {
            CsTypeDeclConflict::DuplicateNonPartial
        } else {
            CsTypeDeclConflict::IncompatibleDeclarationConflict
        };

        for &idx in indices {
            if let Some(tm) = ctx.raw_symbols[idx].type_meta.as_mut() {
                tm.decl_conflict = conflict;
            }
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            if conflict != CsTypeDeclConflict::SameFileCompatiblePartial {
                ctx.raw_symbols[idx].semantic_collision_detected = true;
                conflicting_type_indices.insert(idx);
            }
            let full_sig = ctx.sig_candidates[idx].full_sig.clone();
            ensure_ordinal_sig_hash(&mut ctx.raw_symbols[idx], &full_sig, &mut ord_counts);
        }
    }

    if !conflicting_type_indices.is_empty() {
        let len = ctx.raw_symbols.len();
        for idx in 0..len {
            let mut cur_owner = ctx.raw_symbols[idx].owner_type_symbol_idx;
            let mut has_conflicting_owner = false;
            while let Some(o_idx) = cur_owner {
                if conflicting_type_indices.contains(&o_idx) {
                    has_conflicting_owner = true;
                    break;
                }
                cur_owner = ctx.raw_symbols[o_idx].owner_type_symbol_idx;
            }
            if has_conflicting_owner {
                ctx.raw_symbols[idx].semantic_collision_detected = true;
                ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
                let full_sig = ctx.sig_candidates[idx].full_sig.clone();
                ensure_ordinal_sig_hash(&mut ctx.raw_symbols[idx], &full_sig, &mut ord_counts);
            }
        }
    }

    // 3. R02 + R03: Conservative C# semantic signature-collision detection for callables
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
                    if csharp_semantic_signatures_cmp(
                        ca,
                        cb,
                        &ctx.symbol_scope_ctxs[indices[i]],
                        &ctx.symbol_scope_ctxs[indices[j]],
                    )
                    .fails_closed_collides()
                    {
                        collides[i] = true;
                        collides[j] = true;
                    }
                }
            }
        }
        for (pos, &idx) in indices.iter().enumerate() {
            if !collides[pos] {
                continue;
            }
            ctx.raw_symbols[idx].semantic_collision_detected = true;
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            let full_sig = ctx.sig_candidates[idx].full_sig.clone();
            ensure_ordinal_sig_hash(&mut ctx.raw_symbols[idx], &full_sig, &mut ord_counts);
        }
    }

    // 4. R03: Explicit-interface property and event semantic collision detection
    let mut exp_noncall_groups: BTreeMap<(Option<String>, String, String), Vec<usize>> =
        BTreeMap::new();
    for (idx, sym) in ctx.raw_symbols.iter().enumerate() {
        if matches!(
            sym.kind.as_str(),
            "explicit_interface_property" | "explicit_interface_event"
        ) {
            exp_noncall_groups
                .entry((sym.container.clone(), sym.name.clone(), sym.kind.clone()))
                .or_default()
                .push(idx);
        }
    }
    for indices in exp_noncall_groups.values() {
        if indices.len() <= 1 {
            continue;
        }
        let mut collides = vec![false; indices.len()];
        for i in 0..indices.len() {
            for j in (i + 1)..indices.len() {
                if let (Some(ia), Some(ib)) = (
                    ctx.raw_symbols[indices[i]].explicit_interface_spec.as_ref(),
                    ctx.raw_symbols[indices[j]].explicit_interface_spec.as_ref(),
                ) {
                    let merged_ctx = merge_collision_ctxs(
                        &ctx.symbol_scope_ctxs[indices[i]],
                        &ctx.symbol_scope_ctxs[indices[j]],
                    );
                    if shapes_may_collide_cmp(&ia.collision_shape, &ib.collision_shape, &merged_ctx)
                        .fails_closed_collides()
                    {
                        collides[i] = true;
                        collides[j] = true;
                    }
                }
            }
        }
        for (pos, &idx) in indices.iter().enumerate() {
            if !collides[pos] {
                continue;
            }
            ctx.raw_symbols[idx].semantic_collision_detected = true;
            ctx.raw_symbols[idx].identity_stability = IrIdentityStability::SnapshotOrdinalOnly;
            let full_sig = ctx.sig_candidates[idx].full_sig.clone();
            ensure_ordinal_sig_hash(&mut ctx.raw_symbols[idx], &full_sig, &mut ord_counts);
        }
    }

    // 5. R01 & R04: Finalize physical barrier and heritage canonical owner keys AFTER all identity passes
    for b in &mut ctx.scope_barriers {
        b.enclosing_symbol = b
            .owner_symbol_idx
            .map(|i| ctx.raw_symbols[i].key.to_canonical_string());
    }
    for h in &mut ctx.heritage {
        h.owner_canonical_key = ctx.raw_symbols[h.owner_symbol_idx]
            .key
            .to_canonical_string();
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
    body_hasher.update(&parse_error_count.to_le_bytes());
    for sym in &ctx.raw_symbols {
        body_hasher.update(sym.key.to_canonical_string().as_bytes());
        body_hasher.update(&[
            sym.owner_type_symbol_idx.is_some() as u8,
            (sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly) as u8,
            sym.has_parse_error as u8,
        ]);
        if let Some(o_idx) = sym.owner_type_symbol_idx {
            body_hasher.update(&(o_idx as u64).to_le_bytes());
        }
        if let Some(fp) = &sym.fingerprint {
            body_hasher.update(fp.as_storage_string().as_bytes());
        }
    }
    for b in &ctx.scope_barriers {
        body_hasher.update(b.kind.as_bytes());
        body_hasher.update(b.enclosing_symbol.as_deref().unwrap_or("").as_bytes());
        if let Some(o_idx) = b.owner_symbol_idx {
            body_hasher.update(&(o_idx as u64).to_le_bytes());
        }
        for bn in &b.bound_names {
            body_hasher.update(bn.as_bytes());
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
                (ts.identity_confidence == CsTypeIdentityConfidence::Proven) as u8,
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
        hash_frame(&mut res_hasher, b"her_oidx", &(h.owner_symbol_idx as u64).to_le_bytes());
        hash_frame(&mut res_hasher, b"her_ckey", h.owner_canonical_key.as_bytes());
        hash_frame(&mut res_hasher, b"her_own", h.owner_logical_fqn.as_bytes());
        hash_frame(&mut res_hasher, b"her_tgt", h.target_type.as_bytes());
        hash_frame(&mut res_hasher, b"her_bidx", &(h.base_list_index as u64).to_le_bytes());
        hash_frame(&mut res_hasher, b"her_pctor", &[h.is_primary_ctor_base as u8]);
    }
    for b in &ctx.scope_barriers {
        hash_frame(&mut res_hasher, b"bar_kind", b.kind.as_bytes());
        hash_frame(
            &mut res_hasher,
            b"bar_own",
            b.enclosing_symbol.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(
            &mut res_hasher,
            b"bar_oidx",
            &b.owner_symbol_idx.map_or(u64::MAX, |i| i as u64).to_le_bytes(),
        );
        for bn in &b.bound_names {
            hash_frame(&mut res_hasher, b"bar_bn", bn.as_bytes());
        }
    }
    for sym in &ctx.raw_symbols {
        hash_frame(&mut res_hasher, b"sym_key", sym.key.to_canonical_string().as_bytes());
        hash_frame(
            &mut res_hasher,
            b"sym_oidx",
            &sym.owner_type_symbol_idx
                .map_or(u64::MAX, |i| i as u64)
                .to_le_bytes(),
        );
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
                sym.modifiers.has_explicit_visibility as u8,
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
        for ann in &sym.modifiers.annotations {
            hash_frame(&mut res_hasher, b"sym_ann", ann.as_bytes());
        }
        if let Some(iface) = &sym.explicit_interface {
            hash_frame(&mut res_hasher, b"sym_iface", iface.as_bytes());
        }
        if let Some(ispec) = &sym.explicit_interface_spec {
            hash_type_spec(&mut res_hasher, b"sym_ispec", ispec);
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
                    tm.type_kind as u8,
                    tm.generic_arity,
                    tm.is_partial as u8,
                    tm.is_file_local as u8,
                    tm.has_primary_constructor as u8,
                    tm.has_conditional_members as u8,
                    tm.has_unsupported_members as u8,
                    tm.decl_conflict as u8,
                ],
            );
            for p in &tm.primary_constructor_params {
                hash_frame(
                    &mut res_hasher,
                    b"pc_pname",
                    p.name.as_deref().unwrap_or("").as_bytes(),
                );
                hash_frame(
                    &mut res_hasher,
                    b"pc_pf",
                    &[
                        p.pass_mode as u8,
                        p.is_params as u8,
                        p.is_this_extension as u8,
                        p.is_scoped as u8,
                        p.has_default_value as u8,
                    ],
                );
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
                    b"p_name",
                    p.name.as_deref().unwrap_or("").as_bytes(),
                );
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

    Ok(CSharpFileExtraction {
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
    })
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
