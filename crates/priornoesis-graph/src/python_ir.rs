use crate::compact_ir::PartitionEdge;
use crate::partition_driver::{add_work, RustBatchScratch};
use crate::resource::{allocate_admitted_vec, AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use std::cell::RefCell;
use crate::ast_v2::{
    classify_python_ast_node, has_parse_error_in_subtree_or_scope, is_allowlisted_python_pragma,
    AstTokenClass,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::{GraphIr, IrNode};
use crate::ir::{
    union_dependency_index, verify_p1_ir_01_postcondition as ir_verify_p1_ir_01, EdgeProvenanceKind,
    FileInvalidationRecord, FileIrSummary, IncrementalUpdateReport, InvalidationReason,
    IrIdentityStability, IrInvariantError, IrResolutionCompleteness,
    NodeIdentityKind, ProbeOutcome, ProbedTarget, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::python::{
    BindingKind, NameResolution, ParseStatus, PythonFileExtraction, PythonSymbol,
};
use crate::RelationKind;
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use tree_sitter::{Node, Parser};

const MAX_EXPORT_DEPTH: usize = 16;
const MAX_INFER_DEPTH: usize = 8;

fn normalize_rel_path(p: &str) -> String {
    p.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn module_name_from_rel_path(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let stripped = norm
        .strip_suffix(".pyi")
        .or_else(|| norm.strip_suffix(".py"))
        .unwrap_or(&norm);
    let parts: Vec<&str> = stripped.split('/').filter(|s| !s.is_empty()).collect();
    if parts.last() == Some(&"__init__") {
        if parts.len() <= 1 {
            "__init__".to_string()
        } else {
            parts[..parts.len() - 1].join(".")
        }
    } else {
        parts.join(".")
    }
}

pub fn module_keys_for_file(rel_path: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let norm = normalize_rel_path(rel_path);
    let mod_name = module_name_from_rel_path(&norm);
    if !mod_name.is_empty() {
        keys.insert(mod_name.clone());
        if let Some((parent, _)) = mod_name.rsplit_once('.') {
            keys.insert(parent.to_string());
        }
    }
    if let Some(rest) = norm.strip_prefix("src/") {
        let src_mod = module_name_from_rel_path(rest);
        if !src_mod.is_empty() {
            keys.insert(src_mod.clone());
            if let Some((parent, _)) = src_mod.rsplit_once('.') {
                keys.insert(parent.to_string());
            }
        }
    }
    keys
}

pub fn resolve_import_module(
    importer_rel_path: &str,
    relative_level: usize,
    module: Option<&str>,
) -> Option<String> {
    if relative_level == 0 {
        return module
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
    }

    let importer_norm = normalize_rel_path(importer_rel_path);
    let mut pkg_parts: Vec<&str> = importer_norm.split('/').filter(|s| !s.is_empty()).collect();
    // Pop filename (`mod.py` or `__init__.py`), then pop (relative_level - 1) parent dirs.
    if !pkg_parts.is_empty() {
        pkg_parts.pop();
    }
    let pops = relative_level.saturating_sub(1);
    for _ in 0..pops {
        pkg_parts.pop()?;
    }

    let mut base = pkg_parts.join(".");
    if let Some(m) = module.map(str::trim).filter(|s| !s.is_empty()) {
        if base.is_empty() {
            base = m.to_string();
        } else {
            base = format!("{base}.{m}");
        }
    }
    (!base.is_empty()).then_some(base)
}

fn is_builtin_python_name(name: &str) -> bool {
    matches!(
        name,
        "object"
            | "type"
            | "bool"
            | "int"
            | "float"
            | "str"
            | "bytes"
            | "bytearray"
            | "list"
            | "dict"
            | "set"
            | "frozenset"
            | "tuple"
            | "range"
            | "slice"
            | "complex"
            | "memoryview"
            | "len"
            | "print"
            | "isinstance"
            | "issubclass"
            | "hasattr"
            | "getattr"
            | "setattr"
            | "delattr"
            | "callable"
            | "iter"
            | "next"
            | "enumerate"
            | "zip"
            | "map"
            | "filter"
            | "sorted"
            | "reversed"
            | "min"
            | "max"
            | "sum"
            | "any"
            | "all"
            | "abs"
            | "round"
            | "pow"
            | "divmod"
            | "repr"
            | "ord"
            | "chr"
            | "hex"
            | "oct"
            | "bin"
            | "hash"
            | "id"
            | "open"
            | "super"
            | "property"
            | "staticmethod"
            | "classmethod"
            | "Exception"
            | "BaseException"
            | "ValueError"
            | "TypeError"
            | "KeyError"
            | "IndexError"
            | "RuntimeError"
            | "AttributeError"
            | "ImportError"
            | "OSError"
            | "FileNotFoundError"
            | "NotImplementedError"
            | "AssertionError"
            | "StopIteration"
            | "Any"
            | "Optional"
            | "Union"
            | "List"
            | "Dict"
            | "Set"
            | "Tuple"
            | "Callable"
            | "Sequence"
            | "Mapping"
            | "Iterable"
            | "Iterator"
            | "Generic"
            | "Protocol"
            | "TypeVar"
            | "Final"
            | "Literal"
            | "Annotated"
            | "ClassVar"
            | "ABC"
            | "NamedTuple"
            | "TypedDict"
            | "Enum"
            | "IntEnum"
            | "StrEnum"
            | "dataclass"
            | "overload"
            | "abstractmethod"
    )
}

fn node_text(node: Node<'_>, source: &[u8]) -> String {
    node.utf8_text(source).unwrap_or("").to_string()
}

fn hash_frame(h: &mut Hasher, tag: &[u8], payload: &[u8]) {
    h.update(tag);
    h.update(&(payload.len() as u32).to_le_bytes());
    h.update(payload);
}

fn compute_module_body_fp(root: Node<'_>, source: &[u8]) -> String {
    fn walk(node: Node<'_>, field: Option<&str>, source: &[u8], h: &mut Hasher) {
        if node.kind() == "comment" {
            if let Ok(txt) = std::str::from_utf8(&source[node.start_byte()..node.end_byte()]) {
                if let Some(pragma) = is_allowlisted_python_pragma(txt) {
                    hash_frame(h, b"P", pragma.as_bytes());
                }
            }
            return;
        }
        match classify_python_ast_node(node) {
            AstTokenClass::FormattingTrivia => {}
            AstTokenClass::AtomicLiteralPayload => {
                h.update(b"(");
                if let Some(f) = field {
                    hash_frame(h, b"F", f.as_bytes());
                }
                hash_frame(h, b"K", node.kind().as_bytes());
                hash_frame(h, b"L", &source[node.start_byte()..node.end_byte()]);
                h.update(b")");
            }
            AstTokenClass::InterleavedLiteralContainer => {
                h.update(b"(");
                if let Some(f) = field {
                    hash_frame(h, b"F", f.as_bytes());
                }
                hash_frame(h, b"K", node.kind().as_bytes());
                let mut cursor_byte = node.start_byte();
                let mut c = node.walk();
                if c.goto_first_child() {
                    loop {
                        let ch = c.node();
                        if ch.start_byte() > cursor_byte {
                            hash_frame(h, b"L", &source[cursor_byte..ch.start_byte()]);
                        }
                        walk(ch, c.field_name(), source, h);
                        cursor_byte = ch.end_byte().max(cursor_byte);
                        if !c.goto_next_sibling() {
                            break;
                        }
                    }
                }
                if node.end_byte() > cursor_byte {
                    hash_frame(h, b"L", &source[cursor_byte..node.end_byte()]);
                }
                h.update(b")");
            }
            AstTokenClass::SyntacticNode => {
                h.update(b"(");
                if let Some(f) = field {
                    hash_frame(h, b"F", f.as_bytes());
                }
                hash_frame(h, b"K", node.kind().as_bytes());
                if node.child_count() == 0 {
                    hash_frame(h, b"L", &source[node.start_byte()..node.end_byte()]);
                } else {
                    let mut c = node.walk();
                    if c.goto_first_child() {
                        loop {
                            walk(c.node(), c.field_name(), source, h);
                            if !c.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                }
                h.update(b")");
            }
        }
    }

    let mut h = Hasher::new();
    hash_frame(&mut h, b"HDR", b"py_body_v2");
    walk(root, None, source, &mut h);
    hex::encode(&h.finalize().as_bytes()[..16])
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawNameExpr {
    Simple(String),
    Attribute {
        receiver_chain: Vec<String>,
        attr: String,
    },
    Dynamic(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawCalleeExpr {
    Simple(String),
    Attribute {
        receiver_chain: Vec<String>,
        attr: String,
    },
    SuperAttribute {
        attr: String,
    },
    Dynamic(String),
}

#[derive(Debug, Clone)]
struct RawCallSite {
    enclosing_symbol: String,
    scope_id: usize,
    callee: RawCalleeExpr,
    raw_text: String,
    line: u32,
    byte_offset: usize,
    has_parse_error: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawRefKind {
    Decorator,
    TypeAnnotation,
    ValueAlias,
}

#[derive(Debug, Clone)]
struct RawReferenceSite {
    enclosing_symbol: String,
    scope_id: usize,
    target: RawNameExpr,
    raw_text: String,
    line: u32,
    byte_offset: usize,
    kind: RawRefKind,
    alias_lhs_name: Option<String>,
    has_parse_error: bool,
}

#[derive(Debug, Clone)]
struct RawBaseSite {
    class_key: String,
    enclosing_scope_id: usize,
    raw_base: String,
    base_expr: RawNameExpr,
    generic_arg_exprs: Vec<RawNameExpr>,
    line: u32,
    byte_offset: usize,
    has_parse_error: bool,
}

#[derive(Debug, Clone)]
enum RawReturnExpr {
    Call(RawCalleeExpr),
    Name(String),
    NoneLiteral,
    Other,
}

#[derive(Debug, Clone)]
struct RawAliasDef {
    target: RawNameExpr,
    byte_offset: usize,
    is_conditional: bool,
}

#[derive(Debug, Clone)]
struct SelfAttrBinding {
    attr_name: String,
    scope_id: usize,
    byte_offset: usize,
    type_hint: Option<RawNameExpr>,
    inferred_call: Option<RawCalleeExpr>,
    inferred_name: Option<String>,
}

#[derive(Debug, Clone)]
struct RawScopedImport {
    scope_id: usize,
    enclosing_symbol: String,
    byte_offset: usize,
    line: u32,
    is_conditional: bool,
    module: Option<String>,
    names: Vec<(String, Option<String>)>,
    relative_level: usize,
}

#[derive(Debug, Clone)]
struct PythonSiteGroups<T>(Vec<(String, Vec<T>)>);

impl<T> Default for PythonSiteGroups<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> FromIterator<(String, Vec<T>)> for PythonSiteGroups<T> {
    fn from_iter<I: IntoIterator<Item = (String, Vec<T>)>>(entries: I) -> Self {
        // Parsed cache DTOs supply unique rows in canonical key order.
        Self(entries.into_iter().collect())
    }
}

impl<T> PythonSiteGroups<T> {
    fn get(&self, key: &str) -> Option<&Vec<T>> {
        self.0.binary_search_by(|(candidate, _)| candidate.as_str().cmp(key))
            .ok().map(|index| &self.0[index].1)
    }

    fn get_parts(&self, parts: &[&str]) -> Option<&Vec<T>> {
        self.0.binary_search_by(|(key, _)| {
            key.bytes().cmp(parts.iter().flat_map(|part| part.bytes()))
        }).ok().map(|index| &self.0[index].1)
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(key, _)| key)
    }

    fn iter(&self) -> impl Iterator<Item = (&String, &Vec<T>)> {
        self.0.iter().map(|(key, values)| (key, values))
    }

    fn clear(&mut self) {
        self.0 = Vec::new();
    }

    fn from_sites(
        mut sites: Vec<(usize, String, T)>, scratch: &mut Option<&mut RustBatchScratch>,
    ) -> Result<Self, ResourceBudgetError> {
        sites.sort_unstable_by(|(left_ordinal, left, _), (right_ordinal, right, _)| {
            left.cmp(right).then_with(|| left_ordinal.cmp(right_ordinal))
        });
        let count = sites.chunk_by(|(_, left, _), (_, right, _)| left == right).count();
        let mut groups = python_site_rows(scratch, count, "python-site-semantic-groups")?;
        let mut sites = sites.into_iter();
        while let Some((_, key, first)) = sites.next() {
            let remaining = sites.as_slice().iter().take_while(|(_, other, _)| other == &key).count();
            let count = add_work(remaining, 1, "python-site-semantic-group-rows")?;
            let mut rows = python_site_rows(scratch, count, "python-site-semantic-group-rows")?;
            rows.push(first);
            rows.extend(sites.by_ref().take(remaining).map(|(_, _, value)| value));
            groups.push((key, rows));
        }
        Ok(Self(groups))
    }
}

fn python_site_rows<T>(
    scratch: &mut Option<&mut RustBatchScratch>, count: usize, resource: &'static str,
) -> Result<Vec<T>, ResourceBudgetError> {
    match scratch.as_deref_mut() {
        Some(owner) => owner.preallocate_extraction(count, resource),
        None => Ok(Vec::new()),
    }
}

#[derive(Debug, Clone)]
struct ParsedPythonFileIr {
    rel_path: String,
    module_name: String,
    content_blake3: String,
    body_fp: String,
    resolution_fp: String,
    resolution_completeness: IrResolutionCompleteness,
    extraction: PythonFileExtraction,
    scoped_imports: Vec<RawScopedImport>,
    call_sites: Vec<RawCallSite>,
    ref_sites: Vec<RawReferenceSite>,
    base_sites: Vec<RawBaseSite>,
    return_exprs: PythonSiteGroups<RawReturnExpr>,
    self_attr_bindings: PythonSiteGroups<SelfAttrBinding>,
    module_aliases: PythonSiteGroups<RawAliasDef>,
    static_all_exports: Option<Vec<String>>,
    has_wildcard_import: bool,
}

const SITE_TEXT: &str = "python-site-expression-text";

fn copy_site_node(
    node: Node<'_>, source: &[u8], scratch: &mut Option<&mut RustBatchScratch>,
) -> Result<String, ResourceBudgetError> {
    copy_site_text(node.utf8_text(source).unwrap_or(""), scratch, SITE_TEXT)
}

fn parse_name_expr(
    mut node: Node<'_>, source: &[u8], scratch: &mut Option<&mut RustBatchScratch>,
) -> Result<RawNameExpr, ResourceBudgetError> {
    while node.kind() == "subscript" {
        let Some(head) = node.child_by_field_name("value") else {
            return copy_site_node(node, source, scratch).map(RawNameExpr::Dynamic);
        };
        node = head;
    }
    match node.kind() {
        "identifier" => copy_site_node(node, source, scratch).map(RawNameExpr::Simple),
        "attribute" => {
            const ROWS: &str = "python-site-attribute-segments";
            let mut current = node;
            let mut segments = 0;
            while current.kind() == "attribute" {
                let (Some(_), Some(receiver)) = (
                    current.child_by_field_name("attribute"), current.child_by_field_name("object"),
                ) else {
                    return copy_site_node(node, source, scratch).map(RawNameExpr::Dynamic);
                };
                segments = add_work(segments, 1, ROWS)?;
                current = receiver;
            }
            if current.kind() != "identifier" {
                return copy_site_node(node, source, scratch).map(RawNameExpr::Dynamic);
            }
            let mut chain = match scratch.as_deref_mut() {
                Some(owner) => owner.preallocate_extraction(segments, ROWS)?,
                None => Vec::new(),
            };
            let attr = copy_site_node(node.child_by_field_name("attribute").expect("counted attribute"), source, scratch)?;
            let mut receiver = node.child_by_field_name("object").expect("counted receiver");
            while receiver.kind() == "attribute" {
                let name = receiver.child_by_field_name("attribute").expect("counted attribute");
                chain.push(copy_site_node(name, source, scratch)?);
                receiver = receiver.child_by_field_name("object").expect("counted receiver");
            }
            chain.push(copy_site_node(receiver, source, scratch)?);
            chain.reverse();
            Ok(RawNameExpr::Attribute { receiver_chain: chain, attr })
        }
        _ => copy_site_node(node, source, scratch).map(RawNameExpr::Dynamic),
    }
}

fn parse_callee_expr(
    node: Node<'_>, source: &[u8], scratch: &mut Option<&mut RustBatchScratch>,
) -> Result<RawCalleeExpr, ResourceBudgetError> {
    match node.kind() {
        "identifier" => copy_site_node(node, source, scratch).map(RawCalleeExpr::Simple),
        "attribute" => {
            if let (Some(receiver), Some(attr)) = (
                node.child_by_field_name("object"), node.child_by_field_name("attribute"),
            ) {
                if receiver.kind() == "call" {
                    if receiver.child_by_field_name("function").is_some_and(|callee| {
                        callee.kind() == "identifier" && callee.utf8_text(source) == Ok("super")
                    }) {
                        return Ok(RawCalleeExpr::SuperAttribute { attr: copy_site_node(attr, source, scratch)? });
                    }
                } else {
                    return Ok(match parse_name_expr(node, source, scratch)? {
                        RawNameExpr::Attribute { receiver_chain, attr } => RawCalleeExpr::Attribute { receiver_chain, attr },
                        RawNameExpr::Dynamic(name) => RawCalleeExpr::Dynamic(name),
                        RawNameExpr::Simple(name) => RawCalleeExpr::Simple(name),
                    });
                }
            }
            copy_site_node(node, source, scratch).map(RawCalleeExpr::Dynamic)
        }
        _ => copy_site_node(node, source, scratch).map(RawCalleeExpr::Dynamic),
    }
}

fn visit_annotation_names<'tree>(
    node: Node<'tree>,
    visit: &mut impl FnMut(Node<'tree>) -> Result<std::ops::ControlFlow<Node<'tree>>, ResourceBudgetError>,
) -> Result<std::ops::ControlFlow<Node<'tree>>, ResourceBudgetError> {
    if matches!(node.kind(), "identifier" | "attribute") {
        return visit(node);
    }
    let mut cursor = node.walk();
    if node.kind() == "subscript" {
        for child in ["value", "subscript"].into_iter().filter_map(|field| node.child_by_field_name(field)) {
            if let std::ops::ControlFlow::Break(hit) = visit_annotation_names(child, visit)? {
                return Ok(std::ops::ControlFlow::Break(hit));
            }
        }
    } else {
        for child in node.named_children(&mut cursor) {
            if let std::ops::ControlFlow::Break(hit) = visit_annotation_names(child, visit)? {
                return Ok(std::ops::ControlFlow::Break(hit));
            }
        }
    }
    Ok(std::ops::ControlFlow::Continue(()))
}

fn extract_static_string_literal<'a>(node: Node<'_>, source: &'a [u8]) -> Option<&'a str> {
    if node.kind() != "string" {
        return None;
    }
    let trimmed = node.utf8_text(source).unwrap_or("").trim();
    if trimmed.starts_with("f\"") || trimmed.starts_with("f'") || trimmed.starts_with("b\"") || trimmed.starts_with("b'") {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| trimmed.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
    (!unquoted.is_empty()).then_some(unquoted)
}

fn copy_site_parts<'a>(
    parts: impl Iterator<Item = &'a str> + Clone,
    scratch: &mut Option<&mut RustBatchScratch>, resource: &'static str,
) -> Result<String, ResourceBudgetError> {
    let len = parts.clone().try_fold(0, |size, part| add_work(size, part.len(), resource))?;
    let mut bytes = match scratch.as_deref_mut() {
        Some(owner) if owner.uses_exact_extraction_layouts() => owner.preallocate_extraction(len, resource)?,
        _ => Vec::with_capacity(len),
    };
    for part in parts {
        bytes.extend_from_slice(part.as_bytes());
    }
    Ok(String::from_utf8(bytes).expect("copied UTF-8 site text"))
}

fn copy_site_text(
    text: &str, scratch: &mut Option<&mut RustBatchScratch>, resource: &'static str,
) -> Result<String, ResourceBudgetError> {
    copy_site_parts([text].into_iter(), scratch, resource)
}

#[derive(Default)]
struct PythonSiteRows {
    calls: usize,
    imports: usize,
    returns: usize,
    assignments: usize,
    references: usize,
    bases: usize,
    scope_depth: usize,
}

impl PythonSiteRows {
    fn count(root: Node<'_>) -> Result<Self, ResourceBudgetError> {
        const RESOURCE: &str = "python-site-census";
        let defines_scope = |node: Node<'_>| matches!(node.kind(), "class_definition" | "function_definition");
        let mut rows = Self::default();
        let mut cursor = root.walk();
        let mut scope_depth = 0;
        loop {
            let node = cursor.node();
            match node.kind() {
                "call" => rows.calls = add_work(rows.calls, 1, RESOURCE)?,
                "import_statement" | "import_from_statement" => rows.imports = add_work(rows.imports, 1, RESOURCE)?,
                "function_definition" => {
                    for field in ["parameters", "return_type"] {
                        if let Some(annotation) = node.child_by_field_name(field) {
                            rows.count_annotation(annotation)?;
                        }
                    }
                }
                "return_statement" => rows.returns = add_work(rows.returns, 1, RESOURCE)?,
                "assignment" => {
                    rows.assignments = add_work(rows.assignments, 1, RESOURCE)?;
                    // Assignments can emit one alias reference in addition to annotation sites.
                    rows.references = add_work(rows.references, 1, RESOURCE)?;
                    if let Some(annotation) = node.child_by_field_name("type") {
                        rows.count_annotation(annotation)?;
                    }
                }
                "class_definition" => {
                    if let Some(bases) = node.child_by_field_name("superclasses") {
                        let mut list = bases.walk();
                        let count = bases.named_children(&mut list)
                            .filter(|base| base.kind() != "keyword_argument").count();
                        rows.bases = add_work(rows.bases, count, RESOURCE)?;
                    }
                }
                "decorator" => {
                    let mut decorator = node.walk();
                    let count = node.named_children(&mut decorator).filter(|child| {
                        matches!(child.kind(), "identifier" | "attribute")
                            || (child.kind() == "call" && child.child_by_field_name("function").is_some())
                    }).count();
                    rows.references = add_work(rows.references, count, RESOURCE)?;
                }
                _ => {}
            }
            let definition = defines_scope(node);
            if definition {
                rows.scope_depth = rows.scope_depth.max(add_work(scope_depth, 1, RESOURCE)?);
            }
            if cursor.goto_first_child() {
                if definition {
                    scope_depth += 1;
                }
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(rows);
                }
                if defines_scope(cursor.node()) {
                    scope_depth -= 1;
                }
            }
        }
    }

    fn count_annotation(&mut self, root: Node<'_>) -> Result<(), ResourceBudgetError> {
        let _ = visit_annotation_names(root, &mut |_| {
            self.references = add_work(self.references, 1, "python-site-census")?;
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(())
    }

}

struct SiteCollector<'a, 'budget> {
    source: &'a [u8],
    scratch: Option<&'budget mut RustBatchScratch>,
    symbols: &'a [PythonSymbol],
    symbol_order: Vec<usize>,
    scopes: &'a [crate::python::PythonScope],
    scoped_imports: Vec<RawScopedImport>,
    call_sites: Vec<RawCallSite>,
    ref_sites: Vec<RawReferenceSite>,
    base_sites: Vec<RawBaseSite>,
    return_exprs: Vec<(usize, String, RawReturnExpr)>,
    self_attr_bindings: Vec<(usize, String, SelfAttrBinding)>,
    module_aliases: Vec<(usize, String, RawAliasDef)>,
    static_all_exports: Option<Vec<String>>,
    all_mutated_dynamically: bool,
    module_key: String,
    scope_stack: Vec<usize>,
    symbol_stack: Vec<String>,
    class_stack: Vec<String>,
    branch_depth: usize,
}

impl<'a> SiteCollector<'a, '_> {
    fn copy_current_symbol(&mut self) -> Result<String, ResourceBudgetError> {
        let symbol = self.symbol_stack.last().unwrap_or(&self.module_key);
        copy_site_text(symbol, &mut self.scratch, SITE_TEXT)
    }

    fn current_scope_id(&self) -> usize {
        *self.scope_stack.last().unwrap_or(&0)
    }

    fn symbol_at_start(&self, start_byte: usize) -> Option<&'a PythonSymbol> {
        let end = self.symbol_order.partition_point(|&index| self.symbols[index].start_byte <= start_byte);
        end.checked_sub(1)
            .map(|index| &self.symbols[self.symbol_order[index]])
            .filter(|symbol| symbol.start_byte == start_byte)
    }

    fn find_scope_id(&self, name: &str, start_byte: usize, end_byte: usize) -> Option<usize> {
        self.scopes
            .iter()
            .find(|scope| scope.name == name && scope.start_byte == start_byte && scope.end_byte == end_byte)
            .or_else(|| {
                self.scopes
                    .iter()
                    .rev()
                    .find(|scope| scope.name == name && scope.start_byte <= start_byte && scope.end_byte >= end_byte)
            })
            .map(|scope| scope.id)
    }

    fn walk_module(&mut self, root: Node<'_>) -> Result<(), ResourceBudgetError> {
        let mut c = root.walk();
        for ch in root.named_children(&mut c) {
            self.visit_stmt_or_expr(ch)?;
        }
        Ok(())
    }

    fn visit_stmt_or_expr(&mut self, node: Node<'_>) -> Result<(), ResourceBudgetError> {
        match node.kind() {
            "decorated_definition" => {
                let mut inner_def = None;
                let enc_sym = self.copy_current_symbol()?;
                let enc_scope = self.current_scope_id();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "decorator" {
                        self.collect_decorator(ch, &enc_sym, enc_scope)?;
                    } else if matches!(ch.kind(), "class_definition" | "function_definition") {
                        inner_def = Some(ch);
                    }
                }
                if let Some(def_n) = inner_def {
                    if def_n.kind() == "class_definition" {
                        self.visit_class(def_n, node.start_byte())?;
                    } else {
                        self.visit_function(def_n, node.start_byte())?;
                    }
                }
            }
            "class_definition" => self.visit_class(node, node.start_byte())?,
            "function_definition" => self.visit_function(node, node.start_byte())?,
            "import_statement" | "import_from_statement" => self.visit_import(node)?,
            "with_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch)?;
                }
            }
            "if_statement" | "for_statement" | "while_statement" | "try_statement"
            | "match_statement" | "elif_clause" | "else_clause" | "except_clause"
            | "finally_clause" | "case_clause" => {
                self.branch_depth += 1;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch)?;
                }
                self.branch_depth = self.branch_depth.saturating_sub(1);
            }
            "return_statement" => {
                let enc_sym = self.copy_current_symbol()?;
                let mut c = node.walk();
                let val_opt = node.named_children(&mut c).next();
                if let Some(val) = val_opt {
                    let r_expr = match val.kind() {
                        "call" => {
                            if let Some(fn_n) = val.child_by_field_name("function") {
                                RawReturnExpr::Call(parse_callee_expr(fn_n, self.source, &mut self.scratch)?)
                            } else {
                                RawReturnExpr::Other
                            }
                        }
                        "identifier" => RawReturnExpr::Name(copy_site_node(val, self.source, &mut self.scratch)?),
                        "none" => RawReturnExpr::NoneLiteral,
                        _ => RawReturnExpr::Other,
                    };
                    self.return_exprs.push((self.return_exprs.len(), enc_sym, r_expr));
                }
                let mut c2 = node.walk();
                for ch in node.named_children(&mut c2) {
                    self.visit_stmt_or_expr(ch)?;
                }
            }
            "assignment" => {
                self.handle_assignment(node)?;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch)?;
                }
            }
            "augmented_assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "identifier" && left.utf8_text(self.source) == Ok("__all__") {
                        self.all_mutated_dynamically = true;
                        self.static_all_exports = None;
                    }
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch)?;
                }
            }
            "call" => {
                self.handle_call(node)?;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch)?;
                }
            }
            _ => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch)?;
                }
            }
        }
        Ok(())
    }

    fn visit_import(&mut self, node: Node<'_>) -> Result<(), ResourceBudgetError> {
        let from_import = node.kind() == "import_from_statement";
        let module_node = from_import.then(|| node.child_by_field_name("module_name")).flatten();
        let bytes = self.source;
        let raw_module = module_node.and_then(|module| module.utf8_text(bytes).ok()).unwrap_or("");
        let trimmed_module = raw_module.trim_start_matches('.');
        let module = if trimmed_module.is_empty() {
            None
        } else {
            Some(copy_site_text(trimmed_module, &mut self.scratch, "python-site-import-text")?)
        };
        let module_id = module_node.map(|module| module.id());
        let item_text = |child: Node<'_>| {
            if Some(child.id()) == module_id {
                return None;
            }
            let (name, alias) = match child.kind() {
                "dotted_name" => (child.utf8_text(bytes).unwrap_or(""), None),
                "aliased_import" => (
                    child.child_by_field_name("name").map(|name| name.utf8_text(bytes).unwrap_or("")).unwrap_or(""),
                    child.child_by_field_name("alias").map(|alias| alias.utf8_text(bytes).unwrap_or("")),
                ),
                "wildcard_import" if from_import => ("*", None),
                _ => return None,
            };
            (!name.is_empty()).then_some((name, alias))
        };
        let mut cursor = node.walk();
        let mut names = match self.scratch.as_deref_mut() {
            Some(owner) if owner.uses_exact_extraction_layouts() => owner.preallocate_extraction(
                node.named_children(&mut cursor).filter_map(item_text).count(),
                "python-site-import-names",
            )?,
            _ => Vec::new(),
        };
        let mut cursor = node.walk();
        for (name, alias) in node.named_children(&mut cursor).filter_map(item_text) {
            let name = copy_site_text(name, &mut self.scratch, "python-site-import-text")?;
            let alias = alias.map(|text| copy_site_text(text, &mut self.scratch, "python-site-import-text")).transpose()?;
            names.push((name, alias));
        }
        let scope_id = self.current_scope_id();
        let symbol = self.symbol_stack.last().unwrap_or(&self.module_key);
        let enclosing_symbol = copy_site_text(symbol, &mut self.scratch, "python-site-import-text")?;
        self.scoped_imports.push(RawScopedImport {
            scope_id,
            enclosing_symbol,
            byte_offset: node.start_byte(),
            line: (node.start_position().row + 1) as u32,
            is_conditional: self.branch_depth > 0,
            module,
            names,
            relative_level: raw_module.len() - trimmed_module.len(),
        });
        Ok(())
    }

    fn collect_decorator(&mut self, dec_node: Node<'_>, enc_sym: &str, enc_scope: usize) -> Result<(), ResourceBudgetError> {
        let line = (dec_node.start_position().row + 1) as u32;
        let has_err = has_parse_error_in_subtree_or_scope(dec_node);
        let mut c = dec_node.walk();
        for ch in dec_node.named_children(&mut c) {
            match ch.kind() {
                "identifier" | "attribute" => {
                    self.ref_sites.push(RawReferenceSite {
                        enclosing_symbol: copy_site_text(enc_sym, &mut self.scratch, SITE_TEXT)?,
                        scope_id: enc_scope,
                        target: parse_name_expr(ch, self.source, &mut self.scratch)?,
                        raw_text: copy_site_node(ch, self.source, &mut self.scratch)?,
                        line,
                        byte_offset: ch.start_byte(),
                        kind: RawRefKind::Decorator,
                        alias_lhs_name: None,
                        has_parse_error: has_err,
                    });
                }
                "call" => {
                    if let Some(fn_n) = ch.child_by_field_name("function") {
                        self.ref_sites.push(RawReferenceSite {
                            enclosing_symbol: copy_site_text(enc_sym, &mut self.scratch, SITE_TEXT)?,
                            scope_id: enc_scope,
                            target: parse_name_expr(fn_n, self.source, &mut self.scratch)?,
                            raw_text: copy_site_node(fn_n, self.source, &mut self.scratch)?,
                            line,
                            byte_offset: fn_n.start_byte(),
                            kind: RawRefKind::Decorator,
                            alias_lhs_name: None,
                            has_parse_error: has_err,
                        });
                    }
                    self.visit_stmt_or_expr(ch)?;
                }
                _ => self.visit_stmt_or_expr(ch)?,
            }
        }
        Ok(())
    }

    fn visit_class(&mut self, cls_node: Node<'_>, span_start_byte: usize) -> Result<(), ResourceBudgetError> {
        let Some(sym) = self.symbol_at_start(span_start_byte) else {
            return Ok(());
        };
        let cls_key = copy_site_parts(sym.key.canonical_parts().into_iter(), &mut self.scratch, SITE_TEXT)?;
        let enc_scope = self.current_scope_id();

        if let Some(supers) = cls_node.child_by_field_name("superclasses") {
            let mut c = supers.walk();
            for ch in supers.named_children(&mut c) {
                if ch.kind() == "keyword_argument" {
                    continue;
                }
                let base_spelling = ch.utf8_text(self.source).unwrap_or("").trim();
                if base_spelling.is_empty() {
                    continue;
                }
                let raw_base = copy_site_text(base_spelling, &mut self.scratch, SITE_TEXT)?;
                let base_expr = parse_name_expr(ch, self.source, &mut self.scratch)?;
                let mut generic_arg_exprs = Vec::new();
                if ch.kind() == "subscript" {
                    if let Some(sub) = ch.child_by_field_name("subscript") {
                        if self.scratch.as_ref().is_some_and(|owner| owner.uses_exact_extraction_layouts()) {
                            let mut rows = PythonSiteRows::default();
                            rows.count_annotation(sub)?;
                            generic_arg_exprs = python_site_rows(
                                &mut self.scratch, rows.references, "python-site-base-arguments",
                            )?;
                        }
                        let _ = visit_annotation_names(sub, &mut |node| {
                            generic_arg_exprs.push(parse_name_expr(node, self.source, &mut self.scratch)?);
                            Ok(std::ops::ControlFlow::Continue(()))
                        })?;
                    }
                }
                self.base_sites.push(RawBaseSite {
                    class_key: copy_site_text(&cls_key, &mut self.scratch, SITE_TEXT)?,
                    enclosing_scope_id: enc_scope,
                    raw_base,
                    base_expr,
                    generic_arg_exprs,
                    line: (ch.start_position().row + 1) as u32,
                    byte_offset: ch.start_byte(),
                    has_parse_error: has_parse_error_in_subtree_or_scope(ch),
                });
            }
        }

        let new_scope = self
            .find_scope_id(&sym.name, sym.start_byte, sym.end_byte)
            .unwrap_or(enc_scope);
        self.scope_stack.push(new_scope);
        self.symbol_stack.push(copy_site_text(&cls_key, &mut self.scratch, SITE_TEXT)?);
        self.class_stack.push(cls_key);

        if let Some(body) = cls_node.child_by_field_name("body") {
            let mut c = body.walk();
            for ch in body.named_children(&mut c) {
                self.visit_stmt_or_expr(ch)?;
            }
        }

        self.class_stack.pop();
        self.symbol_stack.pop();
        self.scope_stack.pop();
        Ok(())
    }

    fn visit_function(&mut self, fn_node: Node<'_>, span_start_byte: usize) -> Result<(), ResourceBudgetError> {
        let Some(sym) = self.symbol_at_start(span_start_byte) else {
            return Ok(());
        };
        let fn_key = copy_site_parts(sym.key.canonical_parts().into_iter(), &mut self.scratch, SITE_TEXT)?;
        let new_scope = self
            .find_scope_id(&sym.name, sym.start_byte, sym.end_byte)
            .unwrap_or_else(|| self.current_scope_id());

        // Collect parameter & return type annotation references inside function scope
        if let Some(params_n) = fn_node.child_by_field_name("parameters") {
            let line = (params_n.start_position().row + 1) as u32;
            let has_err = has_parse_error_in_subtree_or_scope(params_n);
            let _ = visit_annotation_names(params_n, &mut |node| {
                if node.kind() == "identifier" && sym.parameters.iter().any(|param| {
                    param == node.utf8_text(self.source).unwrap_or("")
                }) {
                    return Ok(std::ops::ControlFlow::Continue(()));
                }
                let target = parse_name_expr(node, self.source, &mut self.scratch)?;
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: copy_site_text(&fn_key, &mut self.scratch, SITE_TEXT)?,
                    scope_id: new_scope,
                    target,
                    raw_text: copy_site_node(node, self.source, &mut self.scratch)?,
                    line,
                    byte_offset: params_n.start_byte(),
                    kind: RawRefKind::TypeAnnotation,
                    alias_lhs_name: None,
                    has_parse_error: has_err,
                });
                Ok(std::ops::ControlFlow::Continue(()))
            })?;
        }
        if let Some(ret_n) = fn_node.child_by_field_name("return_type") {
            let line = (ret_n.start_position().row + 1) as u32;
            let has_err = has_parse_error_in_subtree_or_scope(ret_n);
            let _ = visit_annotation_names(ret_n, &mut |node| {
                let target = parse_name_expr(node, self.source, &mut self.scratch)?;
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: copy_site_text(&fn_key, &mut self.scratch, SITE_TEXT)?,
                    scope_id: new_scope,
                    target,
                    raw_text: copy_site_node(node, self.source, &mut self.scratch)?,
                    line,
                    byte_offset: ret_n.start_byte(),
                    kind: RawRefKind::TypeAnnotation,
                    alias_lhs_name: None,
                    has_parse_error: has_err,
                });
                Ok(std::ops::ControlFlow::Continue(()))
            })?;
        }

        self.scope_stack.push(new_scope);
        self.symbol_stack.push(fn_key);

        if let Some(body) = fn_node.child_by_field_name("body") {
            let mut c = body.walk();
            for ch in body.named_children(&mut c) {
                self.visit_stmt_or_expr(ch)?;
            }
        }

        self.symbol_stack.pop();
        self.scope_stack.pop();
        Ok(())
    }

    fn handle_assignment(&mut self, assign_node: Node<'_>) -> Result<(), ResourceBudgetError> {
        let line = (assign_node.start_position().row + 1) as u32;
        let scope_id = self.current_scope_id();
        let enc_sym = self.copy_current_symbol()?;
        let has_err = has_parse_error_in_subtree_or_scope(assign_node);
        let left = assign_node.child_by_field_name("left");
        let right = assign_node.child_by_field_name("right");
        let type_n = assign_node.child_by_field_name("type");

        if let Some(tn) = type_n {
            let _ = visit_annotation_names(tn, &mut |node| {
                let target = parse_name_expr(node, self.source, &mut self.scratch)?;
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: copy_site_text(&enc_sym, &mut self.scratch, SITE_TEXT)?,
                    scope_id,
                    target,
                    raw_text: copy_site_node(node, self.source, &mut self.scratch)?,
                    line,
                    byte_offset: tn.start_byte(),
                    kind: RawRefKind::TypeAnnotation,
                    alias_lhs_name: None,
                    has_parse_error: has_err,
                });
                Ok(std::ops::ControlFlow::Continue(()))
            })?;
        }

        if let (Some(lhs), Some(rhs)) = (left, right) {
            // Check `__all__ = [...]` at module scope
            if scope_id == 0
                && self.branch_depth == 0
                && lhs.kind() == "identifier"
                && lhs.utf8_text(self.source) == Ok("__all__")
                && !self.all_mutated_dynamically
            {
                if matches!(rhs.kind(), "list" | "tuple") {
                    let mut cursor = rhs.walk();
                    let count = rhs.named_children(&mut cursor).count();
                    let mut exports = python_site_rows(&mut self.scratch, count, "python-site-static-exports")?;
                    let mut ok = true;
                    let mut cursor = rhs.walk();
                    for item in rhs.named_children(&mut cursor) {
                        if let Some(name) = extract_static_string_literal(item, self.source) {
                            exports.push(copy_site_text(name, &mut self.scratch, SITE_TEXT)?);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        exports.sort_unstable();
                        exports.dedup();
                        self.static_all_exports = Some(exports);
                    } else {
                        self.all_mutated_dynamically = true;
                        self.static_all_exports = None;
                    }
                } else {
                    self.all_mutated_dynamically = true;
                    self.static_all_exports = None;
                }
            }

            // Module-level alias `NAME = Target`
            if scope_id == 0 && lhs.kind() == "identifier" {
                let name = lhs.utf8_text(self.source).unwrap_or("");
                if name != "__all__" && matches!(rhs.kind(), "identifier" | "attribute") {
                    let lhs_name = copy_site_text(name, &mut self.scratch, SITE_TEXT)?;
                    let alias_key = copy_site_text(name, &mut self.scratch, SITE_TEXT)?;
                    let target = parse_name_expr(rhs, self.source, &mut self.scratch)?;
                    self.module_aliases.push((self.module_aliases.len(), alias_key, RawAliasDef {
                            target: parse_name_expr(rhs, self.source, &mut self.scratch)?,
                            byte_offset: assign_node.start_byte(),
                            is_conditional: self.branch_depth > 0,
                        }));
                    self.ref_sites.push(RawReferenceSite {
                        enclosing_symbol: copy_site_text(&enc_sym, &mut self.scratch, SITE_TEXT)?,
                        scope_id,
                        target,
                        raw_text: copy_site_node(rhs, self.source, &mut self.scratch)?,
                        line,
                        byte_offset: rhs.start_byte(),
                        kind: RawRefKind::ValueAlias,
                        alias_lhs_name: Some(lhs_name),
                        has_parse_error: has_err,
                    });
                }
            }

            // Non-call value alias inside any scope
            if scope_id != 0 && lhs.kind() == "identifier" && matches!(rhs.kind(), "identifier" | "attribute") {
                let lhs_name = copy_site_node(lhs, self.source, &mut self.scratch)?;
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: enc_sym,
                    scope_id,
                    target: parse_name_expr(rhs, self.source, &mut self.scratch)?,
                    raw_text: copy_site_node(rhs, self.source, &mut self.scratch)?,
                    line,
                    byte_offset: rhs.start_byte(),
                    kind: RawRefKind::ValueAlias,
                    alias_lhs_name: Some(lhs_name),
                    has_parse_error: has_err,
                });
            }

            // `self.attr = ...` inside a class method
            if let Some(cls_key) = self.class_stack.last() {
                if let RawNameExpr::Attribute {
                    receiver_chain,
                    attr,
                } = parse_name_expr(lhs, self.source, &mut self.scratch)?
                {
                    if receiver_chain.as_slice() == ["self"] {
                        let type_hint = if let Some(annotation) = type_n {
                            let first = visit_annotation_names(annotation, &mut |node| {
                                Ok(std::ops::ControlFlow::Break(node))
                            })?;
                            Some(match first {
                                std::ops::ControlFlow::Break(node) => parse_name_expr(node, self.source, &mut self.scratch)?,
                                std::ops::ControlFlow::Continue(()) => RawNameExpr::Dynamic(
                                    copy_site_node(annotation, self.source, &mut self.scratch)?,
                                ),
                            })
                        } else {
                            None
                        };
                        let inferred_call = if rhs.kind() == "call" {
                            rhs.child_by_field_name("function")
                                .map(|callee| parse_callee_expr(callee, self.source, &mut self.scratch)).transpose()?
                        } else {
                            None
                        };
                        let inferred_name = (rhs.kind() == "identifier")
                            .then(|| copy_site_node(rhs, self.source, &mut self.scratch)).transpose()?;
                        let cls_key = copy_site_text(cls_key, &mut self.scratch, SITE_TEXT)?;
                        self.self_attr_bindings.push((self.self_attr_bindings.len(), cls_key, SelfAttrBinding {
                                attr_name: attr,
                                scope_id,
                                byte_offset: rhs.start_byte(),
                                type_hint,
                                inferred_call,
                                inferred_name,
                            }));
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_call(&mut self, call_node: Node<'_>) -> Result<(), ResourceBudgetError> {
        let line = (call_node.start_position().row + 1) as u32;
        let enc_sym = self.copy_current_symbol()?;
        let scope_id = self.current_scope_id();
        let has_err = has_parse_error_in_subtree_or_scope(call_node);
        if let Some(fn_node) = call_node.child_by_field_name("function") {
            let callee = parse_callee_expr(fn_node, self.source, &mut self.scratch)?;
            if let RawCalleeExpr::Attribute {
                ref receiver_chain,
                ref attr,
            } = callee
            {
                if receiver_chain.is_empty() && attr == "__all__" {
                    return Ok(());
                }
                if receiver_chain.as_slice() == ["__all__"]
                    && matches!(attr.as_str(), "append" | "extend" | "insert" | "remove")
                {
                    self.all_mutated_dynamically = true;
                    self.static_all_exports = None;
                }
            }
            self.call_sites.push(RawCallSite {
                enclosing_symbol: enc_sym,
                scope_id,
                callee,
                raw_text: copy_site_node(fn_node, self.source, &mut self.scratch)?,
                line,
                byte_offset: fn_node.start_byte(),
                has_parse_error: has_err,
            });
        } else {
            let raw_text = copy_site_node(call_node, self.source, &mut self.scratch)?;
            let callee = copy_site_text(&raw_text, &mut self.scratch, SITE_TEXT)?;
            self.call_sites.push(RawCallSite {
                enclosing_symbol: enc_sym,
                scope_id,
                callee: RawCalleeExpr::Dynamic(callee),
                raw_text,
                line,
                byte_offset: call_node.start_byte(),
                has_parse_error: true,
            });
        }
        Ok(())
    }
}

const PYTHON_FINGERPRINT: &str = "python-resolution-fingerprint";

fn hash_python_parts<'a>(
    hash: &mut Hasher, tag: &[u8], parts: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), ResourceBudgetError> {
    let len = parts.clone().try_fold(0, |len, part| add_work(len, part.len(), PYTHON_FINGERPRINT))?;
    hash.update(tag);
    hash.update(&(len as u32).to_le_bytes());
    for part in parts {
        hash.update(part.as_bytes());
    }
    Ok(())
}

fn hash_python_format(
    hash: &mut Hasher, tag: &[u8], args: std::fmt::Arguments<'_>,
) -> Result<(), ResourceBudgetError> {
    struct Length(usize);
    impl std::fmt::Write for Length {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0 = self.0.checked_add(text.len()).ok_or(std::fmt::Error)?;
            Ok(())
        }
    }
    struct Digest<'a>(&'a mut Hasher);
    impl std::fmt::Write for Digest<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0.update(text.as_bytes());
            Ok(())
        }
    }
    let mut len = Length(0);
    std::fmt::write(&mut len, args).map_err(|_| ResourceBudgetError::CapacityArithmeticOverflow {
        phase: "compact-builder", resource: PYTHON_FINGERPRINT,
    })?;
    hash.update(tag);
    hash.update(&(len.0 as u32).to_le_bytes());
    std::fmt::write(&mut Digest(hash), args).expect("fingerprint formatting writes to the digest");
    Ok(())
}

fn compute_file_resolution_fp(
    rel_path: &str,
    extraction: &PythonFileExtraction,
    scoped_imports: &[RawScopedImport],
    static_all_exports: &Option<Vec<String>>,
    module_aliases: &PythonSiteGroups<RawAliasDef>,
    return_exprs: &PythonSiteGroups<RawReturnExpr>,
) -> Result<String, ResourceBudgetError> {
    let mut h = Hasher::new();
    hash_frame(&mut h, b"PATH", rel_path.as_bytes());
    hash_frame(&mut h, b"PSTAT", extraction.parse_status.as_str().as_bytes());
    match static_all_exports {
        Some(all) => {
            hash_frame(&mut h, b"ALL", b"1");
            for item in all {
                hash_frame(&mut h, b"A", item.as_bytes());
            }
        }
        None => hash_frame(&mut h, b"ALL", b"0"),
    }
    for imp in scoped_imports {
        hash_python_format(&mut h, b"IMP", format_args!(
            "{}:{}:{}:{:?}:{:?}",
            imp.scope_id, imp.is_conditional, imp.relative_level, imp.module, imp.names
        ))?;
    }
    for (name, defs) in module_aliases.iter() {
        hash_frame(&mut h, b"MAL", name.as_bytes());
        for d in defs {
            hash_python_format(&mut h, b"MD", format_args!("{}:{:?}", d.is_conditional, d.target))?;
        }
    }
    for sym in &extraction.symbols {
        let key = sym.key.canonical_parts();
        hash_python_parts(&mut h, b"SYM", key.into_iter())?;
        hash_frame(&mut h, b"RFP", sym.resolution_fp.as_bytes());
        hash_python_format(&mut h, b"STAB", format_args!("{:?}", sym.identity_stability))?;
        let bases = sym.base_classes.iter().enumerate().flat_map(|(index, base)| {
            [if index == 0 { "" } else { "," }, base.as_str()]
        });
        hash_python_parts(&mut h, b"BASES", bases)?;
        if let Some(re) = return_exprs.get_parts(&key) {
            hash_python_format(&mut h, b"RETS", format_args!("{re:?}"))?;
        }
    }
    Ok(hex::encode(&h.finalize().as_bytes()[..16]))
}

fn parse_python_file_ir_with_parser(
    rel_path: &str,
    source_bytes: &[u8],
    parser: &mut Parser,
) -> ParsedPythonFileIr {
    parse_python_file_ir_with_syntax(rel_path, source_bytes, parser, None, |_, _| Ok(()))
        .expect("unmetered Python extraction")
}

fn parse_python_file_ir_with_syntax(
    rel_path: &str,
    source_bytes: &[u8],
    parser: &mut Parser,
    mut scratch: Option<&mut RustBatchScratch>,
    admit_syntax: impl FnOnce(&tree_sitter::Tree, &mut crate::partition_driver::RustBatchScratch)
        -> Result<(), ResourceBudgetError>,
) -> Result<ParsedPythonFileIr, ResourceBudgetError> {
    let norm_path = normalize_rel_path(rel_path);
    let module_name = module_name_from_rel_path(&norm_path);
    let content_blake3 = hex::encode(blake3::hash(source_bytes).as_bytes());
    let (extraction, tree) =
        crate::python::extract_python_file_with_syntax(&norm_path, source_bytes, parser, scratch.as_deref_mut(), admit_syntax)?;

    let body_fp;
    let mut scoped_imports = Vec::new();
    let mut call_sites = Vec::new();
    let mut ref_sites = Vec::new();
    let mut base_sites = Vec::new();
    let mut return_exprs = PythonSiteGroups::default();
    let mut self_attr_bindings = PythonSiteGroups::default();
    let mut module_aliases = PythonSiteGroups::default();
    let mut static_all_exports = None;

    if let Some(ref tree) = tree {
        let root = tree.root_node();
        body_fp = compute_module_body_fp(root, source_bytes);
        let mut symbol_order = match scratch.as_deref_mut() {
            Some(owner) => owner.preallocate_extraction(extraction.symbols.len(), "python-site-symbol-order")?,
            None => Vec::new(),
        };
        symbol_order.extend(0..extraction.symbols.len());
        // Keep the last extraction record when several records use the same start byte.
        symbol_order.sort_unstable_by_key(|&index| (extraction.symbols[index].start_byte, index));
        let module_key = copy_site_parts(
            [norm_path.as_str(), "::<module>#module"].into_iter(), &mut scratch, SITE_TEXT,
        )?;
        let rows = if scratch.as_ref().is_some_and(|owner| owner.uses_exact_extraction_layouts()) {
            PythonSiteRows::count(root)?
        } else {
            PythonSiteRows::default()
        };
        macro_rules! site_rows {
            ($count:expr, $resource:literal) => {
                match scratch.as_deref_mut() {
                    Some(owner) => owner.preallocate_extraction($count, $resource)?,
                    None => Vec::new(),
                }
            };
        }
        let scoped_imports_in = site_rows!(rows.imports, "python-site-imports");
        let calls_in = site_rows!(rows.calls, "python-site-calls");
        let refs_in = site_rows!(rows.references, "python-site-references");
        let bases_in = site_rows!(rows.bases, "python-site-bases");
        let scope_capacity = add_work(rows.scope_depth, 1, "python-site-scope-stack")?;
        let mut scope_stack = site_rows!(scope_capacity, "python-site-scope-stack");
        let symbol_stack = site_rows!(rows.scope_depth, "python-site-symbol-stack");
        let class_stack = site_rows!(rows.scope_depth, "python-site-class-stack");
        scope_stack.push(0);
        let returns = site_rows!(rows.returns, "python-site-return-rows");
        let self_attrs = site_rows!(rows.assignments, "python-site-self-binding-rows");
        let aliases = site_rows!(rows.assignments, "python-site-alias-rows");
        let mut collector = SiteCollector {
            source: source_bytes,
            scratch,
            symbols: &extraction.symbols,
            symbol_order,
            scopes: &extraction.scopes,
            scoped_imports: scoped_imports_in,
            call_sites: calls_in,
            ref_sites: refs_in,
            base_sites: bases_in,
            return_exprs: returns,
            self_attr_bindings: self_attrs,
            module_aliases: aliases,
            static_all_exports: None,
            all_mutated_dynamically: false,
            module_key,
            scope_stack,
            symbol_stack,
            class_stack,
            branch_depth: 0,
        };
        collector.walk_module(root)?;
        scoped_imports = collector.scoped_imports;
        call_sites = collector.call_sites;
        ref_sites = collector.ref_sites;
        base_sites = collector.base_sites;
        return_exprs = PythonSiteGroups::from_sites(collector.return_exprs, &mut collector.scratch)?;
        self_attr_bindings = PythonSiteGroups::from_sites(collector.self_attr_bindings, &mut collector.scratch)?;
        module_aliases = PythonSiteGroups::from_sites(collector.module_aliases, &mut collector.scratch)?;
        static_all_exports = collector.static_all_exports;
    } else {
        body_fp = content_blake3.clone();
    }

    let has_wildcard_import = scoped_imports
        .iter()
        .any(|imp| imp.scope_id == 0 && imp.names.iter().any(|(n, _)| n == "*"));

    let resolution_fp = compute_file_resolution_fp(
        &norm_path,
        &extraction,
        &scoped_imports,
        &static_all_exports,
        &module_aliases,
        &return_exprs,
    )?;

    let any_approx = extraction.symbols.iter().any(|s| {
        s.resolution_metadata == crate::python::ResolutionMetadataCompleteness::ConservativeApproximate
    });
    let resolution_completeness = if any_approx
        || has_wildcard_import
        || extraction.parse_status != ParseStatus::Ok
        || static_all_exports.is_none()
    {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    Ok(ParsedPythonFileIr {
        rel_path: norm_path,
        module_name,
        content_blake3,
        body_fp,
        resolution_fp,
        resolution_completeness,
        extraction,
        scoped_imports,
        call_sites,
        ref_sites,
        base_sites,
        return_exprs,
        self_attr_bindings,
        module_aliases,
        static_all_exports,
        has_wildcard_import,
    })
}

#[derive(Debug, Clone)]
struct ResolvedFileIr<E = BTreeSet<PartitionEdge>, U = BTreeSet<UnresolvedReference>, D = BTreeSet<String>> {
    summary: FileIrSummary,
    #[cfg(any(test, feature = "compact-test-support"))]
    nodes: Vec<IrNode>,
    edges: E,
    unresolved_references: U,
    forward_file_deps: D,
    unresolved_module_deps: D,
    probed_targets: BTreeSet<ProbedTarget>,
}

trait PythonResolutionRows<T> {
    fn try_insert(
        &mut self,
        row: impl FnOnce() -> Result<T, ResourceBudgetError>,
        admission: Option<&PythonOutputAdmission>,
    ) -> Result<(), ResourceBudgetError>;
    fn finalize(&mut self, admission: Option<&PythonOutputAdmission>);
    fn len(&self) -> usize;
}

impl<T: Ord> PythonResolutionRows<T> for BTreeSet<T> {
    fn try_insert(
        &mut self,
        row: impl FnOnce() -> Result<T, ResourceBudgetError>,
        _: Option<&PythonOutputAdmission>,
    ) -> Result<(), ResourceBudgetError> {
        self.insert(row()?);
        Ok(())
    }

    fn finalize(&mut self, _: Option<&PythonOutputAdmission>) {}

    fn len(&self) -> usize {
        BTreeSet::len(self)
    }
}

impl<T: Ord + crate::partition_driver::ResolvedRow> PythonResolutionRows<T> for BudgetedVec<T> {
    fn try_insert(
        &mut self,
        row: impl FnOnce() -> Result<T, ResourceBudgetError>,
        admission: Option<&PythonOutputAdmission>,
    ) -> Result<(), ResourceBudgetError> {
        let row = row()?;
        // Row storage has its own exact lease, including replacement overlap.
        // Keep the resolver allowance for the owned text inside each row.
        let admission = admission.expect("compact Python resolution has an output owner");
        let bytes = row.owned_bytes()?;
        let lease = admission.reserve("resolved-row-text", bytes)?;
        self.try_push(row)?;
        admission.keep(lease);
        Ok(())
    }

    fn finalize(&mut self, admission: Option<&PythonOutputAdmission>) {
        self.sort_unstable_by(T::cmp);
        let mut released = 0;
        self.dedup_by(|later, previous| {
            let duplicate = later == previous;
            if duplicate {
                crate::partition_driver::count_released_row(later, &mut released);
            }
            duplicate
        });
        if released != 0 {
            admission.expect("compact Python resolution has an output owner").release(released);
        }
    }

    fn len(&self) -> usize {
        BudgetedVec::len(self)
    }
}

impl<T> PythonResolutionRows<T> for () {
    fn try_insert(
        &mut self,
        _: impl FnOnce() -> Result<T, ResourceBudgetError>,
        _: Option<&PythonOutputAdmission>,
    ) -> Result<(), ResourceBudgetError> {
        Ok(())
    }

    fn finalize(&mut self, _: Option<&PythonOutputAdmission>) {}

    fn len(&self) -> usize {
        0
    }
}

#[derive(Debug, Clone)]
struct FileIrCacheEntry {
    parsed: ParsedPythonFileIr,
    resolved: ResolvedFileIr,
}

trait PythonFiles {
    fn parsed_entry(&self, path: &str) -> Option<(&str, &ParsedPythonFileIr)>;

    fn parsed_file(&self, path: &str) -> Option<&ParsedPythonFileIr> {
        self.parsed_entry(path).map(|(_, parsed)| parsed)
    }
}

impl PythonFiles for BTreeMap<String, FileIrCacheEntry> {
    fn parsed_entry(&self, path: &str) -> Option<(&str, &ParsedPythonFileIr)> {
        self.get_key_value(path).map(|(path, entry)| (path.as_str(), &entry.parsed))
    }
}

struct CompactModuleEntry<'a> {
    name: &'a str,
    path: &'a str,
    source_fallback: bool,
}

struct ModuleIndex<'a> {
    by_module: BTreeMap<String, String>,
    compact_by_module: Option<BudgetedVec<CompactModuleEntry<'a>>>,
    output_admission: Option<PythonOutputAdmission>,
}

/// Compatibility records still carry Vec<String>. The overlay cannot attach
/// a field to those public records, so their exact allocation requests are
/// charged to a conservative owner kept through partition and workspace use.
struct PythonOutputAdmission {
    governor: ResourceGovernor,
    hold: RefCell<Option<AdmissionGuard>>,
}

impl PythonOutputAdmission {
    fn new(governor: &ResourceGovernor) -> Self {
        Self { governor: governor.clone(), hold: RefCell::new(None) }
    }

    fn reserve(&self, resource: &'static str, bytes: usize) -> Result<AdmissionGuard, ResourceBudgetError> {
        self.governor.clone().try_admit_guard(
            CapacityClass::TransientWorking, "python-overlay-output", resource, bytes as u64,
        )
    }

    fn keep(&self, guard: AdmissionGuard) {
        let mut held = self.hold.borrow_mut();
        match &mut *held {
            Some(existing) => existing.absorb(guard),
            None => *held = Some(guard),
        }
    }

    fn release(&self, bytes: u64) {
        self.hold.borrow_mut().as_mut().expect("released Python text is admitted").release_part(bytes);
    }

    fn copy_text(&self, text: &str, resource: &'static str) -> Result<String, ResourceBudgetError> {
        let guard = self.reserve(resource, text.len())?;
        let out = copy_admitted_text(text, resource)?;
        self.keep(guard);
        Ok(out)
    }

    fn grow_evidence(&self, list: &mut Vec<String>) -> Result<(), ResourceBudgetError> {
        const RESOURCE: &str = "provenance-growth";
        if list.len() == list.capacity() {
            let capacity = list.capacity().max(2).checked_mul(2)
                .ok_or_else(|| python_text_overflow("python-overlay-output", RESOURCE))?;
            let bytes = capacity.checked_mul(std::mem::size_of::<String>())
                .ok_or_else(|| python_text_overflow("python-overlay-output", RESOURCE))?;
            let guard = self.reserve(RESOURCE, bytes)?;
            let mut next = allocate_admitted_vec(capacity, "python-overlay-output", RESOURCE)?;
            next.append(list);
            *list = next;
            self.keep(guard);
        }
        Ok(())
    }

    fn copy_list<'a>(
        &self, texts: impl ExactSizeIterator<Item = &'a str> + Clone, resource: &'static str,
    ) -> Result<Vec<String>, ResourceBudgetError> {
        let slots = texts.len().checked_mul(std::mem::size_of::<String>())
            .ok_or_else(|| python_text_overflow("python-overlay-output", resource))?;
        let bytes = texts.clone().try_fold(slots, |total, text| total.checked_add(text.len()))
            .ok_or_else(|| python_text_overflow("python-overlay-output", resource))?;
        let guard = self.reserve(resource, bytes)?;
        let mut out = allocate_admitted_vec(texts.len(), "python-overlay-output", resource)?;
        for text in texts {
            out.push(copy_admitted_text(text, resource)?);
        }
        self.keep(guard);
        Ok(out)
    }
}

fn python_text_overflow(phase: &'static str, resource: &'static str) -> ResourceBudgetError {
    ResourceBudgetError::CapacityArithmeticOverflow { phase, resource }
}

fn copy_admitted_text(text: &str, resource: &'static str) -> Result<String, ResourceBudgetError> {
    let mut bytes = allocate_admitted_vec(text.len(), "python-overlay-output", resource)?;
    bytes.extend_from_slice(text.as_bytes());
    Ok(String::from_utf8(bytes).expect("copied UTF-8 text"))
}

fn python_module_path_rank(norm: &str) -> u8 {
    if norm.ends_with("/__init__.py") || norm == "__init__.py" {
        4
    } else if norm.ends_with(".py") {
        3
    } else if norm.ends_with("/__init__.pyi") || norm == "__init__.pyi" {
        2
    } else if norm.ends_with(".pyi") {
        1
    } else {
        0
    }
}

impl<'a> ModuleIndex<'a> {
    fn insert_output<T>(
        &self, rows: &mut impl PythonResolutionRows<T>,
        row: impl FnOnce() -> Result<T, ResourceBudgetError>,
    ) -> Result<(), ResourceBudgetError> {
        rows.try_insert(row, self.output_admission.as_ref())
    }

    fn append_evidence(&self, list: &mut Vec<String>, owned: String) -> Result<(), ResourceBudgetError> {
        if let Some(admission) = self.output_admission.as_ref() {
            admission.grow_evidence(list)?;
        }
        list.push(owned);
        Ok(())
    }

    fn copy_evidence(&self, existing: &[String]) -> Result<Vec<String>, ResourceBudgetError> {
        copy_export_list(existing.iter().map(String::as_str), self.output_admission.as_ref(), "provenance-copy")
    }

    fn singleton_evidence(&self, path: &str) -> Result<Vec<String>, ResourceBudgetError> {
        copy_export_list(std::iter::once(path), self.output_admission.as_ref(), "provenance-copy")
    }

    #[allow(clippy::too_many_arguments)]
    fn output_edge(
        &self,
        src: &str,
        dst: String,
        relation: RelationKind,
        provenance: EdgeProvenanceKind,
        site_file: &str,
        site_line: u32,
        evidence: Vec<String>,
    ) -> Result<PartitionEdge, ResourceBudgetError> {
        let src = self.copy_output_text(src)?;
        let site_file = self.copy_output_text(site_file)?;
        Ok(PartitionEdge::new(src, dst, relation, provenance, site_file, site_line, evidence))
    }

    fn copy_output_parts(&self, prefix: &str, suffix: &str) -> Result<String, ResourceBudgetError> {
        let resource = "resolved-row-text-copy";
        let Some(admission) = self.output_admission.as_ref() else {
            return Ok(format!("{prefix}{suffix}"));
        };
        let len = prefix.len().checked_add(suffix.len())
            .ok_or_else(|| python_text_overflow("python-overlay-output", resource))?;
        let guard = admission.reserve(resource, len)?;
        let mut bytes = allocate_admitted_vec(len, "python-overlay-output", resource)?;
        bytes.extend_from_slice(prefix.as_bytes());
        bytes.extend_from_slice(suffix.as_bytes());
        let text = String::from_utf8(bytes).expect("joined UTF-8 text");
        admission.keep(guard);
        Ok(text)
    }

    fn copy_output_text(&self, text: &str) -> Result<String, ResourceBudgetError> {
        match self.output_admission.as_ref() {
            Some(admission) => admission.copy_text(text, "resolved-row-text-copy"),
            None => Ok(text.to_owned()),
        }
    }

    fn copy_evidence_path(&self, path: &str) -> Result<String, ResourceBudgetError> {
        match self.output_admission.as_ref() {
            Some(admission) => admission.copy_text(path, "provenance-copy"),
            None => Ok(path.to_owned()),
        }
    }

    fn from_files(files: &BTreeMap<String, FileIrCacheEntry>) -> Self {
        Self::from_paths(files.keys().map(String::as_str))
    }

    fn from_paths<'p>(paths: impl IntoIterator<Item = &'p str>) -> Self {
        let mut by_module: BTreeMap<String, String> = BTreeMap::new();
        let mut src_fallbacks: BTreeMap<String, String> = BTreeMap::new();
        for path in paths {
            let norm = normalize_rel_path(path);
            let mod_name = module_name_from_rel_path(&norm);
            if !mod_name.is_empty() {
                let replace = match by_module.get(&mod_name) {
                    None => true,
                    Some(existing) => {
                        python_module_path_rank(&norm) > python_module_path_rank(existing)
                    }
                };
                if replace {
                    by_module.insert(mod_name, norm.clone());
                }
            }
            if let Some(rest) = norm.strip_prefix("src/") {
                let src_mod = module_name_from_rel_path(rest);
                if !src_mod.is_empty() {
                    let replace = match src_fallbacks.get(&src_mod) {
                        None => true,
                        Some(existing) => {
                            python_module_path_rank(&norm) > python_module_path_rank(existing)
                        }
                    };
                    if replace {
                        src_fallbacks.insert(src_mod, norm);
                    }
                }
            }
        }
        for (m, p) in src_fallbacks {
            by_module.entry(m).or_insert(p);
        }
        Self { by_module, compact_by_module: None, output_admission: None }
    }

    fn from_compact_files(
        files: impl Iterator<Item = &'a ParsedPythonFileIr>,
        governor: &ResourceGovernor,
    ) -> Result<Self, ResourceBudgetError> {
        let mut entries = governor.budgeted_vec(
            CapacityClass::TransientWorking, "python-overlay-output", "module-index-rows",
        )?;
        for file in files {
            let name = file.module_name.as_str();
            let path = file.rel_path.as_str();
            if !name.is_empty() {
                entries.try_push(CompactModuleEntry { name, path, source_fallback: false })?;
            }
            if let Some(rest) = path.strip_prefix("src/") {
                // The ordinary fallback normalizes the slice after src/ as
                // its own path. The dropped prefix occupies the same bytes
                // in the dotted name, with one dot in place of each slash.
                let tail = rest.trim_start().trim_start_matches("./").trim_start_matches('/');
                let source_name = if matches!(tail, "__init__.py" | "__init__.pyi") {
                    Some("__init__")
                } else {
                    name.strip_prefix("src.")
                        .and_then(|name| name.get(rest.len() - tail.len()..))
                        .filter(|name| !name.is_empty())
                };
                if let Some(name) = source_name {
                    entries.try_push(CompactModuleEntry { name, path, source_fallback: true })?;
                }
            }
        }
        // A direct module always beats a src fallback. Within the same kind,
        // match the ordinary index's module rank and first path in key order.
        entries.sort_unstable_by(|a, b| {
            a.name.cmp(b.name)
                .then_with(|| a.source_fallback.cmp(&b.source_fallback))
                .then_with(|| python_module_path_rank(b.path).cmp(&python_module_path_rank(a.path)))
                .then_with(|| a.path.cmp(b.path))
        });
        entries.dedup_by(|a, b| a.name == b.name);
        Ok(Self { by_module: BTreeMap::new(), compact_by_module: Some(entries), output_admission: None })
    }

    fn resolve_module(&self, mod_name: &str) -> Option<&str> {
        if let Some(entries) = &self.compact_by_module {
            let entries = entries.as_slice();
            let index = entries.binary_search_by(|entry| entry.name.cmp(mod_name)).ok()?;
            return Some(entries[index].path);
        }
        self.by_module.get(mod_name).map(String::as_str)
    }
}

#[derive(Debug, Clone)]
enum ExportLookup<Evidence = Vec<String>, Text = String, Candidates = Vec<String>> {
    Symbol {
        canonical_key: Text,
        kind: Text,
        via_reexport: bool,
        via_wildcard: bool,
        via_overload_impl: bool,
        evidence_files: Evidence,
    },
    Module {
        rel_path: Text,
        via_reexport: bool,
        via_wildcard: bool,
        evidence_files: Evidence,
    },
    OrdinalTarget {
        candidates: Candidates,
    },
    Ambiguous {
        candidates: Candidates,
        evidence_files: Evidence,
    },
    UnknownWildcard {
        evidence_files: Evidence,
    },
    Cycle,
    NotFound,
}

enum ExportVec<T> {
    Ordinary(Vec<T>),
    Governed(BudgetedVec<T>),
}

impl<T> ExportVec<T> {
    fn new(governor: Option<&ResourceGovernor>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        match governor {
            Some(governor) => Ok(Self::Governed(governor.budgeted_vec(
                CapacityClass::TransientWorking, "python-named-export", resource,
            )?)),
            None => Ok(Self::Ordinary(Vec::new())),
        }
    }

    fn try_insert(&mut self, index: usize, value: T) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(items) => { items.insert(index, value); Ok(()) }
            Self::Governed(items) => items.try_insert(index, value),
        }
    }

    fn try_push(&mut self, value: T) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(items) => { items.push(value); Ok(()) }
            Self::Governed(items) => items.try_push(value),
        }
    }

    fn pop(&mut self) -> Option<T> {
        match self {
            Self::Ordinary(items) => items.pop(),
            Self::Governed(items) => items.pop(),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Ordinary(items) => items.clear(),
            Self::Governed(items) => items.clear(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Ordinary(items) => items.as_mut_slice(),
            Self::Governed(items) => items.as_mut_slice(),
        }
    }

    fn swap_remove(&mut self, index: usize) -> T {
        match self {
            Self::Ordinary(items) => items.swap_remove(index),
            Self::Governed(items) => items.swap_remove(index),
        }
    }
}

impl<T> std::ops::Deref for ExportVec<T> {
    type Target = [T];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Ordinary(items) => items.as_slice(),
            Self::Governed(items) => items.as_slice(),
        }
    }
}

impl<T: Ord> ExportVec<T> {
    fn try_add_sorted(&mut self, item: T) -> Result<(), ResourceBudgetError> {
        if let Err(index) = self.binary_search(&item) {
            self.try_insert(index, item)?;
        }
        Ok(())
    }
}

trait PythonDependencyRows {
    fn empty(admission: Option<&PythonOutputAdmission>, resource: &'static str) -> Result<Self, ResourceBudgetError>
    where
        Self: Sized;
    fn record(&mut self, key: &str, admission: Option<&PythonOutputAdmission>) -> Result<(), ResourceBudgetError>;
    fn iter_keys(&self) -> impl Iterator<Item = &String>;
}

impl PythonDependencyRows for () {
    fn empty(_: Option<&PythonOutputAdmission>, _: &'static str) -> Result<Self, ResourceBudgetError> {
        Ok(())
    }

    fn record(&mut self, _: &str, _: Option<&PythonOutputAdmission>) -> Result<(), ResourceBudgetError> {
        Ok(())
    }

    fn iter_keys(&self) -> impl Iterator<Item = &String> {
        std::iter::empty()
    }
}

impl PythonDependencyRows for BTreeSet<String> {
    fn empty(_: Option<&PythonOutputAdmission>, _: &'static str) -> Result<Self, ResourceBudgetError> {
        Ok(BTreeSet::new())
    }

    fn record(&mut self, key: &str, _: Option<&PythonOutputAdmission>) -> Result<(), ResourceBudgetError> {
        if !self.contains(key) {
            self.insert(key.to_owned());
        }
        Ok(())
    }

    fn iter_keys(&self) -> impl Iterator<Item = &String> {
        self.iter()
    }
}

impl PythonDependencyRows for ExportVec<String> {
    fn empty(admission: Option<&PythonOutputAdmission>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        ExportVec::new(admission.map(|owner| &owner.governor), resource)
    }

    fn record(&mut self, key: &str, admission: Option<&PythonOutputAdmission>) -> Result<(), ResourceBudgetError> {
        if let Err(index) = self.binary_search_by(|item| item.as_str().cmp(key)) {
            let text = match admission {
                Some(owner) => owner.copy_text(key, "dependency-key-text")?,
                None => key.to_owned(),
            };
            self.try_insert(index, text)?;
        }
        Ok(())
    }

    fn iter_keys(&self) -> impl Iterator<Item = &String> {
        self[..].iter()
    }
}

enum ExportText {
    Ordinary(String),
    Governed(BudgetedVec<u8>),
}

impl ExportText {
    fn new(governor: Option<&ResourceGovernor>, parts: &[&str]) -> Result<Self, ResourceBudgetError> {
        Self::new_for(governor, parts, "candidate-text")
    }

    fn new_for(
        governor: Option<&ResourceGovernor>, parts: &[&str], resource: &'static str,
    ) -> Result<Self, ResourceBudgetError> {
        let Some(governor) = governor else { return Ok(Self::Ordinary(parts.concat())); };
        const PHASE: &str = "python-named-export";
        let bytes = parts.iter().try_fold(0usize, |sum, part| sum.checked_add(part.len()))
            .ok_or_else(|| python_text_overflow(PHASE, resource))?;
        let mut buffer = governor.budgeted_vec_with_capacity(
            bytes, CapacityClass::TransientWorking, PHASE, resource,
        )?;
        for part in parts {
            buffer.try_extend_from_slice(part.as_bytes())?;
        }
        Ok(Self::Governed(buffer))
    }

    fn formatted(
        governor: Option<&ResourceGovernor>, args: std::fmt::Arguments<'_>,
    ) -> Result<Self, ResourceBudgetError> {
        use std::fmt::{self, Write};

        let Some(governor) = governor else { return Ok(Self::Ordinary(fmt::format(args))); };

        struct Writer<'a> {
            buf: &'a mut BudgetedVec<u8>,
            error: Option<ResourceBudgetError>,
        }

        impl Write for Writer<'_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.buf.try_extend_from_slice(text.as_bytes()).map_err(|error| {
                    self.error = Some(error);
                    fmt::Error
                })
            }
        }

        let mut buffer = governor.budgeted_vec(
            CapacityClass::TransientWorking, "python-named-export", "candidate-text",
        )?;
        let mut writer = Writer { buf: &mut buffer, error: None };
        if writer.write_fmt(args).is_err() {
            return Err(writer.error.expect("formatters for names and line numbers only report write failure"));
        }
        Ok(Self::Governed(buffer))
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Ordinary(text) => text,
            Self::Governed(bytes) => std::str::from_utf8(bytes.as_slice()).expect("UTF-8 fragments"),
        }
    }

    fn into_owned(self, admission: Option<&PythonOutputAdmission>) -> Result<String, ResourceBudgetError> {
        match self {
            Self::Ordinary(text) => Ok(text),
            Self::Governed(bytes) => {
                let Some(admission) = admission else { unreachable!("governed text has an output owner"); };
                let text = std::str::from_utf8(bytes.as_slice()).expect("UTF-8 fragments");
                admission.copy_text(text, "identity-copy")
            }
        }
    }
}

fn copy_export_list<'a>(
    items: impl ExactSizeIterator<Item = &'a str> + Clone,
    admission: Option<&PythonOutputAdmission>,
    resource: &'static str,
) -> Result<Vec<String>, ResourceBudgetError> {
    match admission {
        Some(admission) => admission.copy_list(items, resource),
        None => Ok(items.map(str::to_owned).collect()),
    }
}

type BorrowedExport<'a> = ExportLookup<ExportVec<&'a str>, ExportText, ExportVec<ExportText>>;

fn export_import_module(
    importer: &str,
    imp: &RawScopedImport,
    governor: Option<&ResourceGovernor>,
) -> Result<Option<ExportText>, ResourceBudgetError> {
    let Some(governor) = governor else {
        return Ok(resolve_import_module(importer, imp.relative_level, imp.module.as_deref())
            .map(ExportText::Ordinary));
    };
    let module = imp.module.as_deref().map(str::trim).filter(|name| !name.is_empty());
    if imp.relative_level == 0 {
        return module.map(|name| ExportText::new(Some(governor), &[name])).transpose();
    }

    // Governed callers supply a canonical path from the Python file index.
    let mut package = importer;
    for level in 0..imp.relative_level {
        if level != 0 && package.is_empty() {
            return Ok(None);
        }
        package = package.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    let suffix = module.unwrap_or("");
    if package.is_empty() && suffix.is_empty() {
        return Ok(None);
    }
    const PHASE: &str = "python-named-export";
    const RESOURCE: &str = "import-module-key";
    let join = !package.is_empty() && !suffix.is_empty();
    let len = package.len().checked_add(suffix.len()).and_then(|len| len.checked_add(usize::from(join)))
        .ok_or_else(|| python_text_overflow(PHASE, RESOURCE))?;
    let mut key = governor.budgeted_vec_with_capacity(len, CapacityClass::TransientWorking, PHASE, RESOURCE)?;
    for (index, part) in package.split('/').enumerate() {
        if index != 0 {
            key.try_push(b'.')?;
        }
        key.try_extend_from_slice(part.as_bytes())?;
    }
    if join {
        key.try_push(b'.')?;
    }
    key.try_extend_from_slice(suffix.as_bytes())?;
    Ok(Some(ExportText::Governed(key)))
}

fn export_paths<'a>(
    governor: Option<&ResourceGovernor>,
    paths: &[&'a str],
) -> Result<ExportVec<&'a str>, ResourceBudgetError> {
    let mut list = ExportVec::new(governor, "evidence-paths")?;
    for path in paths {
        list.try_push(*path)?;
    }
    Ok(list)
}

impl BorrowedExport<'_> {
    fn own_evidence(self, admission: Option<&PythonOutputAdmission>) -> Result<ExportLookup, ResourceBudgetError> {
        let own = |evidence: ExportVec<&str>| {
            copy_export_list(evidence.iter().copied(), admission, "provenance-copy")
        };
        let own_candidates = |candidates: ExportVec<ExportText>| {
            copy_export_list(candidates.iter().map(ExportText::as_str), admission, "candidate-copy")
        };
        Ok(match self {
            Self::Symbol { canonical_key, kind, via_reexport, via_wildcard, via_overload_impl, evidence_files } =>
                ExportLookup::Symbol {
                    canonical_key: canonical_key.into_owned(admission)?,
                    kind: kind.into_owned(admission)?,
                    via_reexport, via_wildcard, via_overload_impl,
                    evidence_files: own(evidence_files)?,
                },
            Self::Module { rel_path, via_reexport, via_wildcard, evidence_files } =>
                ExportLookup::Module {
                    rel_path: rel_path.into_owned(admission)?, via_reexport, via_wildcard,
                    evidence_files: own(evidence_files)?,
                },
            Self::OrdinalTarget { candidates } =>
                ExportLookup::OrdinalTarget { candidates: own_candidates(candidates)? },
            Self::Ambiguous { candidates, evidence_files } =>
                ExportLookup::Ambiguous {
                    candidates: own_candidates(candidates)?,
                    evidence_files: own(evidence_files)?,
                },
            Self::UnknownWildcard { evidence_files } =>
                ExportLookup::UnknownWildcard { evidence_files: own(evidence_files)? },
            Self::Cycle => ExportLookup::Cycle,
            Self::NotFound => ExportLookup::NotFound,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LocalNameTarget {
    Symbol {
        canonical_key: String,
        kind: String,
        from_import: bool,
        provenance_override: Option<EdgeProvenanceKind>,
        evidence_files: Vec<String>,
    },
    Module {
        rel_path: String,
        evidence_files: Vec<String>,
    },
    NamespacePackage {
        prefix: String,
        evidence_files: Vec<String>,
    },
    ExternalStdlib {
        module: String,
        symbol: Option<String>,
    },
    LocalValueBinding,
    OrdinalTarget {
        candidates: Vec<String>,
    },
    Ambiguous {
        candidates: Vec<String>,
    },
    Unbound,
}

impl LocalNameTarget {
    fn copy_with_admission(
        &self, admission: Option<&PythonOutputAdmission>,
    ) -> Result<Self, ResourceBudgetError> {
        let Some(admission) = admission else { return Ok(self.clone()); };
        let text = |value: &str| admission.copy_text(value, "identity-copy");
        let evidence = |values: &[String]| {
            admission.copy_list(values.iter().map(String::as_str), "provenance-copy")
        };
        let candidates = |values: &[String]| {
            admission.copy_list(values.iter().map(String::as_str), "candidate-copy")
        };
        Ok(match self {
            Self::Symbol { canonical_key, kind, from_import, provenance_override, evidence_files } => Self::Symbol {
                canonical_key: text(canonical_key)?,
                kind: text(kind)?,
                from_import: *from_import,
                provenance_override: *provenance_override,
                evidence_files: evidence(evidence_files)?,
            },
            Self::Module { rel_path, evidence_files } => Self::Module {
                rel_path: text(rel_path)?,
                evidence_files: evidence(evidence_files)?,
            },
            Self::NamespacePackage { prefix, evidence_files } => Self::NamespacePackage {
                prefix: text(prefix)?,
                evidence_files: evidence(evidence_files)?,
            },
            Self::ExternalStdlib { module, symbol } => Self::ExternalStdlib {
                module: text(module)?,
                symbol: symbol.as_deref().map(text).transpose()?,
            },
            Self::OrdinalTarget { candidates: values } => Self::OrdinalTarget {
                candidates: candidates(values)?,
            },
            Self::Ambiguous { candidates: values } => Self::Ambiguous {
                candidates: candidates(values)?,
            },
            Self::LocalValueBinding => Self::LocalValueBinding,
            Self::Unbound => Self::Unbound,
        })
    }
}

fn find_symbol_in_file<'a>(
    parsed: &'a ParsedPythonFileIr,
    canonical_key: &str,
) -> Option<(&'a ParsedPythonFileIr, &'a PythonSymbol)> {
    parsed
        .extraction
        .symbols
        .iter()
        .find(|symbol| {
            symbol.key.canonical_parts().into_iter()
                .try_fold(canonical_key, |rest, part| rest.strip_prefix(part)) == Some("")
        })
        .map(|s| (parsed, s))
}

fn find_symbol_in_workspace<'a>(
    files: &'a dyn PythonFiles,
    canonical_key: &str,
) -> Option<(&'a ParsedPythonFileIr, &'a PythonSymbol)> {
    let (file_part, _) = canonical_key.split_once("::")?;
    let parsed = files.parsed_file(file_part)?;
    find_symbol_in_file(parsed, canonical_key)
}

/// Each recursive frame borrows its ancestor's identity. A branch returns
/// without changing that ancestry, matching the old clone-and-remove behavior.
struct ExportVisit<'a> {
    file: &'a str,
    name: &'a str,
    parent: Option<&'a ExportVisit<'a>>,
}

impl ExportVisit<'_> {
    fn contains(&self, file: &str, name: &str) -> bool {
        let mut frame = Some(self);
        while let Some(visit) = frame {
            if visit.file == file && visit.name == name {
                return true;
            }
            frame = visit.parent;
        }
        false
    }
}

fn resolve_module_export(
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    target_rel_path: &str,
    export_name: &str,
) -> Result<ExportLookup, ResourceBudgetError> {
    let admission = mod_index.output_admission.as_ref();
    let governor = admission.map(|owner| &owner.governor);
    resolve_borrowed_export(files, mod_index, target_rel_path, export_name, 0, None, governor)?
        .own_evidence(admission)
}

fn resolve_borrowed_export<'a>(
    files: &'a dyn PythonFiles,
    mod_index: &'a ModuleIndex,
    target_rel_path: &str,
    export_name: &str,
    depth: usize,
    visited: Option<&ExportVisit<'_>>,
    governor: Option<&ResourceGovernor>,
) -> Result<BorrowedExport<'a>, ResourceBudgetError> {
    resolve_borrowed_export_at(files, mod_index, target_rel_path, export_name, depth, visited, None, governor)
}

fn resolve_borrowed_export_at<'a>(
    files: &'a dyn PythonFiles,
    mod_index: &'a ModuleIndex,
    target_rel_path: &str,
    export_name: &str,
    depth: usize,
    visited: Option<&ExportVisit<'_>>,
    max_byte: Option<usize>,
    governor: Option<&ResourceGovernor>,
) -> Result<BorrowedExport<'a>, ResourceBudgetError> {
    if depth > MAX_EXPORT_DEPTH {
        return Ok(ExportLookup::Cycle);
    }
    let frame = ExportVisit { file: target_rel_path, name: export_name, parent: visited };
    let visited = if max_byte.is_none() {
        if visited.is_some_and(|current| current.contains(target_rel_path, export_name)) {
            return Ok(ExportLookup::Cycle);
        }
        Some(&frame)
    } else {
        // A byte-limited alias lookup does not insert or remove its own key.
        visited
    };
    resolve_module_export_inner(
        files, mod_index, target_rel_path, export_name, depth, visited, max_byte, governor,
    )
}

fn resolve_symbol_group<'a>(
    target_rel_path: &'a str,
    syms: &[&PythonSymbol],
    governor: Option<&ResourceGovernor>,
) -> Result<BorrowedExport<'a>, ResourceBudgetError> {
    let symbols = || -> Result<_, ResourceBudgetError> {
        let mut candidates = ExportVec::new(governor, "candidate-keys")?;
        for symbol in syms {
            candidates.try_push(ExportText::new(governor, &symbol.key.canonical_parts())?)?;
        }
        Ok(candidates)
    };
    if syms.iter().any(|s| s.identity_stability == crate::python::IdentityStability::SnapshotOrdinalOnly) {
        return Ok(ExportLookup::OrdinalTarget { candidates: symbols()? });
    }
    let mut non_overloads = syms.iter().copied().filter(|s| {
        !s.decorators.iter().any(|d| d == "overload" || d.ends_with(".overload"))
    });
    let concrete = if syms.len() == 1 {
        Some((syms[0], false))
    } else {
        non_overloads.next().filter(|_| non_overloads.next().is_none()).map(|s| (s, true))
    };
    if let Some((symbol, via_overload_impl)) = concrete {
        return Ok(ExportLookup::Symbol {
            canonical_key: ExportText::new(governor, &symbol.key.canonical_parts())?,
            kind: ExportText::new(governor, &[&symbol.kind])?,
            via_reexport: false,
            via_wildcard: false,
            via_overload_impl,
            evidence_files: export_paths(governor, &[target_rel_path])?,
        });
    }
    Ok(ExportLookup::Ambiguous {
        candidates: symbols()?,
        evidence_files: export_paths(governor, &[target_rel_path])?,
    })
}

fn resolve_module_export_inner<'a>(
    files: &'a dyn PythonFiles,
    mod_index: &'a ModuleIndex,
    target_rel_path: &str,
    export_name: &str,
    depth: usize,
    visited: Option<&ExportVisit<'_>>,
    max_byte: Option<usize>,
    governor: Option<&ResourceGovernor>,
) -> Result<BorrowedExport<'a>, ResourceBudgetError> {
    let Some((target_rel_path, parsed)) = files.parsed_entry(target_rel_path) else {
        return Ok(ExportLookup::NotFound);
    };

    let byte_limit = max_byte.unwrap_or(usize::MAX);

    let mut active_candidates = ExportVec::new(governor, "branch-candidates")?;
    let mut has_unconditional_binding = false;
    let mut has_unresolved_wildcard_since_uncond = false;
    let mut dep_evidence_files = export_paths(governor, &[target_rel_path])?;

    let resolve_explicit_in_imp = |imp: &RawScopedImport, orig: &str, has_alias: bool| -> Result<BorrowedExport<'a>, ResourceBudgetError> {
        if imp.module.is_none() && imp.relative_level == 0 {
            let lookup_mod = if has_alias {
                orig
            } else {
                orig.split('.').next().unwrap_or(orig)
            };
            if let Some(mfile) = mod_index.resolve_module(lookup_mod) {
                return Ok(ExportLookup::Module {
                    rel_path: ExportText::new(governor, &[mfile])?,
                    via_reexport: true,
                    via_wildcard: false,
                    evidence_files: export_paths(governor, &[target_rel_path, mfile])?,
                });
            }
            return Ok(ExportLookup::NotFound);
        }
        let Some(base_mod) = export_import_module(target_rel_path, imp, governor)? else {
            return Ok(ExportLookup::NotFound);
        };
        let submod = ExportText::new(governor, &[base_mod.as_str(), ".", orig])?;
        if let Some(sub_file) = mod_index.resolve_module(submod.as_str()) {
            return Ok(ExportLookup::Module {
                rel_path: ExportText::new(governor, &[sub_file])?,
                via_reexport: true,
                via_wildcard: false,
                evidence_files: export_paths(governor, &[target_rel_path, sub_file])?,
            });
        }
        let Some(src_file) = mod_index.resolve_module(base_mod.as_str()) else {
            return Ok(ExportLookup::NotFound);
        };
        Ok(match resolve_borrowed_export(
            files,
            mod_index,
            src_file,
            orig,
            depth + 1,
            visited,
            governor,
        )? {
            ExportLookup::Symbol {
                canonical_key,
                kind,
                via_wildcard,
                via_overload_impl,
                mut evidence_files,
                ..
            } => {
                if !evidence_files.contains(&target_rel_path) {
                    evidence_files.try_insert(0, target_rel_path)?;
                }
                ExportLookup::Symbol {
                    canonical_key,
                    kind,
                    via_reexport: true,
                    via_wildcard,
                    via_overload_impl,
                    evidence_files,
                }
            }
            ExportLookup::Module {
                rel_path,
                via_wildcard,
                mut evidence_files,
                ..
            } => {
                if !evidence_files.contains(&target_rel_path) {
                    evidence_files.try_insert(0, target_rel_path)?;
                }
                ExportLookup::Module {
                    rel_path,
                    via_reexport: true,
                    via_wildcard,
                    evidence_files,
                }
            }
            ExportLookup::Ambiguous {
                candidates,
                mut evidence_files,
            } => {
                if !evidence_files.contains(&target_rel_path) {
                    evidence_files.try_insert(0, target_rel_path)?;
                }
                ExportLookup::Ambiguous {
                    candidates,
                    evidence_files,
                }
            }
            ExportLookup::UnknownWildcard { mut evidence_files } => {
                if !evidence_files.contains(&target_rel_path) {
                    evidence_files.try_insert(0, target_rel_path)?;
                }
                ExportLookup::UnknownWildcard { evidence_files }
            }
            other => other,
        })
    };

    enum ModBindEvent<'a> {
        Symbol(&'a PythonSymbol),
        Alias(&'a RawAliasDef),
        ExplicitImport {
            imp: &'a RawScopedImport,
            orig: &'a str,
            has_alias: bool,
        },
        WildcardImport(&'a RawScopedImport),
    }

    let mut events = ExportVec::new(governor, "binding-events")?;
    let mut seq = 0usize;
    for sym in &parsed.extraction.symbols {
        if sym.container.is_none() && sym.name == export_name && sym.start_byte < byte_limit {
            events.try_push((sym.start_byte, seq, ModBindEvent::Symbol(sym)))?;
            seq += 1;
        }
    }
    if let Some(defs) = parsed.module_aliases.get(export_name) {
        for def in defs {
            if def.byte_offset < byte_limit {
                events.try_push((def.byte_offset, seq, ModBindEvent::Alias(def)))?;
                seq += 1;
            }
        }
    }
    for imp in &parsed.scoped_imports {
        if imp.scope_id != 0 || imp.byte_offset >= byte_limit {
            continue;
        }
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let bound = alias
                    .as_deref()
                    .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                if bound == export_name {
                    events.try_push((
                        imp.byte_offset,
                        seq,
                        ModBindEvent::ExplicitImport {
                            imp,
                            orig: orig.as_str(),
                            has_alias: alias.is_some(),
                        },
                    ))?;
                    seq += 1;
                }
            }
        } else {
            for (orig, alias) in &imp.names {
                if orig == "*" {
                    events.try_push((imp.byte_offset, seq, ModBindEvent::WildcardImport(imp)))?;
                    seq += 1;
                } else {
                    let bound = alias.as_deref().unwrap_or(orig.as_str());
                    if bound == export_name {
                        events.try_push((
                            imp.byte_offset,
                            seq,
                            ModBindEvent::ExplicitImport {
                                imp,
                                orig: orig.as_str(),
                                has_alias: alias.is_some(),
                            },
                        ))?;
                        seq += 1;
                    }
                }
            }
        }
    }
    events.as_mut_slice().sort_unstable_by_key(|(b, s, _)| (*b, *s));

    let mut idx = 0usize;
    while idx < events.len() {
        match &events[idx].2 {
            ModBindEvent::Symbol(_) => {
                let mut sym_group = ExportVec::new(governor, "symbol-group")?;
                while idx < events.len() {
                    if let ModBindEvent::Symbol(s) = &events[idx].2 {
                        sym_group.try_push(*s)?;
                        idx += 1;
                    } else {
                        break;
                    }
                }
                let lookup = resolve_symbol_group(target_rel_path, &sym_group, governor)?;
                active_candidates.clear();
                has_unresolved_wildcard_since_uncond = false;
                has_unconditional_binding = true;
                active_candidates.try_push(lookup)?;
            }
            ModBindEvent::Alias(def) => {
                let lookup = match &def.target {
                    RawNameExpr::Simple(target_name) => {
                        if target_name == export_name {
                            resolve_borrowed_export_at(
                                files,
                                mod_index,
                                target_rel_path,
                                target_name,
                                depth + 1,
                                visited,
                                Some(def.byte_offset),
                                governor,
                            )?
                        } else {
                            resolve_borrowed_export(
                                files,
                                mod_index,
                                target_rel_path,
                                target_name,
                                depth + 1,
                                visited,
                                governor,
                            )?
                        }
                    }
                    RawNameExpr::Attribute {
                        receiver_chain,
                        attr,
                    } => {
                        let mut res = ExportLookup::NotFound;
                        if let Some(first) = receiver_chain.first() {
                            if let ExportLookup::Module {
                                rel_path: sub_file,
                                mut evidence_files,
                                ..
                            } = resolve_borrowed_export_at(
                                files,
                                mod_index,
                                target_rel_path,
                                first,
                                depth + 1,
                                visited,
                                Some(def.byte_offset),
                                governor,
                            )? {
                                let mut cur_file = sub_file;
                                let mut chain_ok = true;
                                for seg in receiver_chain.iter().skip(1) {
                                    if let ExportLookup::Module { rel_path, .. } =
                                        resolve_borrowed_export(
                                            files,
                                            mod_index,
                                            cur_file.as_str(),
                                            seg,
                                            depth + 1,
                                            visited,
                                            governor,
                                        )?
                                    {
                                        cur_file = rel_path;
                                    } else {
                                        chain_ok = false;
                                        break;
                                    }
                                }
                                if chain_ok {
                                    res = resolve_borrowed_export(
                                        files,
                                        mod_index,
                                        cur_file.as_str(),
                                        attr,
                                        depth + 1,
                                        visited,
                                        governor,
                                    )?;
                                    if let ExportLookup::Symbol {
                                        evidence_files: ref mut sub_ev,
                                        via_reexport,
                                        ..
                                    } = &mut res
                                    {
                                        *via_reexport = true;
                                        for ef in sub_ev.iter() {
                                            if !evidence_files.contains(ef) {
                                                evidence_files.try_push(ef)?;
                                            }
                                        }
                                        *sub_ev = evidence_files;
                                    }
                                }
                            }
                        }
                        res
                    }
                    RawNameExpr::Dynamic(_) => ExportLookup::NotFound,
                };
                let lookup = match lookup {
                    ExportLookup::Symbol {
                        canonical_key,
                        kind,
                        via_wildcard,
                        via_overload_impl,
                        mut evidence_files,
                        ..
                    } => {
                        if !evidence_files.contains(&target_rel_path) {
                            evidence_files.try_insert(0, target_rel_path)?;
                        }
                        ExportLookup::Symbol {
                            canonical_key,
                            kind,
                            via_reexport: true,
                            via_wildcard,
                            via_overload_impl,
                            evidence_files,
                        }
                    }
                    other => other,
                };
                if let ExportLookup::Symbol { evidence_files, .. }
                | ExportLookup::Module { evidence_files, .. }
                | ExportLookup::Ambiguous { evidence_files, .. }
                | ExportLookup::UnknownWildcard { evidence_files } = &lookup
                {
                    for path in evidence_files.iter().copied() {
                        dep_evidence_files.try_add_sorted(path)?;
                    }
                }
                if !def.is_conditional {
                    active_candidates.clear();
                    has_unresolved_wildcard_since_uncond = false;
                    has_unconditional_binding = true;
                }
                active_candidates.try_push(lookup)?;
                idx += 1;
            }
            ModBindEvent::ExplicitImport {
                imp,
                orig,
                has_alias,
            } => {
                let lookup = resolve_explicit_in_imp(imp, orig, *has_alias)?;
                match &lookup {
                    ExportLookup::Symbol { evidence_files, .. }
                    | ExportLookup::Module { evidence_files, .. }
                    | ExportLookup::Ambiguous { evidence_files, .. }
                    | ExportLookup::UnknownWildcard { evidence_files } => {
                        for path in evidence_files.iter().copied() {
                            dep_evidence_files.try_add_sorted(path)?;
                        }
                    }
                    _ => {}
                }
                if !imp.is_conditional {
                    active_candidates.clear();
                    has_unresolved_wildcard_since_uncond = false;
                    has_unconditional_binding = true;
                }
                active_candidates.try_push(lookup)?;
                idx += 1;
            }
            ModBindEvent::WildcardImport(imp) => {
                let src_opt = export_import_module(target_rel_path, imp, governor)?
                .and_then(|bm| mod_index.resolve_module(bm.as_str()))
                .and_then(|sf| files.parsed_file(sf).map(|se| (sf, se)));

                if let Some((src_file, src_entry)) = src_opt {
                    dep_evidence_files.try_add_sorted(src_file)?;
                    let allowed = match &src_entry.static_all_exports {
                        Some(all) => all.binary_search_by(|name| name.as_str().cmp(export_name)).is_ok(),
                        None => !export_name.starts_with('_'),
                    };
                    if allowed {
                        let mut lookup = resolve_borrowed_export(
                            files,
                            mod_index,
                            src_file,
                            export_name,
                            depth + 1,
                            visited,
                            governor,
                        )?;
                        match &mut lookup {
                            ExportLookup::NotFound => {
                                idx += 1;
                                continue;
                            }
                            ExportLookup::UnknownWildcard { evidence_files } => {
                                for path in evidence_files.iter().copied() {
                                    dep_evidence_files.try_add_sorted(path)?;
                                }
                                has_unresolved_wildcard_since_uncond = true;
                                idx += 1;
                                continue;
                            }
                            ExportLookup::Symbol {
                                via_reexport,
                                via_wildcard,
                                evidence_files,
                                ..
                            } => {
                                *via_reexport = true;
                                *via_wildcard = true;
                                if !evidence_files.contains(&target_rel_path) {
                                    evidence_files.try_insert(0, target_rel_path)?;
                                }
                                for path in evidence_files.iter().copied() {
                                    dep_evidence_files.try_add_sorted(path)?;
                                }
                            }
                            ExportLookup::Module {
                                via_reexport,
                                via_wildcard,
                                evidence_files,
                                ..
                            } => {
                                *via_reexport = true;
                                *via_wildcard = true;
                                if !evidence_files.contains(&target_rel_path) {
                                    evidence_files.try_insert(0, target_rel_path)?;
                                }
                                for path in evidence_files.iter().copied() {
                                    dep_evidence_files.try_add_sorted(path)?;
                                }
                            }
                            ExportLookup::Ambiguous { evidence_files, .. } => {
                                if !evidence_files.contains(&target_rel_path) {
                                    evidence_files.try_insert(0, target_rel_path)?;
                                }
                                for path in evidence_files.iter().copied() {
                                    dep_evidence_files.try_add_sorted(path)?;
                                }
                            }
                            _ => {}
                        }
                        if !imp.is_conditional
                            && matches!(
                                lookup,
                                ExportLookup::Symbol { .. } | ExportLookup::Module { .. }
                            )
                        {
                            active_candidates.clear();
                            has_unresolved_wildcard_since_uncond = false;
                            has_unconditional_binding = true;
                        }
                        active_candidates.try_push(lookup)?;
                    }
                } else {
                    has_unresolved_wildcard_since_uncond = true;
                }
                idx += 1;
            }
        }
    }

    if active_candidates.is_empty()
        || active_candidates
            .iter()
            .all(|c| matches!(c, ExportLookup::NotFound | ExportLookup::UnknownWildcard { .. }))
    {
        if has_unresolved_wildcard_since_uncond
            || active_candidates
                .iter()
                .any(|c| matches!(c, ExportLookup::UnknownWildcard { .. }))
        {
            return Ok(ExportLookup::UnknownWildcard {
                evidence_files: dep_evidence_files,
            });
        }
        return Ok(ExportLookup::NotFound);
    }

    let (cycle, missing, wildcard);
    let mut distinct_keys = ExportVec::new(governor, "distinct-candidates")?;
    let mut has_ordinal = false;
    let mut has_ambiguous = false;
    let mut has_cycle = false;
    let mut has_missing = false;
    let mut has_unknown_wildcard = has_unresolved_wildcard_since_uncond;
    let mut concrete_example = None;

    for (index, cand) in active_candidates.iter().enumerate() {
        match cand {
            ExportLookup::Symbol { canonical_key, .. } |
            ExportLookup::Module { rel_path: canonical_key, .. } => {
                distinct_keys.try_add_sorted(canonical_key.as_str())?;
                concrete_example.get_or_insert(index);
            }
            ExportLookup::OrdinalTarget { candidates } => {
                has_ordinal |= !candidates.is_empty();
                for key in candidates.iter() {
                    distinct_keys.try_add_sorted(key.as_str())?;
                }
            }
            ExportLookup::Ambiguous { candidates, .. } => {
                has_ambiguous = true;
                for key in candidates.iter() {
                    distinct_keys.try_add_sorted(key.as_str())?;
                }
            }
            ExportLookup::Cycle => has_cycle = true,
            ExportLookup::NotFound => has_missing = true,
            ExportLookup::UnknownWildcard { .. } => has_unknown_wildcard = true,
        }
    }

    if has_cycle && active_candidates.len() == 1 && !has_unresolved_wildcard_since_uncond {
        return Ok(ExportLookup::Cycle);
    }
    if has_ordinal
        && !has_ambiguous
        && !has_cycle
        && active_candidates.len() == 1
        && !has_unresolved_wildcard_since_uncond
    {
        drop(distinct_keys);
        return Ok(active_candidates.swap_remove(0));
    }
    cycle = has_cycle.then(|| ExportText::new(governor, &["<cycle:", export_name, ">"])).transpose()?;
    missing = has_missing.then(|| ExportText::new(governor, &["<unresolved:", export_name, ">"])).transpose()?;
    wildcard = has_unknown_wildcard.then(|| ExportText::new(governor, &["<unresolved_wildcard:", export_name, ">"])).transpose()?;
    for synthetic in [&cycle, &missing, &wildcard].into_iter().flatten() {
        distinct_keys.try_add_sorted(synthetic.as_str())?;
    }

    if has_unconditional_binding
        && !has_unresolved_wildcard_since_uncond
        && !has_cycle
        && !has_ordinal
        && !has_ambiguous
        && distinct_keys.len() == 1
    {
        if let Some(index) = concrete_example {
            drop(distinct_keys);
            let mut res = active_candidates.swap_remove(index);
            match &mut res {
                ExportLookup::Symbol { evidence_files, .. }
                | ExportLookup::Module { evidence_files, .. } => {
                    for ef in dep_evidence_files.iter().copied() {
                        if !evidence_files.contains(&ef) {
                            evidence_files.try_push(ef)?;
                        }
                    }
                }
                _ => {}
            }
            return Ok(res);
        }
    }

    let mut candidates = ExportVec::new(governor, "candidate-keys")?;
    for key in distinct_keys.iter() {
        candidates.try_push(ExportText::new(governor, &[key])?)?;
    }
    Ok(ExportLookup::Ambiguous { candidates, evidence_files: dep_evidence_files })
}

struct PublicExportSurface<'a> {
    names: ExportVec<&'a str>,
    dependency_files: ExportVec<&'a str>,
}

fn visit_public_exports<'a>(
    files: &'a dyn PythonFiles,
    mod_index: &'a ModuleIndex,
    target_rel_path: &'a str,
    depth: usize,
    visited: Option<&ExportVisit<'_>>,
    surface: &mut PublicExportSurface<'a>,
    governor: Option<&ResourceGovernor>,
) -> Result<bool, ResourceBudgetError> {
    if depth > MAX_EXPORT_DEPTH || visited.is_some_and(|frame| frame.contains(target_rel_path, "")) {
        // A depth limit or cycle leaves the wildcard surface unproven.
        return Ok(true);
    }
    let Some(parsed) = files.parsed_file(target_rel_path) else {
        return Ok(true);
    };
    surface.dependency_files.try_add_sorted(target_rel_path)?;
    let frame = ExportVisit { file: target_rel_path, name: "", parent: visited };

    if let Some(all) = &parsed.static_all_exports {
        for name in all {
            surface.names.try_add_sorted(name)?;
        }
        return Ok(false);
    }

    for sym in &parsed.extraction.symbols {
        if sym.container.is_none() && !sym.name.starts_with('_') {
            surface.names.try_add_sorted(&sym.name)?;
        }
    }
    for alias in parsed.module_aliases.keys() {
        if !alias.starts_with('_') {
            surface.names.try_add_sorted(alias)?;
        }
    }
    let mut has_unknown = false;
    for imp in parsed.scoped_imports.iter().filter(|imp| imp.scope_id == 0) {
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let bound = alias.as_deref().unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                if !bound.starts_with('_') {
                    surface.names.try_add_sorted(bound)?;
                }
            }
            continue;
        }
        for (orig, alias) in &imp.names {
            if orig == "*" {
                let base = export_import_module(target_rel_path, imp, governor)?;
                if let Some(source) = base.as_ref().and_then(|name| mod_index.resolve_module(name.as_str())) {
                    has_unknown |= visit_public_exports(
                        files, mod_index, source, depth + 1, Some(&frame), surface, governor,
                    )?;
                } else {
                    has_unknown = true;
                }
            } else {
                let bound = alias.as_deref().unwrap_or(orig.as_str());
                if !bound.starts_with('_') {
                    surface.names.try_add_sorted(bound)?;
                }
            }
        }
    }
    Ok(has_unknown)
}

#[derive(Debug, Clone)]
struct ModuleWildcardEntry {
    byte_offset: usize,
    is_conditional: bool,
    target: LocalNameTarget,
}

struct ScopedImportEnv<'a> {
    bindings: ExportVec<((usize, &'a str), LocalNameTarget)>,
    wildcards: ExportVec<(&'a str, ExportVec<ModuleWildcardEntry>)>,
    unresolved_wildcards: ExportVec<(usize, bool)>,
    imported_modules: ExportVec<(String, String)>,
    governor: Option<&'a ResourceGovernor>,
}

impl<'a> ScopedImportEnv<'a> {
    fn new(governor: Option<&'a ResourceGovernor>) -> Result<Self, ResourceBudgetError> {
        Ok(Self {
            bindings: ExportVec::new(governor, "import-bindings")?,
            wildcards: ExportVec::new(governor, "wildcard-names")?,
            unresolved_wildcards: ExportVec::new(governor, "unresolved-wildcards")?,
            imported_modules: ExportVec::new(governor, "dotted-import-modules")?,
            governor,
        })
    }

    fn insert_binding(&mut self, key: (usize, &'a str), target: LocalNameTarget) -> Result<(), ResourceBudgetError> {
        match self.bindings.binary_search_by(|row| row.0.cmp(&key)) {
            Ok(index) => self.bindings.as_mut_slice()[index].1 = target,
            Err(index) => self.bindings.try_insert(index, (key, target))?,
        }
        Ok(())
    }

    fn binding(&self, offset: usize, name: &str) -> Option<&LocalNameTarget> {
        let index = self.bindings.binary_search_by(|row| row.0.cmp(&(offset, name))).ok()?;
        Some(&self.bindings[index].1)
    }

    fn push_wildcard(&mut self, name: &'a str, entry: ModuleWildcardEntry) -> Result<(), ResourceBudgetError> {
        let index = match self.wildcards.binary_search_by(|row| row.0.cmp(name)) {
            Ok(index) => index,
            Err(index) => {
                let rows = ExportVec::new(self.governor, "wildcard-bindings")?;
                self.wildcards.try_insert(index, (name, rows))?;
                index
            }
        };
        self.wildcards.as_mut_slice()[index].1.try_push(entry)
    }

    fn wildcard(&self, name: &str) -> Option<&[ModuleWildcardEntry]> {
        let index = self.wildcards.binary_search_by(|row| row.0.cmp(name)).ok()?;
        Some(&self.wildcards[index].1)
    }

    fn insert_dotted_module(
        &mut self, module: &str, path: &str, mod_index: &ModuleIndex,
    ) -> Result<(), ResourceBudgetError> {
        match self.imported_modules.binary_search_by(|row| row.0.as_str().cmp(module)) {
            Ok(index) => {
                if self.imported_modules[index].1 != path {
                    self.imported_modules.as_mut_slice()[index].1 = mod_index.copy_output_text(path)?;
                }
            }
            Err(index) => self.imported_modules.try_insert(index, (
                mod_index.copy_output_text(module)?, mod_index.copy_output_text(path)?,
            ))?,
        }
        Ok(())
    }

    fn dotted_module(&self, module: &str) -> Option<&str> {
        let index = self.imported_modules.binary_search_by(|row| row.0.as_str().cmp(module)).ok()?;
        Some(&self.imported_modules[index].1)
    }

    fn has_imported_submodule(&self, module: &str) -> bool {
        self.imported_modules.iter().any(|(key, _)| {
            key.strip_prefix(module).is_some_and(|suffix| suffix.starts_with('.'))
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_import_env<'a, D: PythonDependencyRows>(
    parsed: &'a ParsedPythonFileIr,
    files: &'a dyn PythonFiles,
    mod_index: &'a ModuleIndex,
    edges: &mut impl PythonResolutionRows<PartitionEdge>,
    unresolved: &mut impl PythonResolutionRows<UnresolvedReference>,
    forward_file_deps: &mut D,
    unresolved_module_deps: &mut D,
) -> Result<ScopedImportEnv<'a>, ResourceBudgetError> {
    let admission = mod_index.output_admission.as_ref();
    let governor = admission.map(|owner| &owner.governor);
    let mut env = ScopedImportEnv::new(governor)?;

    for imp in &parsed.scoped_imports {
        let src_sym = &imp.enclosing_symbol;
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let bound = alias
                    .as_deref()
                    .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                let bkey = (imp.byte_offset, bound);
                if alias.is_some() || !orig.contains('.') {
                    if let Some(target_file) = mod_index.resolve_module(orig) {
                        if target_file != parsed.rel_path {
                            forward_file_deps.record(target_file, admission)?;
                        }
                        mod_index.insert_output(edges, || mod_index.output_edge(
                            src_sym,
                            mod_index.copy_output_parts(target_file, "::<module>#module")?,
                            RelationKind::ImportsFrom,
                            EdgeProvenanceKind::ExplicitImportModule,
                            &parsed.rel_path,
                            imp.line,
                            mod_index.singleton_evidence(orig)?,
                        ))?;
                        env.insert_binding(
                            bkey,
                            LocalNameTarget::Module {
                                rel_path: target_file.to_string(),
                                evidence_files: mod_index.singleton_evidence(target_file)?,
                            },
                        )?;
                    } else {
                        if matches!(orig.as_str(), "typing" | "typing_extensions" | "abc") {
                            env.insert_binding(
                                bkey,
                                LocalNameTarget::ExternalStdlib {
                                    module: orig.clone(),
                                    symbol: None,
                                },
                            )?;
                        } else {
                            env.insert_binding(bkey, LocalNameTarget::Unbound)?;
                        }
                        unresolved_module_deps.record(&orig, admission)?;
                        mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                            line: imp.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: mod_index.copy_output_text(&orig)?,
                            reason: UnresolvedRefReason::ExternalOrMissingModule,
                        }))?;
                    }
                } else {
                    // `import pkg.sub` without `as`: binds top-level `pkg`, emits edges to pkg/sub.py and pkg/__init__.py
                    let mut cur_prefix = String::new();
                    for seg in orig.split('.') {
                        if cur_prefix.is_empty() {
                            cur_prefix.push_str(seg);
                        } else {
                            cur_prefix.push('.');
                            cur_prefix.push_str(seg);
                        }
                        if let Some(pf) = mod_index.resolve_module(&cur_prefix) {
                            env.insert_dotted_module(&cur_prefix, pf, mod_index)?;
                        }
                    }
                    let sub_target = mod_index.resolve_module(orig);
                    let root_pkg = orig.split('.').next().unwrap_or(orig);
                    let root_target = mod_index.resolve_module(root_pkg);

                    if let Some(sub_file) = sub_target {
                        if sub_file != parsed.rel_path {
                            forward_file_deps.record(sub_file, admission)?;
                        }
                        mod_index.insert_output(edges, || mod_index.output_edge(
                            src_sym,
                            mod_index.copy_output_parts(sub_file, "::<module>#module")?,
                            RelationKind::ImportsFrom,
                            EdgeProvenanceKind::ExplicitImportModule,
                            &parsed.rel_path,
                            imp.line,
                            mod_index.singleton_evidence(orig)?,
                        ))?;
                    }
                    if let Some(pkg_file) = root_target {
                        if pkg_file != parsed.rel_path {
                            forward_file_deps.record(pkg_file, admission)?;
                        }
                        if Some(pkg_file) != sub_target {
                            mod_index.insert_output(edges, || mod_index.output_edge(
                                src_sym,
                                mod_index.copy_output_parts(pkg_file, "::<module>#module")?,
                                RelationKind::ImportsFrom,
                                EdgeProvenanceKind::ExplicitImportModule,
                                &parsed.rel_path,
                                imp.line,
                                mod_index.singleton_evidence(root_pkg)?,
                            ))?;
                        }
                        env.insert_binding(
                            bkey,
                            LocalNameTarget::Module {
                                rel_path: pkg_file.to_string(),
                                evidence_files: mod_index.singleton_evidence(pkg_file)?,
                            },
                        )?;
                    } else if let Some(sub_file) = sub_target {
                        env.insert_binding(
                            bkey,
                            LocalNameTarget::NamespacePackage {
                                prefix: root_pkg.to_string(),
                                evidence_files: mod_index.singleton_evidence(sub_file)?,
                            },
                        )?;
                    } else {
                        env.insert_binding(bkey, LocalNameTarget::Unbound)?;
                        unresolved_module_deps.record(&orig, admission)?;
                        mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                            line: imp.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: mod_index.copy_output_text(&orig)?,
                            reason: UnresolvedRefReason::ExternalOrMissingModule,
                        }))?;
                    }
                }
            }
            continue;
        }

        let Some(base_mod) =
            resolve_import_module(&parsed.rel_path, imp.relative_level, imp.module.as_deref())
        else {
            for (orig, alias) in &imp.names {
                if orig != "*" {
                    let bound = alias.as_deref().unwrap_or(orig.as_str());
                    env.insert_binding((imp.byte_offset, bound), LocalNameTarget::Unbound)?;
                }
                mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: mod_index.copy_output_text(&orig)?,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                }))?;
            }
            continue;
        };

        let is_relative = imp.relative_level > 0;
        let mod_prov = if is_relative {
            EdgeProvenanceKind::RelativeImportModule
        } else {
            EdgeProvenanceKind::ExplicitImportModule
        };
        let sym_prov = if is_relative {
            EdgeProvenanceKind::RelativeFromImportSymbol
        } else {
            EdgeProvenanceKind::ExplicitFromImportSymbol
        };

        let base_file_opt = mod_index.resolve_module(&base_mod);
        if let Some(base_file) = base_file_opt {
            if base_file != parsed.rel_path {
                forward_file_deps.record(base_file, admission)?;
            }
            mod_index.insert_output(edges, || mod_index.output_edge(
                src_sym,
                mod_index.copy_output_parts(base_file, "::<module>#module")?,
                RelationKind::ImportsFrom,
                mod_prov,
                &parsed.rel_path,
                imp.line,
                mod_index.singleton_evidence(&base_mod)?,
            ))?;
        }

        for (orig, alias) in &imp.names {
            if orig == "*" {
                if let Some(base_file) = base_file_opt {
                    let mut surface = PublicExportSurface {
                        names: ExportVec::new(governor, "public-export-names")?,
                        dependency_files: ExportVec::new(governor, "public-export-dependencies")?,
                    };
                    let has_unknown = visit_public_exports(files, mod_index, base_file, 0, None, &mut surface, governor)?;
                    for &path in surface.dependency_files.iter() {
                        if path != parsed.rel_path {
                            forward_file_deps.record(path, admission)?;
                        }
                    }
                    if has_unknown && imp.scope_id == 0 {
                        env.unresolved_wildcards.try_push((imp.byte_offset, imp.is_conditional))?;
                    }
                    for &exp_name in surface.names.iter() {
                        match resolve_module_export(files, mod_index, base_file, exp_name)? {
                            ExportLookup::Symbol {
                                canonical_key,
                                kind,
                                mut evidence_files,
                                ..
                            } => {
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.record(ef, admission)?;
                                    }
                                }
                                mod_index.insert_output(edges, || mod_index.output_edge(
                                    src_sym,
                                    mod_index.copy_output_text(&canonical_key)?,
                                    RelationKind::ImportsFrom,
                                    EdgeProvenanceKind::WildcardImportResolution,
                                    &parsed.rel_path,
                                    imp.line,
                                    mod_index.copy_evidence(&evidence_files)?,
                                ))?;
                                if imp.scope_id == 0 {
                                    if !evidence_files.iter().any(|path| path == base_file) {
                                        let tail = evidence_files.len();
                                        mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(base_file)?)?;
                                        evidence_files[..=tail].rotate_right(1);
                                    }
                                    env.push_wildcard(exp_name, ModuleWildcardEntry {
                                            byte_offset: imp.byte_offset,
                                            is_conditional: imp.is_conditional,
                                            target: LocalNameTarget::Symbol {
                                                canonical_key,
                                                kind,
                                                from_import: true,
                                                provenance_override: Some(
                                                    EdgeProvenanceKind::WildcardImportResolution,
                                                ),
                                                evidence_files,
                                            },
                                        })?;
                                }
                            }
                            ExportLookup::OrdinalTarget { candidates } if imp.scope_id == 0 => {
                                env.push_wildcard(exp_name, ModuleWildcardEntry {
                                        byte_offset: imp.byte_offset,
                                        is_conditional: imp.is_conditional,
                                        target: LocalNameTarget::OrdinalTarget { candidates },
                                    })?;
                            }
                            ExportLookup::Ambiguous {
                                candidates,
                                evidence_files,
                            } if imp.scope_id == 0 => {
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.record(ef, admission)?;
                                    }
                                }
                                env.push_wildcard(exp_name, ModuleWildcardEntry {
                                        byte_offset: imp.byte_offset,
                                        is_conditional: imp.is_conditional,
                                        target: LocalNameTarget::Ambiguous { candidates },
                                    })?;
                            }
                            ExportLookup::UnknownWildcard { evidence_files }
                                if imp.scope_id == 0 =>
                            {
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.record(ef, admission)?;
                                    }
                                }
                                let key = ExportText::new(governor, &["<unresolved_wildcard:", exp_name, ">"])?;
                                let candidates = copy_export_list(
                                    std::iter::once(key.as_str()), admission, "unresolved-candidates",
                                )?;
                                env.push_wildcard(exp_name, ModuleWildcardEntry {
                                        byte_offset: imp.byte_offset,
                                        is_conditional: imp.is_conditional,
                                        target: LocalNameTarget::Ambiguous { candidates },
                                    })?;
                            }
                            _ => {}
                        }
                    }
                } else {
                    if imp.scope_id == 0 {
                        env.unresolved_wildcards.try_push((imp.byte_offset, imp.is_conditional))?;
                    }
                    unresolved_module_deps.record(&base_mod, admission)?;
                    mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: mod_index.copy_output_parts(&base_mod, ".*")?,
                        reason: UnresolvedRefReason::WildcardSourceUnavailable,
                    }))?;
                }
                continue;
            }

            let bound = alias.as_deref().unwrap_or(orig.as_str());
            let bkey = (imp.byte_offset, bound);
            let submod = format!("{base_mod}.{orig}");
            if let Some(sub_file) = mod_index.resolve_module(&submod) {
                if sub_file != parsed.rel_path {
                    forward_file_deps.record(sub_file, admission)?;
                }
                mod_index.insert_output(edges, || mod_index.output_edge(
                    src_sym,
                    mod_index.copy_output_parts(sub_file, "::<module>#module")?,
                    RelationKind::ImportsFrom,
                    sym_prov,
                    &parsed.rel_path,
                    imp.line,
                    mod_index.singleton_evidence(&submod)?,
                ))?;
                env.insert_binding(
                    bkey,
                    LocalNameTarget::Module {
                        rel_path: sub_file.to_string(),
                        evidence_files: mod_index.singleton_evidence(sub_file)?,
                    },
                )?;
                continue;
            }

            let Some(base_file) = base_file_opt else {
                if matches!(base_mod.as_str(), "typing" | "typing_extensions" | "abc") {
                    env.insert_binding(
                        bkey,
                        LocalNameTarget::ExternalStdlib {
                            module: base_mod.clone(),
                            symbol: Some(orig.clone()),
                        },
                    )?;
                } else {
                    env.insert_binding(bkey, LocalNameTarget::Unbound)?;
                }
                unresolved_module_deps.record(&base_mod, admission)?;
                unresolved_module_deps.record(&submod, admission)?;
                mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: submod,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                }))?;
                continue;
            };

            let lookup = resolve_module_export(files, mod_index, base_file, orig)?;
            match lookup {
                ExportLookup::Symbol {
                    canonical_key,
                    kind,
                    via_reexport,
                    via_wildcard,
                    via_overload_impl,
                    evidence_files,
                } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.record(ef, admission)?;
                        }
                    }
                    let edge_prov = if via_wildcard {
                        EdgeProvenanceKind::WildcardImportResolution
                    } else if via_reexport {
                        EdgeProvenanceKind::ReExportChainImport
                    } else {
                        sym_prov
                    };
                    mod_index.insert_output(edges, || mod_index.output_edge(
                        src_sym,
                        mod_index.copy_output_text(&canonical_key)?,
                        RelationKind::ImportsFrom,
                        edge_prov,
                        &parsed.rel_path,
                        imp.line,
                        copy_export_list(evidence_files.iter().map(String::as_str), mod_index.output_admission.as_ref(), "provenance-copy")?,
                    ))?;
                    let prov_override = if via_wildcard {
                        Some(EdgeProvenanceKind::WildcardImportResolution)
                    } else if via_reexport {
                        Some(EdgeProvenanceKind::ReExportChainImport)
                    } else if via_overload_impl {
                        Some(EdgeProvenanceKind::OverloadImplementationDispatch)
                    } else {
                        None
                    };
                    env.insert_binding(
                        bkey,
                        LocalNameTarget::Symbol {
                            canonical_key,
                            kind,
                            from_import: true,
                            provenance_override: prov_override,
                            evidence_files,
                        },
                    )?;
                }
                ExportLookup::Module {
                    rel_path,
                    via_reexport,
                    via_wildcard,
                    evidence_files,
                } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.record(ef, admission)?;
                        }
                    }
                    let edge_prov = if via_wildcard {
                        EdgeProvenanceKind::WildcardImportResolution
                    } else if via_reexport {
                        EdgeProvenanceKind::ReExportChainImport
                    } else {
                        sym_prov
                    };
                    mod_index.insert_output(edges, || mod_index.output_edge(
                        src_sym,
                        mod_index.copy_output_parts(&rel_path, "::<module>#module")?,
                        RelationKind::ImportsFrom,
                        edge_prov,
                        &parsed.rel_path,
                        imp.line,
                        copy_export_list(evidence_files.iter().map(String::as_str), mod_index.output_admission.as_ref(), "provenance-copy")?,
                    ))?;
                    env.insert_binding(
                        bkey,
                        LocalNameTarget::Module {
                            rel_path,
                            evidence_files,
                        },
                    )?;
                }
                ExportLookup::OrdinalTarget { candidates } => {
                    mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: copy_export_list(candidates.iter().map(String::as_str), mod_index.output_admission.as_ref(), "candidate-copy")?,
                        },
                    }))?;
                    env.insert_binding(bkey, LocalNameTarget::OrdinalTarget { candidates })?;
                }
                ExportLookup::Ambiguous {
                    candidates,
                    evidence_files,
                } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.record(ef, admission)?;
                        }
                    }
                    mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates: copy_export_list(candidates.iter().map(String::as_str), mod_index.output_admission.as_ref(), "candidate-copy")?,
                        },
                    }))?;
                    env.insert_binding(bkey, LocalNameTarget::Ambiguous { candidates })?;
                }
                ExportLookup::Cycle => {
                    env.insert_binding(bkey, LocalNameTarget::Unbound)?;
                    mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::ReExportCycle,
                    }))?;
                }
                ExportLookup::UnknownWildcard { evidence_files } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.record(ef, admission)?;
                        }
                    }
                    env.insert_binding(bkey, LocalNameTarget::Unbound)?;
                    unresolved_module_deps.record(&submod, admission)?;
                    mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::WildcardSourceUnavailable,
                    }))?;
                }
                ExportLookup::NotFound => {
                    env.insert_binding(bkey, LocalNameTarget::Unbound)?;
                    unresolved_module_deps.record(&submod, admission)?;
                    mod_index.insert_output(unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&src_sym)?),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    }))?;
                }
            }
        }
    }

    Ok(env)
}

fn resolve_single_binding(
    parsed: &ParsedPythonFileIr,
    env: &ScopedImportEnv<'_>,
    binding: &crate::python::LocalBinding,
    admission: Option<&PythonOutputAdmission>,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    if binding.kind == BindingKind::Import {
        return env.binding(binding.defined_byte, &binding.name)
            .map(|target| target.copy_with_admission(admission))
            .transpose()
            .map(|target| target.unwrap_or(LocalNameTarget::Unbound));
    }
    if let Some(ref sk) = binding.symbol_key {
        if let Some((_, sym)) = find_symbol_in_file(parsed, sk) {
            if sym.identity_stability == crate::python::IdentityStability::SnapshotOrdinalOnly {
                return Ok(LocalNameTarget::OrdinalTarget {
                    candidates: copy_export_list(std::iter::once(sk.as_str()), admission, "candidate-copy")?,
                });
            }
            let has_overloads = parsed.extraction.symbols.iter().any(|other| {
                other.container == sym.container
                    && other.name == sym.name
                    && other.kind == sym.kind
                    && other
                        .decorators
                        .iter()
                        .any(|d| d == "overload" || d.ends_with(".overload"))
            });
            return Ok(LocalNameTarget::Symbol {
                canonical_key: sk.clone(),
                kind: sym.kind.clone(),
                from_import: false,
                provenance_override: has_overloads
                    .then_some(EdgeProvenanceKind::OverloadImplementationDispatch),
                evidence_files: copy_export_list(std::iter::once(parsed.rel_path.as_str()), admission, "provenance-copy")?,
            });
        }
    }
    Ok(LocalNameTarget::LocalValueBinding)
}

fn resolve_module_wildcard_name(
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    name: &str,
    byte_offset: usize,
    admission: Option<&PythonOutputAdmission>,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    let Some(entries) = env.wildcard(name) else {
        return Ok(LocalNameTarget::Unbound);
    };
    let active = entries.iter().filter(|e| scope_id != 0 || e.byte_offset <= byte_offset);
    let mut matches = active.clone();
    let Some(first) = matches.next() else { return Ok(LocalNameTarget::Unbound); };

    // Check if an unresolved wildcard import could also provide/shadow this name
    let min_active_byte = active.clone().map(|e| e.byte_offset).min().unwrap_or(0);
    let has_later_unresolved_wildcard = env.unresolved_wildcards.iter().any(|(bo, is_cond)| {
        (scope_id != 0 || *bo <= byte_offset) && (*is_cond || *bo >= min_active_byte)
    });
    if has_later_unresolved_wildcard {
        return Ok(LocalNameTarget::Ambiguous {
            candidates: copy_export_list(std::iter::once(name), admission, "candidate-copy")?,
        });
    }

    if matches.next().is_none() {
        if first.is_conditional {
            return Ok(LocalNameTarget::Ambiguous {
                candidates: copy_export_list(std::iter::once(name), admission, "candidate-copy")?,
            });
        }
        return first.target.copy_with_admission(admission);
    }

    let governor = admission.map(|owner| &owner.governor);
    let sentinel = active.clone().any(|entry| {
        !matches!(entry.target, LocalNameTarget::Symbol { .. }
            | LocalNameTarget::OrdinalTarget { .. } | LocalNameTarget::Ambiguous { .. })
    }).then(|| ExportText::new(governor, &["<unresolved:", name, ">"])).transpose()?;
    let mut distinct_keys = ExportVec::new(governor, "distinct-candidates")?;
    for a in active.clone() {
        match &a.target {
            LocalNameTarget::Symbol { canonical_key, .. } => {
                distinct_keys.try_add_sorted(canonical_key.as_str())?;
            }
            LocalNameTarget::OrdinalTarget { candidates } => {
                return Ok(LocalNameTarget::OrdinalTarget {
                    candidates: copy_export_list(candidates.iter().map(String::as_str), admission, "candidate-copy")?,
                });
            }
            LocalNameTarget::Ambiguous { candidates } => {
                return Ok(LocalNameTarget::Ambiguous {
                    candidates: copy_export_list(candidates.iter().map(String::as_str), admission, "candidate-copy")?,
                });
            }
            _ => {
                distinct_keys.try_add_sorted(sentinel.as_ref().expect("unresolved wildcard entry").as_str())?;
            }
        }
    }
    if distinct_keys.len() == 1 && active.clone().any(|a| !a.is_conditional) {
        first.target.copy_with_admission(admission)
    } else {
        Ok(LocalNameTarget::Ambiguous {
            candidates: copy_export_list(distinct_keys.iter().copied(), admission, "candidate-copy")?,
        })
    }
}

fn resolve_local_or_imported_name(
    parsed: &ParsedPythonFileIr,
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    name: &str,
    byte_offset: usize,
    admission: Option<&PythonOutputAdmission>,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    match parsed
        .extraction
        .resolve_local_name_at_byte(scope_id, name, byte_offset)
    {
        NameResolution::Resolved(binding) => resolve_single_binding(parsed, env, binding, admission),
        NameResolution::Ambiguous(bindings) => {
            let governor = admission.map(|owner| &owner.governor);
            // Check overload stubs and a single implementation in the same container.
            let mut sym_targets = ExportVec::new(governor, "local-binding-targets")?;
            for binding in &bindings {
                let symbol = binding.symbol_key.as_deref()
                    .and_then(|key| find_symbol_in_file(parsed, key).map(|(_, symbol)| symbol));
                sym_targets.try_push((*binding, symbol))?;
            }
            if sym_targets
                .iter()
                .all(|(b, s)| b.kind != BindingKind::Import && s.is_some())
            {
                let mut impls = sym_targets
                    .iter()
                    .filter_map(|(_, s)| *s)
                    .filter(|s| {
                        !s.decorators
                            .iter()
                            .any(|d| d == "overload" || d.ends_with(".overload"))
                    });
                let implementation = impls.next().filter(|implementation| {
                    impls.next().is_none()
                        && sym_targets.iter().filter_map(|(_, symbol)| *symbol).all(|symbol| {
                            symbol.container == implementation.container && symbol.name == implementation.name
                        })
                });
                if let Some(implementation) = implementation {
                    if implementation.identity_stability
                        == crate::python::IdentityStability::SnapshotOrdinalOnly
                    {
                        let canonical = ExportText::new(governor, &implementation.key.canonical_parts())?;
                        return Ok(LocalNameTarget::OrdinalTarget {
                            candidates: copy_export_list(std::iter::once(canonical.as_str()), admission, "candidate-copy")?,
                        });
                    }
                    return Ok(LocalNameTarget::Symbol {
                        canonical_key: implementation.key.to_canonical_string(),
                        kind: implementation.kind.clone(),
                        from_import: false,
                        provenance_override: Some(
                            EdgeProvenanceKind::OverloadImplementationDispatch,
                        ),
                        evidence_files: copy_export_list(std::iter::once(parsed.rel_path.as_str()), admission, "provenance-copy")?,
                    });
                }
            }

            // Every branch must resolve to the same target. Keep the first
            // matching target, and stage the candidate strings in branch order.
            let mut resolved = None::<(LocalNameTarget, ExportText)>;
            let mut all_match = true;
            let mut candidates = ExportVec::new(governor, "local-binding-candidates")?;
            for binding in &bindings {
                let target = resolve_single_binding(parsed, env, binding, admission)?;
                let identity = match &target {
                    LocalNameTarget::OrdinalTarget { .. } => return Ok(target),
                    LocalNameTarget::Ambiguous { candidates: names } => {
                        all_match = false;
                        for name in names {
                            candidates.try_push(ExportText::new(governor, &[name])?)?;
                        }
                        continue;
                    }
                    LocalNameTarget::Symbol { canonical_key, .. } => {
                        candidates.try_push(ExportText::new(governor, &[canonical_key])?)?;
                        ExportText::new(governor, &[canonical_key])?
                    }
                    LocalNameTarget::Module { rel_path, .. } => {
                        candidates.try_push(ExportText::new(governor, &[rel_path])?)?;
                        ExportText::new(governor, &[rel_path])?
                    }
                    LocalNameTarget::NamespacePackage { prefix, .. } => {
                        candidates.try_push(ExportText::new(governor, &[prefix])?)?;
                        ExportText::new(governor, &["ns:", prefix])?
                    }
                    LocalNameTarget::ExternalStdlib { module, symbol } => {
                        let label = format_args!("stdlib:{module}:{symbol:?}");
                        candidates.try_push(ExportText::formatted(governor, label)?)?;
                        ExportText::formatted(governor, label)?
                    }
                    LocalNameTarget::LocalValueBinding | LocalNameTarget::Unbound => {
                        all_match = false;
                        candidates.try_push(ExportText::formatted(
                            governor, format_args!("{}:L{}", binding.name, binding.defined_line),
                        )?)?;
                        continue;
                    }
                };
                match &resolved {
                    Some((_, first)) => all_match &= first.as_str() == identity.as_str(),
                    None => resolved = Some((target, identity)),
                }
            }
            if all_match {
                if let Some((target, _)) = resolved {
                    return Ok(target);
                }
            }
            if candidates.is_empty() {
                candidates.try_push(ExportText::new(governor, &[name])?)?;
            }
            let candidates = copy_export_list(candidates.iter().map(ExportText::as_str), admission, "candidate-copy")?;
            Ok(LocalNameTarget::Ambiguous { candidates })
        }
        NameResolution::Unresolved(reason) => {
            if reason != crate::python::UnresolvedReason::NotFound {
                // UnboundBeforeDefinition / DeclaredGlobalNotFound / DeclaredNonlocalNotFound:
                // MUST NEVER fall back to module wildcards or top-level symbols!
                return Ok(LocalNameTarget::Unbound);
            }
            resolve_module_wildcard_name(env, scope_id, name, byte_offset, admission)
        }
    }
}

fn resolve_name_expr_to_target(
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    expr: &RawNameExpr,
    byte_offset: usize,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    match expr {
        RawNameExpr::Simple(name) => {
            resolve_local_or_imported_name(parsed, env, scope_id, name, byte_offset, mod_index.output_admission.as_ref())
        }
        RawNameExpr::Attribute { receiver_chain, attr } => resolve_qualified_name_to_target(
            parsed, files, mod_index, env, scope_id, receiver_chain.iter().map(String::as_str), attr, byte_offset,
        ),
        RawNameExpr::Dynamic(_) => Ok(LocalNameTarget::Unbound),
    }
}

fn resolve_qualified_name_to_target<'a>(
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    mut receiver_chain: impl Iterator<Item = &'a str>,
    attr: &str,
    byte_offset: usize,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    let admission = mod_index.output_admission.as_ref();
    let governor = admission.map(|owner| &owner.governor);
    let Some(head) = receiver_chain.next() else {
        return Ok(LocalNameTarget::Unbound);
    };
    let mut cur =
        resolve_local_or_imported_name(parsed, env, scope_id, head, byte_offset, mod_index.output_admission.as_ref())?;
    for seg in receiver_chain {
        match cur {
            LocalNameTarget::NamespacePackage {
                prefix,
                mut evidence_files,
            } => {
                let next_mod = ExportText::new_for(governor, &[&prefix, ".", seg], "python-qualified-lookup-text")?;
                if let Some(sub_rel) = env.dotted_module(next_mod.as_str()) {
                    if !evidence_files.iter().any(|path| path == sub_rel) {
                        mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                    }
                    cur = LocalNameTarget::Module {
                        rel_path: mod_index.copy_output_text(sub_rel)?,
                        evidence_files,
                    };
                } else if env.has_imported_submodule(next_mod.as_str())
                {
                    cur = LocalNameTarget::NamespacePackage {
                        prefix: next_mod.into_owned(admission)?,
                        evidence_files,
                    };
                } else {
                    return Ok(LocalNameTarget::Unbound);
                }
            }
            LocalNameTarget::Module {
                rel_path,
                mut evidence_files,
            } => {
                cur = match resolve_module_export(
                    files, mod_index, &rel_path, seg,
                )? {
                    ExportLookup::Module {
                        rel_path,
                        evidence_files: sub_ev,
                        ..
                    } => {
                        for ef in sub_ev {
                            if !evidence_files.contains(&ef) {
                                mod_index.append_evidence(&mut evidence_files, ef)?;
                            }
                        }
                        LocalNameTarget::Module {
                            rel_path,
                            evidence_files,
                        }
                    }
                    ExportLookup::Symbol {
                        canonical_key,
                        kind,
                        via_reexport,
                        via_wildcard,
                        via_overload_impl,
                        evidence_files: sub_ev,
                    } => {
                        for ef in sub_ev {
                            if !evidence_files.contains(&ef) {
                                mod_index.append_evidence(&mut evidence_files, ef)?;
                            }
                        }
                        LocalNameTarget::Symbol {
                            canonical_key,
                            kind,
                            from_import: true,
                            provenance_override: if via_wildcard {
                                Some(EdgeProvenanceKind::WildcardImportResolution)
                            } else if via_reexport {
                                Some(EdgeProvenanceKind::ReExportChainImport)
                            } else if via_overload_impl {
                                Some(EdgeProvenanceKind::OverloadImplementationDispatch)
                            } else {
                                None
                            },
                            evidence_files,
                        }
                    }
                    ExportLookup::OrdinalTarget { candidates } => {
                        LocalNameTarget::OrdinalTarget { candidates }
                    }
                    ExportLookup::Ambiguous { candidates, .. } => {
                        LocalNameTarget::Ambiguous { candidates }
                    }
                    ExportLookup::NotFound => {
                        let pkg_mod = module_name_from_rel_path(&rel_path);
                        let separator = if pkg_mod.is_empty() { "" } else { "." };
                        let candidate = ExportText::new_for(governor, &[&pkg_mod, separator, seg], "python-qualified-lookup-text")?;
                        if let Some(sub_rel) = env.dotted_module(candidate.as_str()) {
                            if !evidence_files.iter().any(|path| path == sub_rel) {
                                mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                            }
                            LocalNameTarget::Module {
                                rel_path: mod_index.copy_output_text(sub_rel)?,
                                evidence_files,
                            }
                        } else if env.has_imported_submodule(candidate.as_str())
                        {
                            LocalNameTarget::NamespacePackage {
                                prefix: candidate.into_owned(admission)?,
                                evidence_files,
                            }
                        } else {
                            LocalNameTarget::Unbound
                        }
                    }
                    _ => LocalNameTarget::Unbound,
                };
            }
            _ => return Ok(LocalNameTarget::Unbound),
        }
    }
    Ok(match cur {
        LocalNameTarget::ExternalStdlib { module, symbol: None } => {
            LocalNameTarget::ExternalStdlib {
                module,
                symbol: Some(mod_index.copy_output_text(attr)?),
            }
        }
        LocalNameTarget::NamespacePackage {
            prefix,
            mut evidence_files,
        } => {
            let next_mod = ExportText::new_for(governor, &[&prefix, ".", attr], "python-qualified-lookup-text")?;
            if let Some(sub_rel) = env.dotted_module(next_mod.as_str()) {
                if !evidence_files.iter().any(|path| path == sub_rel) {
                    mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                }
                LocalNameTarget::Module {
                    rel_path: mod_index.copy_output_text(sub_rel)?,
                    evidence_files,
                }
            } else if env.has_imported_submodule(next_mod.as_str())
            {
                LocalNameTarget::NamespacePackage {
                    prefix: next_mod.into_owned(admission)?,
                    evidence_files,
                }
            } else {
                LocalNameTarget::Unbound
            }
        }
        LocalNameTarget::Module {
            rel_path,
            mut evidence_files,
        } => {
            match resolve_module_export(files, mod_index, &rel_path, attr)?
            {
                ExportLookup::Symbol {
                    canonical_key,
                    kind,
                    via_reexport,
                    via_wildcard,
                    via_overload_impl,
                    evidence_files: sub_ev,
                } => {
                    for ef in sub_ev {
                        if !evidence_files.contains(&ef) {
                            mod_index.append_evidence(&mut evidence_files, ef)?;
                        }
                    }
                    LocalNameTarget::Symbol {
                        canonical_key,
                        kind,
                        from_import: true,
                        provenance_override: if via_wildcard {
                            Some(EdgeProvenanceKind::WildcardImportResolution)
                        } else if via_reexport {
                            Some(EdgeProvenanceKind::ReExportChainImport)
                        } else if via_overload_impl {
                            Some(EdgeProvenanceKind::OverloadImplementationDispatch)
                        } else {
                            Some(EdgeProvenanceKind::ModuleQualifiedCall)
                        },
                        evidence_files,
                    }
                }
                ExportLookup::Module {
                    rel_path,
                    evidence_files: sub_ev,
                    ..
                } => {
                    for ef in sub_ev {
                        if !evidence_files.contains(&ef) {
                            mod_index.append_evidence(&mut evidence_files, ef)?;
                        }
                    }
                    LocalNameTarget::Module {
                        rel_path,
                        evidence_files,
                    }
                }
                ExportLookup::OrdinalTarget { candidates } => {
                    LocalNameTarget::OrdinalTarget { candidates }
                }
                ExportLookup::Ambiguous { candidates, .. } => {
                    LocalNameTarget::Ambiguous { candidates }
                }
                ExportLookup::NotFound => {
                    let pkg_mod = module_name_from_rel_path(&rel_path);
                    let separator = if pkg_mod.is_empty() { "" } else { "." };
                    let candidate = ExportText::new_for(governor, &[&pkg_mod, separator, attr], "python-qualified-lookup-text")?;
                    if let Some(sub_rel) = env.dotted_module(candidate.as_str()) {
                        if !evidence_files.iter().any(|path| path == sub_rel) {
                            mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                        }
                        LocalNameTarget::Module {
                            rel_path: mod_index.copy_output_text(sub_rel)?,
                            evidence_files,
                        }
                    } else {
                        LocalNameTarget::Unbound
                    }
                }
                _ => LocalNameTarget::Unbound,
            }
        }
        _ => LocalNameTarget::Unbound,
    })
}

// Internal-only C3 sentinel identities (never Graph IR nodes, edges, or SymbolKeys).
// `typing_extensions.{Generic,Protocol}` alias `typing.{Generic,Protocol}` under the
// documented Python 3.8+ compatibility assumption. Static limitation for parameterized
// `Generic[T]` + runtime `__mro_entries__` rewriting is an ACCEPTED_TRADEOFF (fail-closed).
const SENTINEL_OBJECT: &str = "<builtin>:object";
const SENTINEL_ABC: &str = "<stdlib>:abc.ABC";
const SENTINEL_GENERIC: &str = "<stdlib>:typing.Generic";
const SENTINEL_PROTOCOL: &str = "<stdlib>:typing.Protocol";

fn is_sentinel_base(key: &str) -> bool {
    matches!(
        key,
        SENTINEL_OBJECT | SENTINEL_ABC | SENTINEL_GENERIC | SENTINEL_PROTOCOL
    )
}

fn sentinel_mro(key: &str) -> &'static [&'static str] {
    match key {
        SENTINEL_OBJECT => &[SENTINEL_OBJECT],
        SENTINEL_ABC => &[SENTINEL_ABC, SENTINEL_OBJECT],
        SENTINEL_GENERIC => &[SENTINEL_GENERIC, SENTINEL_OBJECT],
        SENTINEL_PROTOCOL => &[SENTINEL_PROTOCOL, SENTINEL_GENERIC, SENTINEL_OBJECT],
        _ => &[],
    }
}

enum DirectBaseKind<'a> {
    RepoClass(String),
    SentinelBase(&'static str),
    Unresolved(&'a str),
}

fn classify_sentinel_base(
    parsed: &ParsedPythonFileIr,
    env: &ScopedImportEnv<'_>,
    base: &RawBaseSite,
    resolved: &LocalNameTarget,
) -> Option<&'static str> {
    match resolved {
        LocalNameTarget::ExternalStdlib { module, symbol } => {
            match (module.as_str(), symbol.as_deref()) {
                ("abc", Some("ABC")) => Some(SENTINEL_ABC),
                ("typing" | "typing_extensions", Some("Generic")) => Some(SENTINEL_GENERIC),
                ("typing" | "typing_extensions", Some("Protocol")) => Some(SENTINEL_PROTOCOL),
                _ => None,
            }
        }
        LocalNameTarget::Unbound => {
            if let RawNameExpr::Simple(ref name) = base.base_expr {
                if name == "object"
                    && matches!(
                        parsed.extraction.resolve_local_name_at_byte(
                            base.enclosing_scope_id,
                            "object",
                            base.byte_offset,
                        ),
                        NameResolution::Unresolved(crate::python::UnresolvedReason::NotFound)
                    )
                    && env.wildcard("object").is_none()
                    && !env
                        .unresolved_wildcards
                        .iter()
                        .any(|(bo, _)| base.enclosing_scope_id != 0 || *bo <= base.byte_offset)
                {
                    return Some(SENTINEL_OBJECT);
                }
            }
            None
        }
        _ => None,
    }
}

fn resolve_direct_bases_for_class<'a>(
    class_key: &str,
    files: &'a dyn PythonFiles,
    mod_index: &ModuleIndex,
) -> Result<ExportVec<DirectBaseKind<'a>>, ResourceBudgetError> {
    let governor = mod_index.output_admission.as_ref().map(|owner| &owner.governor);
    let mut out = ExportVec::new(governor, "mro-direct-bases")?;
    let Some((file_part, _)) = class_key.split_once("::") else {
        return Ok(out);
    };
    let Some(parsed) = files.parsed_file(file_part) else {
        return Ok(out);
    };
    let env = resolve_import_env(parsed, files, mod_index, &mut (), &mut (), &mut (), &mut ())?;
    for base in parsed.base_sites.iter().filter(|base| base.class_key == class_key) {
        let base = if base.has_parse_error {
            DirectBaseKind::Unresolved(&parsed.rel_path)
        } else {
            let target = resolve_name_expr_to_target(
                parsed, files, mod_index, &env, base.enclosing_scope_id,
                &base.base_expr, base.byte_offset,
            )?;
            match target {
                LocalNameTarget::Symbol { canonical_key, kind, .. } if kind == "class" => {
                    DirectBaseKind::RepoClass(canonical_key)
                }
                _ => match classify_sentinel_base(parsed, &env, base, &target) {
                    Some(sentinel) => DirectBaseKind::SentinelBase(sentinel),
                    None => DirectBaseKind::Unresolved(&parsed.rel_path),
                },
            }
        };
        out.try_push(base)?;
    }
    Ok(out)
}

enum MroResolution {
    Complete {
        mro: ExportVec<ExportText>,
        dependency_files: ExportVec<ExportText>,
    },
    UnresolvedBase { dependency_files: ExportVec<ExportText> },
    Cyclic { dependency_files: ExportVec<ExportText> },
    Inconsistent { dependency_files: ExportVec<ExportText> },
}

impl MroResolution {
    fn dependency_files(&self) -> &[ExportText] {
        match self {
            Self::Complete { dependency_files, .. }
            | Self::UnresolvedBase { dependency_files }
            | Self::Cyclic { dependency_files }
            | Self::Inconsistent { dependency_files } => dependency_files,
        }
    }
}

fn record_mro_dependency(
    paths: &mut ExportVec<ExportText>, path: &str, governor: Option<&ResourceGovernor>,
) -> Result<(), ResourceBudgetError> {
    if let Err(index) = paths.binary_search_by(|candidate| candidate.as_str().cmp(path)) {
        paths.try_insert(index, ExportText::new_for(governor, &[path], "mro-path-text")?)?;
    }
    Ok(())
}

struct C3Sequence {
    keys: ExportVec<ExportText>,
    offset: usize,
}

impl C3Sequence {
    fn remaining(&self) -> &[ExportText] {
        &self.keys[self.offset..]
    }
}

fn c3_merge(
    mut sequences: ExportVec<C3Sequence>, class_key: &str, governor: Option<&ResourceGovernor>,
) -> Result<Option<ExportVec<ExportText>>, ResourceBudgetError> {
    let mut result = ExportVec::new(governor, "mro-result")?;
    result.try_push(ExportText::new_for(governor, &[class_key], "mro-class-text")?)?;
    loop {
        let mut heads = sequences.iter().filter_map(|seq| seq.remaining().first()).peekable();
        if heads.peek().is_none() {
            return Ok(Some(result));
        }
        let Some(chosen) = heads.find(|head| {
            !sequences.iter().any(|seq| seq.remaining().iter().skip(1)
                .any(|key| key.as_str() == head.as_str()))
        }) else {
            return Ok(None);
        };
        let chosen = ExportText::new_for(governor, &[chosen.as_str()], "mro-class-text")?;
        for sequence in sequences.as_mut_slice() {
            if sequence.remaining().first().is_some_and(|head| head.as_str() == chosen.as_str()) {
                sequence.offset += 1;
            }
        }
        result.try_push(chosen)?;
    }
}

fn compute_c3_mro(
    class_key: &str,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
) -> Result<MroResolution, ResourceBudgetError> {
    let governor = mod_index.output_admission.as_ref().map(|owner| &owner.governor);
    let mut stack = ExportVec::new(governor, "mro-stack")?;
    compute_c3_mro_inner(class_key, files, mod_index, &mut stack, governor)
}

fn compute_c3_mro_inner(
    class_key: &str,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    stack: &mut ExportVec<ExportText>,
    governor: Option<&ResourceGovernor>,
) -> Result<MroResolution, ResourceBudgetError> {
    let mut paths = ExportVec::new(governor, "mro-dependency-paths")?;
    if let Some((path, _)) = class_key.split_once("::") {
        record_mro_dependency(&mut paths, path, governor)?;
    }
    if stack.iter().any(|key| key.as_str() == class_key) {
        return Ok(MroResolution::Cyclic { dependency_files: paths });
    }
    stack.try_push(ExportText::new_for(governor, &[class_key], "mro-class-text")?)?;
    let result = linearize_class(class_key, files, mod_index, stack, governor, paths);
    stack.pop();
    result
}

fn linearize_class(
    class_key: &str,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    stack: &mut ExportVec<ExportText>,
    governor: Option<&ResourceGovernor>,
    mut paths: ExportVec<ExportText>,
) -> Result<MroResolution, ResourceBudgetError> {
    let direct_bases = resolve_direct_bases_for_class(class_key, files, mod_index)?;
    let mut base_keys = ExportVec::new(governor, "mro-base-keys")?;
    let mut has_duplicate = false;
    let mut has_unresolved = false;
    for base in direct_bases.iter() {
        let key = match base {
            DirectBaseKind::RepoClass(key) => {
                if let Some((path, _)) = key.split_once("::").filter(|(path, _)| !path.is_empty()) {
                    record_mro_dependency(&mut paths, path, governor)?;
                }
                key.as_str()
            }
            DirectBaseKind::SentinelBase(key) => key,
            DirectBaseKind::Unresolved(path) => {
                record_mro_dependency(&mut paths, path, governor)?;
                has_unresolved = true;
                continue;
            }
        };
        if base_keys.iter().any(|previous: &ExportText| previous.as_str() == key) {
            has_duplicate = true;
        } else {
            base_keys.try_push(ExportText::new_for(governor, &[key], "mro-class-text")?)?;
        }
    }
    drop(direct_bases);

    if has_unresolved {
        return Ok(MroResolution::UnresolvedBase { dependency_files: paths });
    }
    if has_duplicate {
        return Ok(MroResolution::Inconsistent { dependency_files: paths });
    }
    if base_keys.is_empty() {
        let mut mro = ExportVec::new(governor, "mro-result")?;
        for key in [class_key, SENTINEL_OBJECT] {
            mro.try_push(ExportText::new_for(governor, &[key], "mro-class-text")?)?;
        }
        return Ok(MroResolution::Complete { mro, dependency_files: paths });
    }

    let mut sequences = ExportVec::new(governor, "mro-sequences")?;
    for key in base_keys.iter().map(ExportText::as_str) {
        let keys = if is_sentinel_base(key) {
            let mut keys = ExportVec::new(governor, "mro-result")?;
            for sentinel in sentinel_mro(key) {
                keys.try_push(ExportText::new_for(governor, &[sentinel], "mro-class-text")?)?;
            }
            keys
        } else {
            let result = compute_c3_mro_inner(key, files, mod_index, stack, governor)?;
            for path in result.dependency_files() {
                record_mro_dependency(&mut paths, path.as_str(), governor)?;
            }
            match result {
                MroResolution::Complete { mro, .. } => mro,
                MroResolution::UnresolvedBase { .. } => {
                    return Ok(MroResolution::UnresolvedBase { dependency_files: paths });
                }
                MroResolution::Cyclic { .. } => {
                    return Ok(MroResolution::Cyclic { dependency_files: paths });
                }
                MroResolution::Inconsistent { .. } => {
                    return Ok(MroResolution::Inconsistent { dependency_files: paths });
                }
            }
        };
        sequences.try_push(C3Sequence { keys, offset: 0 })?;
    }
    sequences.try_push(C3Sequence { keys: base_keys, offset: 0 })?;
    Ok(match c3_merge(sequences, class_key, governor)? {
        Some(mro) => MroResolution::Complete { mro, dependency_files: paths },
        None => MroResolution::Inconsistent { dependency_files: paths },
    })
}

enum MethodLookup {
    Found {
        method_key: String,
        inherited: bool,
        evidence_files: Vec<String>,
        dependency_files: ExportVec<ExportText>,
    },
    OrdinalTarget {
        candidates: Vec<String>,
        dependency_files: ExportVec<ExportText>,
    },
    Ambiguous {
        candidates: Vec<String>,
        dependency_files: ExportVec<ExportText>,
    },
    NotFound {
        dependency_files: ExportVec<ExportText>,
    },
}

fn find_direct_method_on_class(
    cls_key: &str,
    method_name: &str,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
) -> Result<Option<Result<String, (bool, Vec<String>)>>, ResourceBudgetError> {
    let Some((cls_parsed, cls_sym)) = find_symbol_in_workspace(files, cls_key) else {
        return Ok(None);
    };
    let methods = cls_parsed.extraction.symbols.iter().filter(|symbol| {
        let Some(container) = symbol.container.as_deref() else { return false; };
        let is_in_class = match &cls_sym.container {
            Some(parent) => container.strip_prefix(parent).and_then(|tail| tail.strip_prefix('.')) == Some(cls_sym.name.as_str()),
            None => container == cls_sym.name,
        };
        symbol.kind == "method" && is_in_class && symbol.name == method_name
    });
    let mut first_methods = methods.clone();
    let Some(first) = first_methods.next() else { return Ok(None); };
    let ordinal = methods.clone().any(|symbol| {
        symbol.identity_stability == crate::python::IdentityStability::SnapshotOrdinalOnly
    });
    let admission = mod_index.output_admission.as_ref();
    let governor = admission.map(|owner| &owner.governor);
    if !ordinal {
        let selected = if first_methods.next().is_none() {
            Some(first)
        } else {
            let mut implementations = methods.clone().filter(|symbol| {
                !symbol.decorators.iter().any(|decorator| decorator == "overload" || decorator.ends_with(".overload"))
            });
            implementations.next().filter(|_| implementations.next().is_none())
        };
        if let Some(selected) = selected {
            let key = ExportText::new(governor, &selected.key.canonical_parts())?.into_owned(admission)?;
            return Ok(Some(Ok(key)));
        }
    }
    let mut candidates = ExportVec::new(governor, "method-candidates")?;
    for method in methods {
        candidates.try_push(ExportText::new(governor, &method.key.canonical_parts())?)?;
    }
    let candidates = copy_export_list(candidates.iter().map(ExportText::as_str), admission, "candidate-copy")?;
    Ok(Some(Err((ordinal, candidates))))
}

fn lookup_method_in_mro_slice(
    mro_tail: &[ExportText],
    inherited: bool,
    method_name: &str,
    files: &dyn PythonFiles,
    dependency_files: ExportVec<ExportText>,
    mod_index: &ModuleIndex,
) -> Result<MethodLookup, ResourceBudgetError> {
    for cls_key in mro_tail.iter().map(ExportText::as_str) {
        if is_sentinel_base(cls_key) {
            // `object` terminates MRO; underscore/dunder lookups encountering a preceding
            // sentinel fail closed rather than assuming a partial dunder list.
            if cls_key == SENTINEL_OBJECT || method_name.starts_with('_') {
                return Ok(MethodLookup::NotFound { dependency_files });
            }
            continue;
        }
        if let Some(res) = find_direct_method_on_class(cls_key, method_name, files, mod_index)? {
            let cls_file = cls_key
                .split_once("::")
                .map(|(f, _)| f)
                .unwrap_or_default();
            let ev_files = if cls_file.is_empty() {
                Vec::new()
            } else {
                mod_index.singleton_evidence(cls_file)?
            };
            return Ok(match res {
                Ok(method_key) => MethodLookup::Found {
                    method_key,
                    inherited,
                    evidence_files: ev_files,
                    dependency_files,
                },
                Err((true, candidates)) => MethodLookup::OrdinalTarget {
                    candidates,
                    dependency_files,
                },
                Err((false, candidates)) => MethodLookup::Ambiguous {
                    candidates,
                    dependency_files,
                },
            });
        }
    }
    Ok(MethodLookup::NotFound { dependency_files })
}

fn lookup_class_method(
    class_key: &str,
    method_name: &str,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
) -> Result<MethodLookup, ResourceBudgetError> {
    let governor = mod_index.output_admission.as_ref().map(|owner| &owner.governor);
    let mut own_deps = ExportVec::new(governor, "mro-dependency-paths")?;
    if let Some((path, _)) = class_key.split_once("::") {
        record_mro_dependency(&mut own_deps, path, governor)?;
    }
    // 1. Direct method on `class_key` itself (exact even if a base is unresolved)
    if let Some(res) = find_direct_method_on_class(class_key, method_name, files, mod_index)? {
        let ev_files = copy_export_list(own_deps.iter().map(ExportText::as_str), mod_index.output_admission.as_ref(), "provenance-copy")?;
        return Ok(match res {
            Ok(method_key) => MethodLookup::Found {
                method_key,
                inherited: false,
                evidence_files: ev_files,
                dependency_files: own_deps,
            },
            Err((true, candidates)) => MethodLookup::OrdinalTarget {
                candidates,
                dependency_files: own_deps,
            },
            Err((false, candidates)) => MethodLookup::Ambiguous {
                candidates,
                dependency_files: own_deps,
            },
        });
    }

    // 2. Python C3 Linearization over ancestor hierarchy (fail-closed on Unresolved/Cyclic/Inconsistent)
    Ok(match compute_c3_mro(class_key, files, mod_index)? {
        MroResolution::Complete {
            mro,
            dependency_files,
        } => lookup_method_in_mro_slice(&mro[1..], true, method_name, files, dependency_files, mod_index)?,
        MroResolution::UnresolvedBase { dependency_files }
        | MroResolution::Cyclic { dependency_files }
        | MroResolution::Inconsistent { dependency_files } => {
            MethodLookup::NotFound { dependency_files }
        }
    })
}

#[derive(Debug, Clone)]
enum InferredClass {
    Class {
        class_key: String,
        provenance: EdgeProvenanceKind,
        evidence_files: Vec<String>,
    },
    Builtin,
    Ambiguous(Vec<String>),
    Unknown,
}

fn infer_annotation_class(
    ann_str: &str,
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    byte_offset: usize,
) -> Result<InferredClass, ResourceBudgetError> {
    let trimmed = ann_str.trim();
    let (target, builtin_candidate) = if let Some((head, _)) = trimmed.split_once('[') {
        let head = head.trim();
        let target = resolve_local_or_imported_name(
            parsed, env, scope_id, head, byte_offset, mod_index.output_admission.as_ref(),
        )?;
        (target, is_builtin_python_name(head))
    } else if let Some((receiver, attr)) = trimmed.rsplit_once('.') {
        let target = resolve_qualified_name_to_target(
            parsed, files, mod_index, env, scope_id, receiver.split('.').map(str::trim), attr.trim(), byte_offset,
        )?;
        (target, false)
    } else {
        let target = resolve_local_or_imported_name(
            parsed, env, scope_id, trimmed, byte_offset, mod_index.output_admission.as_ref(),
        )?;
        (target, is_builtin_python_name(trimmed))
    };
    Ok(match target {
        LocalNameTarget::Symbol {
            canonical_key,
            kind,
            evidence_files,
            ..
        } if kind == "class" => InferredClass::Class {
            class_key: canonical_key,
            provenance: EdgeProvenanceKind::TypeAnnotationMethodDispatch,
            evidence_files,
        },
        LocalNameTarget::Ambiguous { candidates } => InferredClass::Ambiguous(candidates),
        LocalNameTarget::Unbound if builtin_candidate => InferredClass::Builtin,
        _ => InferredClass::Unknown,
    })
}

#[allow(clippy::too_many_arguments)]
fn infer_callee_return_class(
    callee_target_key: &str,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    depth: usize,
    visited: &mut ExportVec<ExportText>,
) -> Result<InferredClass, ResourceBudgetError> {
    if depth > MAX_INFER_DEPTH {
        return Ok(InferredClass::Unknown);
    }
    let Err(position) = visited.binary_search_by(|key| key.as_str().cmp(callee_target_key)) else {
        return Ok(InferredClass::Unknown);
    };
    let governor = mod_index.output_admission.as_ref().map(|owner| &owner.governor);
    let key = ExportText::new_for(governor, &[callee_target_key], "python-inference-visited-text")?;
    visited.try_insert(position, key)?;
    let Some((target_parsed, target_sym)) = find_symbol_in_workspace(files, callee_target_key)
    else {
        return Ok(InferredClass::Unknown);
    };
    if target_sym.kind == "class" {
        return Ok(InferredClass::Class {
            class_key: mod_index.copy_output_text(callee_target_key)?,
            provenance: EdgeProvenanceKind::ConstructorBindingMethodDispatch,
            evidence_files: mod_index.singleton_evidence(&target_parsed.rel_path)?,
        });
    }

    let env = resolve_import_env(
        target_parsed, files, mod_index, &mut (), &mut (), &mut (), &mut (),
    )?;
    let fn_scope_id = target_parsed
        .extraction
        .scopes
        .iter()
        .find(|sc| {
            sc.name == target_sym.name
                && sc.start_byte == target_sym.start_byte
                && sc.end_byte == target_sym.end_byte
        })
        .or_else(|| {
            target_parsed.extraction.scopes.iter().rfind(|sc| {
                sc.name == target_sym.name
                    && sc.start_byte <= target_sym.start_byte
                    && sc.end_byte >= target_sym.end_byte
            })
        })
        .map(|sc| sc.id)
        .unwrap_or(0);

    // 1. Explicit return type annotation
    if let Some(ref ret_ann) = target_sym.return_annotation {
        if let InferredClass::Class {
            class_key,
            mut evidence_files,
            ..
        } = infer_annotation_class(
            ret_ann,
            target_parsed,
            files,
            mod_index,
            &env,
            fn_scope_id,
            target_sym.start_byte,
        )? {
            if !evidence_files.contains(&target_parsed.rel_path) {
                if let Some(admission) = mod_index.output_admission.as_ref() {
                    admission.grow_evidence(&mut evidence_files)?;
                }
                evidence_files.insert(0, mod_index.copy_evidence_path(&target_parsed.rel_path)?);
            }
            return Ok(InferredClass::Class {
                class_key,
                provenance: EdgeProvenanceKind::ReturnTypeMethodDispatch,
                evidence_files,
            });
        }
    }

    // 2. Unannotated return expressions in function body (fail closed if ANY branch is non-Class / None)
    let admission = mod_index.output_admission.as_ref();
    let mut classes = ExportVec::new(admission.map(|out| &out.governor), "return-class-candidates")?;
    let mut ev_files = mod_index.singleton_evidence(&target_parsed.rel_path)?;
    let mut has_non_class_return = false;
    if let Some(rets) = target_parsed.return_exprs.get(callee_target_key) {
        for r in rets {
            match r {
                RawReturnExpr::Call(c_expr) => {
                    if let Some(InferredClass::Class {
                        class_key,
                        evidence_files,
                        ..
                    }) = infer_call_expr_return_class(
                        target_parsed,
                        files,
                        mod_index,
                        &env,
                        fn_scope_id,
                        c_expr,
                        target_sym.end_byte,
                        depth + 1,
                        visited,
                    )? {
                        classes.try_add_sorted(class_key)?;
                        for ef in evidence_files {
                            if !ev_files.contains(&ef) {
                                mod_index.append_evidence(&mut ev_files, ef)?;
                            }
                        }
                    } else {
                        has_non_class_return = true;
                    }
                }
                RawReturnExpr::Name(var_name) => {
                    if let InferredClass::Class {
                        class_key,
                        evidence_files,
                        ..
                    } = infer_local_var_class(
                        target_parsed,
                        files,
                        mod_index,
                        &env,
                        fn_scope_id,
                        var_name,
                        target_sym.end_byte,
                        depth + 1,
                        visited,
                    )? {
                        classes.try_add_sorted(class_key)?;
                        for ef in evidence_files {
                            if !ev_files.contains(&ef) {
                                mod_index.append_evidence(&mut ev_files, ef)?;
                            }
                        }
                    } else {
                        has_non_class_return = true;
                    }
                }
                RawReturnExpr::NoneLiteral | RawReturnExpr::Other => {
                    has_non_class_return = true;
                }
            }
        }
    }
    if classes.len() > 1 {
        let candidates = copy_export_list(classes.iter().map(String::as_str), admission, "candidate-copy")?;
        return Ok(InferredClass::Ambiguous(candidates));
    }
    if !has_non_class_return && classes.len() == 1 {
        return Ok(InferredClass::Class {
            class_key: classes.swap_remove(0),
            provenance: EdgeProvenanceKind::InferredReturnCalleeMethodDispatch,
            evidence_files: ev_files,
        });
    }
    Ok(InferredClass::Unknown)
}

#[allow(clippy::too_many_arguments)]
fn infer_call_expr_return_class(
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    callee: &RawCalleeExpr,
    byte_offset: usize,
    depth: usize,
    visited: &mut ExportVec<ExportText>,
) -> Result<Option<InferredClass>, ResourceBudgetError> {
    let (target, plain_name) = match callee {
        RawCalleeExpr::Simple(name) => (resolve_local_or_imported_name(
            parsed, env, scope_id, name, byte_offset, mod_index.output_admission.as_ref(),
        )?, Some(name.as_str())),
        RawCalleeExpr::Attribute { receiver_chain, attr } => (resolve_qualified_name_to_target(
            parsed, files, mod_index, env, scope_id, receiver_chain.iter().map(String::as_str), attr, byte_offset,
        )?, None),
        RawCalleeExpr::SuperAttribute { .. } | RawCalleeExpr::Dynamic(_) => return Ok(None),
    };
    infer_resolved_call_return_class(target, plain_name, files, mod_index, depth, visited)
}

fn infer_resolved_call_return_class(
    target: LocalNameTarget,
    plain_name: Option<&str>,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    depth: usize,
    visited: &mut ExportVec<ExportText>,
) -> Result<Option<InferredClass>, ResourceBudgetError> {
    Ok(match target {
        LocalNameTarget::Symbol { canonical_key, .. } => {
            Some(infer_callee_return_class(&canonical_key, files, mod_index, depth + 1, visited)?)
        }
        LocalNameTarget::Ambiguous { candidates } if plain_name.is_some() => Some(InferredClass::Ambiguous(candidates)),
        LocalNameTarget::Unbound if plain_name.is_some_and(is_builtin_python_name) => Some(InferredClass::Builtin),
        _ => None,
    })
}

#[allow(clippy::too_many_arguments)]
fn infer_local_var_class(
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv<'_>,
    scope_id: usize,
    var_name: &str,
    byte_offset: usize,
    depth: usize,
    visited: &mut ExportVec<ExportText>,
) -> Result<InferredClass, ResourceBudgetError> {
    if depth > MAX_INFER_DEPTH {
        return Ok(InferredClass::Unknown);
    }
    Ok(match parsed
        .extraction
        .resolve_local_name_at_byte(scope_id, var_name, byte_offset)
    {
        NameResolution::Resolved(b) => {
            if let Some(ref th) = b.type_hint {
                return Ok(infer_annotation_class(
                    th,
                    parsed,
                    files,
                    mod_index,
                    env,
                    scope_id,
                    b.defined_byte,
                )?);
            }
            if let Some(ref name) = b.inferred_call {
                let (target, plain_name) = if let Some((receiver, attr)) = name.rsplit_once('.') {
                    let target = resolve_qualified_name_to_target(
                        parsed, files, mod_index, env, scope_id,
                        receiver.split('.').map(str::trim), attr.trim(), b.defined_byte,
                    )?;
                    (target, None)
                } else {
                    let target = resolve_local_or_imported_name(
                        parsed, env, scope_id, name, b.defined_byte, mod_index.output_admission.as_ref(),
                    )?;
                    (target, Some(name.as_str()))
                };
                if let Some(result) = infer_resolved_call_return_class(
                    target, plain_name, files, mod_index, depth + 1, visited,
                )? {
                    return Ok(result);
                }
            }
            InferredClass::Unknown
        }
        NameResolution::Ambiguous(bindings) => {
            let admission = mod_index.output_admission.as_ref();
            let governor = admission.map(|owner| &owner.governor);
            let mut keys = ExportVec::new(governor, "python-inference-binding-candidate-rows")?;
            for binding in bindings {
                keys.try_push(ExportText::formatted(governor, format_args!("{}:L{}", binding.name, binding.defined_line))?)?;
            }
            InferredClass::Ambiguous(copy_export_list(
                keys.iter().map(ExportText::as_str), admission, "candidate-copy",
            )?)
        }
        NameResolution::Unresolved(_) => InferredClass::Unknown,
    })
}

fn find_enclosing_class_key(parsed: &ParsedPythonFileIr, enclosing_sym_key: &str) -> Option<String> {
    let (_, sym) = find_symbol_in_file(parsed, enclosing_sym_key)?;
    if sym.kind == "class" {
        return Some(enclosing_sym_key.to_string());
    }
    let container = sym.container.as_deref()?;
    parsed
        .extraction
        .symbols
        .iter()
        .find(|s| s.kind == "class" && s.qualified_name == container)
        .map(|s| s.key.to_canonical_string())
}

fn python_node_fields<'a>(
    parsed: &'a ParsedPythonFileIr,
    key: &'a str,
    symbol: Option<&'a PythonSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
    if let Some(symbol) = symbol {
        CompactNodeFields {
            canonical_key: key,
            module_name: &parsed.module_name,
            container: symbol.container.as_deref(),
            name: &symbol.name,
            qualified_name: &symbol.qualified_name,
            kind: &symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: symbol.identity_stability.into(),
            has_parse_error: symbol.has_parse_error,
            ast_v2_fp: fingerprint,
            resolution_fp: &symbol.resolution_fp,
            docstring: symbol.docstring.as_deref(),
        }
    } else {
        CompactNodeFields {
            canonical_key: key,
            module_name: &parsed.module_name,
            container: None,
            name: "<module>",
            qualified_name: &parsed.module_name,
            kind: "module",
            start_line: 1,
            end_line: parsed.extraction.scopes.first().map_or(1, |scope| scope.end_line),
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: parsed.extraction.parse_status != ParseStatus::Ok,
            ast_v2_fp: None,
            resolution_fp: &parsed.resolution_fp,
            docstring: None,
        }
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn python_declaration_nodes<'a>(parsed: &'a ParsedPythonFileIr) -> impl Iterator<Item = IrNode> + 'a {
    let module_node_key = format!("{}::<module>#module", parsed.rel_path);
    let total_lines = parsed
        .extraction
        .scopes
        .first()
        .map(|s| s.end_line)
        .unwrap_or(1);

    let module = IrNode {
        canonical_key: module_node_key.clone(),
        file_path: parsed.rel_path.clone(),
        module_name: parsed.module_name.clone(),
        container: None,
        name: "<module>".to_string(),
        qualified_name: parsed.module_name.clone(),
        kind: "module".to_string(),
        start_line: 1,
        end_line: total_lines,
        identity_kind: NodeIdentityKind::Module,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: parsed.extraction.parse_status != ParseStatus::Ok,
        ast_v2_fp: None,
        resolution_fp: parsed.resolution_fp.clone(),
        docstring: None,
    };

    std::iter::once(module).chain(parsed.extraction.symbols.iter().map(move |sym| {
        let ck = sym.key.to_canonical_string();
        let stability = IrIdentityStability::from(sym.identity_stability);
        if let Some(ref doc) = sym.docstring {
            if !doc.is_empty() && stability == IrIdentityStability::DurableCanonical {
                // Docstring rationale self-annotation on symbol is captured on IrNode;
                // RationaleFor edges can connect module/symbol docstrings cleanly when present.
            }
        }
        IrNode {
            canonical_key: ck,
            file_path: parsed.rel_path.clone(),
            module_name: parsed.module_name.clone(),
            container: sym.container.clone(),
            name: sym.name.clone(),
            qualified_name: sym.qualified_name.clone(),
            kind: sym.kind.clone(),
            start_line: sym.start_line,
            end_line: sym.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: stability,
            has_parse_error: sym.has_parse_error,
            ast_v2_fp: sym.fingerprint.as_ref().map(|f| f.as_storage_string()),
            resolution_fp: sym.resolution_fp.clone(),
            docstring: sym.docstring.clone(),
        }
    }))
}

#[cfg(any(test, feature = "compact-test-support"))]
fn resolve_file(
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
) -> ResolvedFileIr {
    let mut resolved = resolve_file_with_admission(
        parsed, files, mod_index, (BTreeSet::new(), BTreeSet::new()), true,
    ).expect("ordinary Python resolution has no resource governor");
    resolved.nodes = python_declaration_nodes(parsed).collect();
    resolved
}

fn resolve_file_with_admission<E, U, D>(
    parsed: &ParsedPythonFileIr,
    files: &dyn PythonFiles,
    mod_index: &ModuleIndex,
    (mut edges, mut unresolved): (E, U),
    keep_dependency_probes: bool,
) -> Result<ResolvedFileIr<E, U, D>, ResourceBudgetError>
where
    E: PythonResolutionRows<PartitionEdge>,
    U: PythonResolutionRows<UnresolvedReference>,
    D: PythonDependencyRows,
{
    let admission = mod_index.output_admission.as_ref();
    let mut forward_file_deps = D::empty(admission, "dependency-files")?;
    let mut unresolved_module_deps = D::empty(admission, "dependency-waiters")?;

    // 1. Imports
    let env = resolve_import_env(
        parsed,
        files,
        mod_index,
        &mut edges,
        &mut unresolved,
        &mut forward_file_deps,
        &mut unresolved_module_deps,
    )?;

    // 2. Inheritance (`Inherits` + generic arg `References`)
    for base in &parsed.base_sites {
        if base.has_parse_error {
            mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                file: mod_index.copy_output_text(&parsed.rel_path)?,
                enclosing_symbol: Some(mod_index.copy_output_text(&base.class_key)?),
                line: base.line,
                kind: UnresolvedRefKind::Inheritance,
                raw_target: mod_index.copy_output_text(&base.raw_base)?,
                reason: UnresolvedRefReason::ParseErrorInSite,
            }))?;
            continue;
        }

        let base_target = resolve_name_expr_to_target(
            parsed,
            files,
            mod_index,
            &env,
            base.enclosing_scope_id,
            &base.base_expr,
            base.byte_offset,
        )?;
        if classify_sentinel_base(parsed, &env, base, &base_target).is_some() {
            for garg in &base.generic_arg_exprs {
                if let LocalNameTarget::Symbol {
                    canonical_key,
                    evidence_files,
                    ..
                } = resolve_name_expr_to_target(
                    parsed,
                    files,
                    mod_index,
                    &env,
                    base.enclosing_scope_id,
                    garg,
                    base.byte_offset,
                )? {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.record(ef, admission)?;
                        }
                    }
                    if canonical_key != base.class_key {
                        mod_index.insert_output(&mut edges, || mod_index.output_edge(
                            &base.class_key,
                            canonical_key,
                            RelationKind::References,
                            EdgeProvenanceKind::TypeAnnotationReference,
                            &parsed.rel_path,
                            base.line,
                            evidence_files,
                        ))?;
                    }
                }
            }
            continue;
        }

        match base_target {
            LocalNameTarget::Symbol {
                canonical_key,
                provenance_override,
                evidence_files,
                ..
            } => {
                for ef in &evidence_files {
                    if ef != &parsed.rel_path {
                        forward_file_deps.record(ef, admission)?;
                    }
                }
                let prov = match provenance_override {
                    Some(EdgeProvenanceKind::WildcardImportResolution) => {
                        EdgeProvenanceKind::WildcardImportResolution
                    }
                    Some(EdgeProvenanceKind::ReExportChainImport) => {
                        EdgeProvenanceKind::ReExportChainImport
                    }
                    _ => EdgeProvenanceKind::ExplicitClassBase,
                };
                if canonical_key != base.class_key {
                    mod_index.insert_output(&mut edges, || mod_index.output_edge(
                        &base.class_key,
                        canonical_key,
                        RelationKind::Inherits,
                        prov,
                        &parsed.rel_path,
                        base.line,
                        evidence_files,
                    ))?;
                }
            }
            LocalNameTarget::OrdinalTarget { candidates } => {
                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&base.class_key)?),
                    line: base.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: mod_index.copy_output_text(&base.raw_base)?,
                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                }))?;
            }
            LocalNameTarget::Ambiguous { candidates } => {
                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&base.class_key)?),
                    line: base.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: mod_index.copy_output_text(&base.raw_base)?,
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                }))?;
            }
            LocalNameTarget::Module { .. }
            | LocalNameTarget::NamespacePackage { .. }
            | LocalNameTarget::ExternalStdlib { .. }
            | LocalNameTarget::LocalValueBinding
            | LocalNameTarget::Unbound => {
                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&base.class_key)?),
                    line: base.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: mod_index.copy_output_text(&base.raw_base)?,
                    reason: UnresolvedRefReason::UnboundName,
                }))?;
            }
        }

        for garg in &base.generic_arg_exprs {
            if let LocalNameTarget::Symbol {
                canonical_key,
                evidence_files,
                ..
            } = resolve_name_expr_to_target(
                parsed,
                files,
                mod_index,
                &env,
                base.enclosing_scope_id,
                garg,
                base.byte_offset,
            )? {
                for ef in &evidence_files {
                    if ef != &parsed.rel_path {
                        forward_file_deps.record(ef, admission)?;
                    }
                }
                if canonical_key != base.class_key {
                    mod_index.insert_output(&mut edges, || mod_index.output_edge(
                        &base.class_key,
                        canonical_key,
                        RelationKind::References,
                        EdgeProvenanceKind::TypeAnnotationReference,
                        &parsed.rel_path,
                        base.line,
                        evidence_files,
                    ))?;
                }
            }
        }
    }

    // 3. References (decorators, type annotations, value aliases)
    for rsite in &parsed.ref_sites {
        if rsite.has_parse_error {
            mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                file: mod_index.copy_output_text(&parsed.rel_path)?,
                enclosing_symbol: Some(mod_index.copy_output_text(&rsite.enclosing_symbol)?),
                line: rsite.line,
                kind: UnresolvedRefKind::Reference,
                raw_target: mod_index.copy_output_text(&rsite.raw_text)?,
                reason: UnresolvedRefReason::ParseErrorInSite,
            }))?;
            continue;
        }
        let target = resolve_name_expr_to_target(
            parsed,
            files,
            mod_index,
            &env,
            rsite.scope_id,
            &rsite.target,
            rsite.byte_offset,
        )?;
        if let LocalNameTarget::Unbound = &target {
            if let RawNameExpr::Simple(ref s) = rsite.target {
                if is_builtin_python_name(s) {
                    continue;
                }
            }
        }
        if let LocalNameTarget::Symbol {
            canonical_key,
            provenance_override,
            evidence_files,
            ..
        } = target
        {
            if canonical_key == rsite.enclosing_symbol {
                continue;
            }
            for ef in &evidence_files {
                if ef != &parsed.rel_path {
                    forward_file_deps.record(ef, admission)?;
                }
            }
            let prov = match rsite.kind {
                RawRefKind::Decorator => match provenance_override {
                    Some(EdgeProvenanceKind::WildcardImportResolution) => {
                        EdgeProvenanceKind::WildcardImportResolution
                    }
                    Some(EdgeProvenanceKind::ReExportChainImport) => {
                        EdgeProvenanceKind::ReExportChainImport
                    }
                    _ => EdgeProvenanceKind::DecoratorReference,
                },
                RawRefKind::TypeAnnotation => match provenance_override {
                    Some(EdgeProvenanceKind::WildcardImportResolution) => {
                        EdgeProvenanceKind::WildcardImportResolution
                    }
                    Some(EdgeProvenanceKind::ReExportChainImport) => {
                        EdgeProvenanceKind::ReExportChainImport
                    }
                    _ => EdgeProvenanceKind::TypeAnnotationReference,
                },
                RawRefKind::ValueAlias => match provenance_override {
                    Some(EdgeProvenanceKind::WildcardImportResolution) => {
                        EdgeProvenanceKind::WildcardImportResolution
                    }
                    Some(EdgeProvenanceKind::ReExportChainImport) => {
                        EdgeProvenanceKind::ReExportChainImport
                    }
                    _ if evidence_files.iter().any(|f| f != &parsed.rel_path) => {
                        EdgeProvenanceKind::ImportedSymbolReference
                    }
                    _ => EdgeProvenanceKind::LexicalSymbolReference,
                },
            };
            mod_index.insert_output(&mut edges, || mod_index.output_edge(
                &rsite.enclosing_symbol,
                canonical_key,
                RelationKind::References,
                prov,
                &parsed.rel_path,
                rsite.line,
                evidence_files,
            ))?;
        }
    }

    // 4. Calls (`Calls` / `IndirectCall`)
    for csite in &parsed.call_sites {
        if csite.has_parse_error {
            mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                file: mod_index.copy_output_text(&parsed.rel_path)?,
                enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                line: csite.line,
                kind: UnresolvedRefKind::Call,
                raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                reason: UnresolvedRefReason::ParseErrorInSite,
            }))?;
            continue;
        }

        match &csite.callee {
            RawCalleeExpr::Dynamic(raw) => {
                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                    line: csite.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: mod_index.copy_output_text(&raw)?,
                    reason: UnresolvedRefReason::DynamicCallee,
                }))?;
            }
            RawCalleeExpr::Simple(name) => {
                let expr = RawNameExpr::Simple(name.clone());
                match resolve_name_expr_to_target(
                    parsed,
                    files,
                    mod_index,
                    &env,
                    csite.scope_id,
                    &expr,
                    csite.byte_offset,
                )? {
                    LocalNameTarget::Symbol {
                        canonical_key,
                        from_import,
                        provenance_override,
                        evidence_files,
                        ..
                    } => {
                        for ef in &evidence_files {
                            if ef != &parsed.rel_path {
                                forward_file_deps.record(ef, admission)?;
                            }
                        }
                        let prov = match provenance_override {
                            Some(p) => p,
                            None if from_import => EdgeProvenanceKind::ImportedDirectCall,
                            None => EdgeProvenanceKind::LexicalDirectCall,
                        };
                        mod_index.insert_output(&mut edges, || mod_index.output_edge(
                            &csite.enclosing_symbol,
                            canonical_key,
                            RelationKind::Calls,
                            prov,
                            &parsed.rel_path,
                            csite.line,
                            evidence_files,
                        ))?;
                    }
                    LocalNameTarget::OrdinalTarget { candidates } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                        }))?;
                    }
                    LocalNameTarget::Ambiguous { candidates } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        }))?;
                    }
                    LocalNameTarget::LocalValueBinding
                    | LocalNameTarget::Module { .. }
                    | LocalNameTarget::NamespacePackage { .. }
                    | LocalNameTarget::ExternalStdlib { .. }
                    | LocalNameTarget::Unbound => {
                        // Check local callable alias (`fn_ref = helper; fn_ref()`)
                        if let NameResolution::Resolved(b) = parsed
                            .extraction
                            .resolve_local_name_at_byte(csite.scope_id, name, csite.byte_offset)
                        {
                            if let Some(ref ic) = b.inferred_call {
                                // `x = factory(); x()` — dynamic / uninferred callable unless class
                                let _ = ic;
                            }
                            // Check if assignment `name = target` was recorded as ValueAlias in same scope
                            if let Some(alias_site) = parsed.ref_sites.iter().rfind(|r| {
                                r.kind == RawRefKind::ValueAlias
                                    && r.scope_id == csite.scope_id
                                    && r.alias_lhs_name.as_deref() == Some(name.as_str())
                                    && r.byte_offset <= csite.byte_offset
                            }) {
                                if let LocalNameTarget::Symbol {
                                    canonical_key,
                                    evidence_files,
                                    ..
                                } = resolve_name_expr_to_target(
                                    parsed,
                                    files,
                                    mod_index,
                                    &env,
                                    csite.scope_id,
                                    &alias_site.target,
                                    alias_site.byte_offset,
                                )? {
                                    for ef in &evidence_files {
                                        if ef != &parsed.rel_path {
                                            forward_file_deps.record(ef, admission)?;
                                        }
                                    }
                                    mod_index.insert_output(&mut edges, || mod_index.output_edge(
                                        &csite.enclosing_symbol,
                                        canonical_key,
                                        RelationKind::IndirectCall,
                                        EdgeProvenanceKind::LocalCallableAlias,
                                        &parsed.rel_path,
                                        csite.line,
                                        evidence_files,
                                    ))?;
                                    continue;
                                }
                            }
                        }
                        if is_builtin_python_name(name) {
                            continue;
                        }
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::UnboundName,
                        }))?;
                    }
                }
            }
            RawCalleeExpr::SuperAttribute { attr } => {
                let Some(cls_key) = find_enclosing_class_key(parsed, &csite.enclosing_symbol)
                else {
                    mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                        enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                        line: csite.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                        reason: UnresolvedRefReason::DynamicReceiver,
                    }))?;
                    continue;
                };
                let mro_res = compute_c3_mro(&cls_key, files, mod_index)?;
                for df in mro_res.dependency_files().iter().map(ExportText::as_str) {
                    if df != parsed.rel_path {
                        forward_file_deps.record(df, admission)?;
                    }
                }
                let lookup = match mro_res {
                    MroResolution::Complete {
                        mro,
                        dependency_files,
                    } => lookup_method_in_mro_slice(&mro[1..], true, attr, files, dependency_files, mod_index)?,
                    MroResolution::UnresolvedBase { dependency_files }
                    | MroResolution::Cyclic { dependency_files }
                    | MroResolution::Inconsistent { dependency_files } => {
                        MethodLookup::NotFound { dependency_files }
                    }
                };
                match lookup {
                    MethodLookup::Found {
                        method_key,
                        mut evidence_files,
                        ..
                    } => {
                        for ef in &evidence_files {
                            if ef != &parsed.rel_path {
                                forward_file_deps.record(ef, admission)?;
                            }
                        }
                        let provenance = mod_index.copy_output_parts("static_c3_super_of:", &cls_key)?;
                        mod_index.append_evidence(&mut evidence_files, provenance)?;
                        evidence_files.rotate_right(1);
                        mod_index.insert_output(&mut edges, || mod_index.output_edge(
                            &csite.enclosing_symbol,
                            method_key,
                            RelationKind::Calls,
                            EdgeProvenanceKind::SuperMethodDispatch,
                            &parsed.rel_path,
                            csite.line,
                            evidence_files,
                        ))?;
                    }
                    MethodLookup::OrdinalTarget { candidates, .. } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                        }))?;
                    }
                    MethodLookup::Ambiguous { candidates, .. } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        }))?;
                    }
                    MethodLookup::NotFound { .. } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::DynamicReceiver,
                        }))?;
                    }
                }
            }
            RawCalleeExpr::Attribute {
                receiver_chain,
                attr,
            } => {
                let expr = RawNameExpr::Attribute {
                    receiver_chain: receiver_chain.clone(),
                    attr: attr.clone(),
                };
                // (a) Module-qualified or static class-qualified symbol
                match resolve_name_expr_to_target(
                    parsed,
                    files,
                    mod_index,
                    &env,
                    csite.scope_id,
                    &expr,
                    csite.byte_offset,
                )? {
                    LocalNameTarget::Symbol {
                        canonical_key,
                        provenance_override,
                        evidence_files,
                        ..
                    } => {
                        for ef in &evidence_files {
                            if ef != &parsed.rel_path {
                                forward_file_deps.record(ef, admission)?;
                            }
                        }
                        let prov = provenance_override
                            .unwrap_or(EdgeProvenanceKind::ModuleQualifiedCall);
                        mod_index.insert_output(&mut edges, || mod_index.output_edge(
                            &csite.enclosing_symbol,
                            canonical_key,
                            RelationKind::Calls,
                            prov,
                            &parsed.rel_path,
                            csite.line,
                            evidence_files,
                        ))?;
                        continue;
                    }
                    LocalNameTarget::OrdinalTarget { candidates } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                        }))?;
                        continue;
                    }
                    LocalNameTarget::Ambiguous { candidates } => {
                        mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                            file: mod_index.copy_output_text(&parsed.rel_path)?,
                            enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        }))?;
                        continue;
                    }
                    _ => {}
                }

                // (b) `self.<method>()` or `self.<attr>.<method>()`
                if receiver_chain.first().map(String::as_str) == Some("self") {
                    if let Some(cls_key) = find_enclosing_class_key(parsed, &csite.enclosing_symbol)
                    {
                        if receiver_chain.len() == 1 {
                            match lookup_class_method(&cls_key, attr, files, mod_index)? {
                                MethodLookup::Found {
                                    method_key,
                                    inherited,
                                    evidence_files,
                                    dependency_files,
                                } => {
                                    for df in dependency_files.iter().map(ExportText::as_str) {
                                        if df != parsed.rel_path {
                                            forward_file_deps.record(df, admission)?;
                                        }
                                    }
                                    for ef in &evidence_files {
                                        if ef != &parsed.rel_path {
                                            forward_file_deps.record(ef, admission)?;
                                        }
                                    }
                                    let prov = if inherited {
                                        EdgeProvenanceKind::InheritedMethodDispatch
                                    } else {
                                        EdgeProvenanceKind::SelfDirectMethodCall
                                    };
                                    mod_index.insert_output(&mut edges, || mod_index.output_edge(
                                        &csite.enclosing_symbol,
                                        method_key,
                                        RelationKind::Calls,
                                        prov,
                                        &parsed.rel_path,
                                        csite.line,
                                        evidence_files,
                                    ))?;
                                    continue;
                                }
                                MethodLookup::OrdinalTarget {
                                    candidates,
                                    dependency_files,
                                } => {
                                    for df in dependency_files.iter().map(ExportText::as_str) {
                                        if df != parsed.rel_path {
                                            forward_file_deps.record(df, admission)?;
                                        }
                                    }
                                    mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                                        enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                                        line: csite.line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                            candidates,
                                        },
                                    }))?;
                                    continue;
                                }
                                MethodLookup::Ambiguous {
                                    candidates,
                                    dependency_files,
                                } => {
                                    for df in dependency_files.iter().map(ExportText::as_str) {
                                        if df != parsed.rel_path {
                                            forward_file_deps.record(df, admission)?;
                                        }
                                    }
                                    mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                                        file: mod_index.copy_output_text(&parsed.rel_path)?,
                                        enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                                        line: csite.line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                                        reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                                    }))?;
                                    continue;
                                }
                                MethodLookup::NotFound { dependency_files } => {
                                    for df in dependency_files.iter().map(ExportText::as_str) {
                                        if df != parsed.rel_path {
                                            forward_file_deps.record(df, admission)?;
                                        }
                                    }
                                }
                            }
                        } else if receiver_chain.len() == 2 {
                            let sattr = &receiver_chain[1];
                            if let Some(bindings) = parsed.self_attr_bindings.get(&cls_key) {
                                let matching_sb = bindings
                                    .iter()
                                    .rfind(|b| {
                                        &b.attr_name == sattr
                                            && b.scope_id == csite.scope_id
                                            && b.byte_offset <= csite.byte_offset
                                    })
                                    .or_else(|| {
                                        let init_match = bindings.iter().rfind(|b| {
                                            &b.attr_name == sattr
                                                && parsed.extraction.scopes.iter().any(|sc| {
                                                    sc.id == b.scope_id && sc.name == "__init__"
                                                })
                                        });
                                        if init_match.is_some() {
                                            init_match
                                        } else {
                                            let mut attributes = bindings.iter().filter(|binding| &binding.attr_name == sattr);
                                            let first = attributes.next();
                                            if attributes.next().is_none() { first } else { None }
                                        }
                                    });
                                if let Some(sb) = matching_sb {
                                    let mut visited = ExportVec::new(
                                        mod_index.output_admission.as_ref().map(|owner| &owner.governor),
                                        "python-inference-visited-rows",
                                    )?;
                                    let mut inferred = InferredClass::Unknown;
                                    if let Some(ref th) = sb.type_hint {
                                        if let LocalNameTarget::Symbol {
                                            canonical_key,
                                            kind,
                                            evidence_files,
                                            ..
                                        } = resolve_name_expr_to_target(
                                            parsed,
                                            files,
                                            mod_index,
                                            &env,
                                            sb.scope_id,
                                            th,
                                            sb.byte_offset,
                                        )? {
                                            if kind == "class" {
                                                inferred = InferredClass::Class {
                                                    class_key: canonical_key,
                                                    provenance:
                                                        EdgeProvenanceKind::TypeAnnotationMethodDispatch,
                                                    evidence_files,
                                                };
                                            }
                                        }
                                    } else if let Some(ref ic) = sb.inferred_call {
                                        if let Some(ic_res) = infer_call_expr_return_class(
                                            parsed,
                                            files,
                                            mod_index,
                                            &env,
                                            sb.scope_id,
                                            ic,
                                            sb.byte_offset,
                                            0,
                                            &mut visited,
                                        )? {
                                            inferred = ic_res;
                                        }
                                    } else if let Some(ref iname) = sb.inferred_name {
                                        inferred = infer_local_var_class(
                                            parsed,
                                            files,
                                            mod_index,
                                            &env,
                                            sb.scope_id,
                                            iname,
                                            sb.byte_offset,
                                            0,
                                            &mut visited,
                                        )?;
                                    }
                                    if let InferredClass::Class {
                                        class_key,
                                        provenance,
                                        mut evidence_files,
                                    } = inferred
                                    {
                                        match lookup_class_method(&class_key, attr, files, mod_index)? {
                                            MethodLookup::Found {
                                                method_key,
                                                evidence_files: m_ev,
                                                dependency_files,
                                                ..
                                            } => {
                                                for df in dependency_files.iter().map(ExportText::as_str) {
                                                    if df != parsed.rel_path {
                                                        forward_file_deps.record(df, admission)?;
                                                    }
                                                }
                                                for ef in m_ev {
                                                    if !evidence_files.contains(&ef) {
                                                        mod_index.append_evidence(&mut evidence_files, ef)?;
                                                    }
                                                }
                                                for ef in &evidence_files {
                                                    if ef != &parsed.rel_path {
                                                        forward_file_deps.record(ef, admission)?;
                                                    }
                                                }
                                                mod_index.insert_output(&mut edges, || mod_index.output_edge(
                                                    &csite.enclosing_symbol,
                                                    method_key,
                                                    RelationKind::Calls,
                                                    provenance,
                                                    &parsed.rel_path,
                                                    csite.line,
                                                    evidence_files,
                                                ))?;
                                                continue;
                                            }
                                            MethodLookup::OrdinalTarget { dependency_files, .. }
                                            | MethodLookup::Ambiguous { dependency_files, .. }
                                            | MethodLookup::NotFound { dependency_files } => {
                                                for df in dependency_files.iter().map(ExportText::as_str) {
                                                    if df != parsed.rel_path {
                                                        forward_file_deps.record(df, admission)?;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // (c) Local variable / parameter receiver (`svc.authenticate()`, `handler.process()`)
                if receiver_chain.len() == 1 {
                    let var_name = &receiver_chain[0];
                    let mut visited = ExportVec::new(
                        mod_index.output_admission.as_ref().map(|owner| &owner.governor), "python-inference-visited-rows",
                    )?;
                    match infer_local_var_class(
                        parsed,
                        files,
                        mod_index,
                        &env,
                        csite.scope_id,
                        var_name,
                        csite.byte_offset,
                        0,
                        &mut visited,
                    )? {
                        InferredClass::Builtin => continue,
                        InferredClass::Class {
                            class_key,
                            provenance,
                            mut evidence_files,
                        } => match lookup_class_method(&class_key, attr, files, mod_index)? {
                            MethodLookup::Found {
                                method_key,
                                inherited,
                                evidence_files: m_ev,
                                dependency_files,
                            } => {
                                for df in dependency_files.iter().map(ExportText::as_str) {
                                    if df != parsed.rel_path {
                                        forward_file_deps.record(df, admission)?;
                                    }
                                }
                                for ef in m_ev {
                                    if !evidence_files.contains(&ef) {
                                        mod_index.append_evidence(&mut evidence_files, ef)?;
                                    }
                                }
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.record(ef, admission)?;
                                    }
                                }
                                let final_prov = if inherited
                                    && provenance
                                        == EdgeProvenanceKind::ConstructorBindingMethodDispatch
                                {
                                    EdgeProvenanceKind::InheritedMethodDispatch
                                } else {
                                    provenance
                                };
                                mod_index.insert_output(&mut edges, || mod_index.output_edge(
                                    &csite.enclosing_symbol,
                                    method_key,
                                    RelationKind::Calls,
                                    final_prov,
                                    &parsed.rel_path,
                                    csite.line,
                                    evidence_files,
                                ))?;
                                continue;
                            }
                            MethodLookup::OrdinalTarget {
                                candidates,
                                dependency_files,
                            } => {
                                for df in dependency_files.iter().map(ExportText::as_str) {
                                    if df != parsed.rel_path {
                                        forward_file_deps.record(df, admission)?;
                                    }
                                }
                                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                                    enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                                    line: csite.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                        candidates,
                                    },
                                }))?;
                                continue;
                            }
                            MethodLookup::Ambiguous {
                                candidates,
                                dependency_files,
                            } => {
                                for df in dependency_files.iter().map(ExportText::as_str) {
                                    if df != parsed.rel_path {
                                        forward_file_deps.record(df, admission)?;
                                    }
                                }
                                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                                    enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                                    line: csite.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                                }))?;
                                continue;
                            }
                            MethodLookup::NotFound { dependency_files } => {
                                for df in dependency_files.iter().map(ExportText::as_str) {
                                    if df != parsed.rel_path {
                                        forward_file_deps.record(df, admission)?;
                                    }
                                }
                            }
                        },
                        InferredClass::Ambiguous(candidates) => {
                            mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                                file: mod_index.copy_output_text(&parsed.rel_path)?,
                                enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                                line: csite.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                                reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                            }))?;
                            continue;
                        }
                        InferredClass::Unknown => {}
                    }
                }

                // Fallback fail-closed: dynamic/unknown receiver
                mod_index.insert_output(&mut unresolved, || Ok(UnresolvedReference {
                    file: mod_index.copy_output_text(&parsed.rel_path)?,
                    enclosing_symbol: Some(mod_index.copy_output_text(&csite.enclosing_symbol)?),
                    line: csite.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: mod_index.copy_output_text(&csite.raw_text)?,
                    reason: UnresolvedRefReason::DynamicReceiver,
                }))?;
            }
        }
    }

    edges.finalize(admission);
    unresolved.finalize(admission);
    let mut capability = parsed.extraction.capability.clone();
    capability.unresolved_references = unresolved.len() as u32;
    capability.call_graph = if parsed.extraction.parse_status == ParseStatus::Failed {
        "unavailable".to_string()
    } else {
        "python_ast_v2_cross_file".to_string()
    };

    let summary = FileIrSummary {
        rel_path: parsed.rel_path.clone(),
        module_name: parsed.module_name.clone(),
        content_blake3: parsed.content_blake3.clone(),
        body_fp: parsed.body_fp.clone(),
        resolution_fp: parsed.resolution_fp.clone(),
        resolution_completeness: parsed.resolution_completeness,
        has_wildcard_import: parsed.has_wildcard_import,
        parse_error_count: parsed.extraction.parse_error_count,
        capability,
    };

    let mut probed_targets = BTreeSet::new();
    if keep_dependency_probes {
        for dep in forward_file_deps.iter_keys() {
            probed_targets.insert(ProbedTarget {
                specifier: dep.clone(),
                probed_rel_path: dep.clone(),
                outcome: ProbeOutcome::Positive,
            });
        }
        for m in unresolved_module_deps.iter_keys() {
            probed_targets.insert(ProbedTarget {
                specifier: m.clone(),
                probed_rel_path: m.clone(),
                outcome: ProbeOutcome::Negative,
            });
        }
    }

    Ok(ResolvedFileIr {
        summary,
        #[cfg(any(test, feature = "compact-test-support"))]
        nodes: Vec::new(),
        edges,
        unresolved_references: unresolved,
        forward_file_deps,
        unresolved_module_deps,
        probed_targets,
    })
}

fn evaluate_reverse_invalidation(
    old: &FileIrSummary,
    new: &ParsedPythonFileIr,
) -> BTreeSet<InvalidationReason> {
    let mut reasons = BTreeSet::new();
    if old.resolution_fp != new.resolution_fp {
        reasons.insert(InvalidationReason::ResolutionSurfaceChanged);
    }
    if old.capability.parse_status != new.extraction.parse_status.as_str() {
        reasons.insert(InvalidationReason::ParseStatusChanged);
    }
    if old.has_wildcard_import || new.has_wildcard_import {
        reasons.insert(InvalidationReason::WildcardImportPresent);
    }
    // P1-IR-01: Conservative invalidation whenever metadata is ConservativeApproximate
    // and either body_fp or resolution_fp changed!
    if (old.resolution_completeness == IrResolutionCompleteness::ConservativeApproximate
        || new.resolution_completeness == IrResolutionCompleteness::ConservativeApproximate)
        && (old.body_fp != new.body_fp || old.resolution_fp != new.resolution_fp)
    {
        reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
    }
    reasons
}

#[cfg(any(test, feature = "compact-test-support"))]
fn append_resolved_metadata(
    ir: &mut GraphIr, deps: &mut ReverseDependencyIndex, rel_path: &String, resolved: &ResolvedFileIr,
) {
    ir.files
        .insert(rel_path.clone(), resolved.summary.clone());
    for node in &resolved.nodes {
        ir.nodes
            .insert(node.canonical_key.clone(), std::sync::Arc::new(node.clone()));
    }
    if !resolved.forward_file_deps.is_empty() {
        deps.forward_deps
            .insert(rel_path.clone(), resolved.forward_file_deps.clone());
    }
    for missing_mod in &resolved.unresolved_module_deps {
        deps.unresolved_module_waiters
            .entry(missing_mod.clone())
            .or_default()
            .insert(rel_path.clone());
    }
}

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_graph_ir(files: &BTreeMap<String, FileIrCacheEntry>) -> GraphIr {
    let mut ir = GraphIr::default();
    let mut deps = ReverseDependencyIndex::default();
    for (path, entry) in files {
        let resolved = &entry.resolved;
        append_resolved_metadata(&mut ir, &mut deps, path, resolved);
        ir.edges.extend(resolved.edges.iter().map(PartitionEdge::to_legacy_edge).map(std::sync::Arc::new));
        ir.unresolved_references.extend(resolved.unresolved_references.iter().cloned().map(std::sync::Arc::new));
    }
    deps.rebuild_from_forward();
    ir.dependencies = deps;
    ir
}

#[derive(Debug, Clone, Default)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct PythonGraphBuilder {
    files: BTreeMap<String, FileIrCacheEntry>,
    graph: GraphIr,
}

#[cfg(any(test, feature = "compact-test-support"))]
impl PythonGraphBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn build_full_from_map(
        sources: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        let mut parsed_map = BTreeMap::new();
        let mut py_parser: Option<Parser> = None;
        for (raw_path, bytes) in sources {
            let norm = normalize_rel_path(raw_path);
            let parser_ref = py_parser.get_or_insert_with(crate::python::new_python_parser);
            let parsed = parse_python_file_ir_with_parser(&norm, bytes, parser_ref);
            let placeholder = ResolvedFileIr {
                summary: FileIrSummary {
                    rel_path: parsed.rel_path.clone(),
                    module_name: parsed.module_name.clone(),
                    content_blake3: parsed.content_blake3.clone(),
                    body_fp: parsed.body_fp.clone(),
                    resolution_fp: parsed.resolution_fp.clone(),
                    resolution_completeness: parsed.resolution_completeness,
                    has_wildcard_import: parsed.has_wildcard_import,
                    parse_error_count: parsed.extraction.parse_error_count,
                    capability: parsed.extraction.capability.clone(),
                },
                nodes: Vec::new(),
                edges: BTreeSet::new(),
                unresolved_references: BTreeSet::new(),
                forward_file_deps: BTreeSet::new(),
                unresolved_module_deps: BTreeSet::new(),
                probed_targets: BTreeSet::new(),
            };
            parsed_map.insert(
                norm,
                FileIrCacheEntry {
                    parsed,
                    resolved: placeholder,
                },
            );
        }

        let mod_index = ModuleIndex::from_files(&parsed_map);
        let mut resolved_map = BTreeMap::new();
        for (path, entry) in &parsed_map {
            let resolved = resolve_file(&entry.parsed, &parsed_map, &mod_index);
            resolved_map.insert(
                path.clone(),
                FileIrCacheEntry {
                    parsed: entry.parsed.clone(),
                    resolved,
                },
            );
        }

        let graph = assemble_graph_ir(&resolved_map);
        graph.validate_invariants()?;
        Ok(Self { files: resolved_map, graph })
    }

    pub fn build_full_from_dir(root: &Path) -> Result<Self, IrInvariantError> {
        let sources = collect_python_sources(root);
        Self::build_full_from_map(&sources)
    }

    pub fn try_build_full_from_dir(root: &Path) -> Result<Self, PythonDirBuildError> {
        let snap = crate::scanner::scan_python_worktree(root)?;
        let builder = Self::build_full_from_map(&snap.sources)?;
        Ok(builder)
    }

    pub fn apply_changes(
        &mut self,
        updated: &BTreeMap<String, Vec<u8>>,
        deleted: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_with_post_check(updated, deleted, |_| Ok(()))
    }

    #[doc(hidden)]
    pub fn apply_changes_with_post_check<F>(
        &mut self,
        updated: &BTreeMap<String, Vec<u8>>,
        deleted: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_with_staged_check(updated, deleted, |next_graph, _| {
            post_check(next_graph)
        })
    }

    pub(crate) fn apply_changes_with_staged_check<F>(
        &mut self,
        updated: &BTreeMap<String, Vec<u8>>,
        deleted: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let old_deps = self.graph.dependencies.clone();
        let old_mod_index = ModuleIndex::from_files(&self.files);
        let mut next_files = self.files.clone();
        let mut report = IncrementalUpdateReport::default();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut dirty_resolve: BTreeSet<String> = BTreeSet::new();
        let mut approx_body_changed: BTreeSet<String> = BTreeSet::new();
        let mut rev_invalidate_seeds: BTreeSet<String> = BTreeSet::new();
        let mut changed_module_keys: BTreeSet<String> = BTreeSet::new();
        let mut added_or_deleted_paths: BTreeSet<String> = BTreeSet::new();

        for raw_del in deleted {
            let norm = normalize_rel_path(raw_del);
            if let Some(removed) = next_files.remove(&norm) {
                added_or_deleted_paths.insert(norm.clone());
                report.removed_files.insert(norm.clone());
                rev_invalidate_seeds.insert(norm.clone());
                if removed.resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate
                {
                    report.conservative_fallback_triggered = true;
                    approx_body_changed.insert(norm);
                }
            }
        }

        let mut py_parser: Option<Parser> = None;
        let mut local_parser_inits: u64 = 0;
        let mut local_parse_calls: u64 = 0;
        for (raw_path, bytes) in updated {
            let norm = normalize_rel_path(raw_path);
            let new_hash = hex::encode(blake3::hash(bytes).as_bytes());
            if let Some(existing) = next_files.get(&norm) {
                if existing.parsed.content_blake3 == new_hash {
                    continue;
                }
                let parser_ref = py_parser.get_or_insert_with(|| {
                    local_parser_inits += 1;
                    crate::python::new_python_parser()
                });
                local_parse_calls += 1;
                let new_parsed = parse_python_file_ir_with_parser(&norm, bytes, parser_ref);
                report.reparsed_files.insert(norm.clone());
                dirty_resolve.insert(norm.clone());

                let mut reasons =
                    evaluate_reverse_invalidation(&existing.resolved.summary, &new_parsed);
                if reasons.contains(&InvalidationReason::ConservativeApproximateMetadata) {
                    report.conservative_fallback_triggered = true;
                    approx_body_changed.insert(norm.clone());
                }
                if !reasons.is_empty() {
                    rev_invalidate_seeds.insert(norm.clone());
                }
                reasons.insert(InvalidationReason::FileContentChanged);
                invalidation_map
                    .entry(norm.clone())
                    .or_default()
                    .extend(reasons);

                let placeholder = existing.resolved.clone();
                next_files.insert(
                    norm,
                    FileIrCacheEntry {
                        parsed: new_parsed,
                        resolved: placeholder,
                    },
                );
            } else {
                added_or_deleted_paths.insert(norm.clone());
                let parser_ref = py_parser.get_or_insert_with(|| {
                    local_parser_inits += 1;
                    crate::python::new_python_parser()
                });
                local_parse_calls += 1;
                let new_parsed = parse_python_file_ir_with_parser(&norm, bytes, parser_ref);
                report.reparsed_files.insert(norm.clone());
                dirty_resolve.insert(norm.clone());
                changed_module_keys.extend(module_keys_for_file(&norm));
                invalidation_map
                    .entry(norm.clone())
                    .or_default()
                    .insert(InvalidationReason::FileAdded);

                let placeholder = ResolvedFileIr {
                    summary: FileIrSummary {
                        rel_path: new_parsed.rel_path.clone(),
                        module_name: new_parsed.module_name.clone(),
                        content_blake3: new_parsed.content_blake3.clone(),
                        body_fp: new_parsed.body_fp.clone(),
                        resolution_fp: new_parsed.resolution_fp.clone(),
                        resolution_completeness: new_parsed.resolution_completeness,
                        has_wildcard_import: new_parsed.has_wildcard_import,
                        parse_error_count: new_parsed.extraction.parse_error_count,
                        capability: new_parsed.extraction.capability.clone(),
                    },
                    nodes: Vec::new(),
                    edges: BTreeSet::new(),
                    unresolved_references: BTreeSet::new(),
                    forward_file_deps: BTreeSet::new(),
                    unresolved_module_deps: BTreeSet::new(),
                    probed_targets: BTreeSet::new(),
                };
                next_files.insert(
                    norm,
                    FileIrCacheEntry {
                        parsed: new_parsed,
                        resolved: placeholder,
                    },
                );
            }
        }

        let mod_index = ModuleIndex::from_files(&next_files);

        // Diff old vs new ModuleIndex to catch precedence shifts (.py/.pyi, root/src, pkg/sub vs __init__)
        let all_mod_keys: BTreeSet<String> = old_mod_index
            .by_module
            .keys()
            .chain(mod_index.by_module.keys())
            .cloned()
            .collect();
        let mut precedence_seed_files: BTreeSet<String> = BTreeSet::new();
        for m in all_mod_keys {
            let old_f = old_mod_index.by_module.get(&m);
            let new_f = mod_index.by_module.get(&m);
            if old_f != new_f {
                changed_module_keys.insert(m.clone());
                if let Some(of) = old_f {
                    precedence_seed_files.insert(of.clone());
                }
                if let Some((parent, _)) = m.rsplit_once('.') {
                    changed_module_keys.insert(parent.to_string());
                    if let Some(opf) = old_mod_index.by_module.get(parent) {
                        precedence_seed_files.insert(opf.clone());
                    }
                    if let Some(npf) = mod_index.by_module.get(parent) {
                        precedence_seed_files.insert(npf.clone());
                    }
                }
            }
        }

        // Wake up files waiting on newly added or changed modules (and expand their transitive dependents!)
        for waiter in old_deps.waiters_for_modules(&changed_module_keys) {
            if next_files.contains_key(&waiter) {
                dirty_resolve.insert(waiter.clone());
                rev_invalidate_seeds.insert(waiter.clone());
                invalidation_map
                    .entry(waiter)
                    .or_default()
                    .insert(InvalidationReason::MissingModuleAppeared);
            }
        }

        // Wake up files whose probed_targets intersect added/deleted paths
        if !added_or_deleted_paths.is_empty() {
            for (rel, entry) in &self.files {
                if next_files.contains_key(rel)
                    && entry
                        .resolved
                        .probed_targets
                        .iter()
                        .any(|pt| added_or_deleted_paths.contains(&pt.probed_rel_path))
                {
                    dirty_resolve.insert(rel.clone());
                    rev_invalidate_seeds.insert(rel.clone());
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ProbedCandidateChanged);
                }
            }
        }

        // Precedence-changed seed files & their transitive dependents
        for pseed in &precedence_seed_files {
            if next_files.contains_key(pseed) {
                dirty_resolve.insert(pseed.clone());
                invalidation_map
                    .entry(pseed.clone())
                    .or_default()
                    .insert(InvalidationReason::ModuleResolutionPrecedenceChanged);
            }
            for dep in old_deps.transitive_dependents(pseed) {
                if next_files.contains_key(&dep) {
                    dirty_resolve.insert(dep.clone());
                    let reasons = invalidation_map.entry(dep).or_default();
                    reasons.insert(InvalidationReason::ModuleResolutionPrecedenceChanged);
                    reasons.insert(InvalidationReason::TransitiveReverseDependent);
                }
            }
        }

        // Transitive reverse-dependency invalidation
        for seed in &rev_invalidate_seeds {
            for dep in old_deps.transitive_dependents(seed) {
                if next_files.contains_key(&dep) {
                    dirty_resolve.insert(dep.clone());
                    invalidation_map
                        .entry(dep)
                        .or_default()
                        .insert(InvalidationReason::TransitiveReverseDependent);
                }
            }
        }

        // Fixed-point resolution loop over old_deps U new_deps
        let max_iters = next_files.len().min(64) + 1;
        let mut resolved_once: BTreeSet<String> = BTreeSet::new();
        let mut iters = 0usize;
        let mut force_partition_resolve = false;
        loop {
            let to_resolve: Vec<String> = dirty_resolve
                .iter()
                .filter(|f| !resolved_once.contains(*f) && next_files.contains_key(*f))
                .cloned()
                .collect();
            if to_resolve.is_empty() {
                break;
            }
            iters += 1;
            if iters > max_iters {
                force_partition_resolve = true;
                report.conservative_fallback_triggered = true;
                break;
            }

            let snapshot = next_files.clone();
            let mut iter_new_deps = ReverseDependencyIndex::default();
            for path in &to_resolve {
                if let Some(entry) = next_files.get_mut(path) {
                    entry.resolved = resolve_file(&entry.parsed, &snapshot, &mod_index);
                    if !entry.resolved.forward_file_deps.is_empty() {
                        iter_new_deps
                            .forward_deps
                            .insert(path.clone(), entry.resolved.forward_file_deps.clone());
                    }
                    report.reresolved_files.insert(path.clone());
                }
                resolved_once.insert(path.clone());
            }

            let union_deps = union_dependency_index(&old_deps, &iter_new_deps);
            for path in &to_resolve {
                if rev_invalidate_seeds.contains(path) || approx_body_changed.contains(path) {
                    for dep in union_deps.transitive_dependents(path) {
                        if next_files.contains_key(&dep) && dirty_resolve.insert(dep.clone()) {
                            invalidation_map
                                .entry(dep)
                                .or_default()
                                .insert(InvalidationReason::TransitiveReverseDependent);
                        }
                    }
                }
            }
        }

        if force_partition_resolve {
            report.partition_resolve_fallbacks = 1;
            let snapshot = next_files.clone();
            for (path, entry) in &mut next_files {
                entry.resolved = resolve_file(&entry.parsed, &snapshot, &mod_index);
                report.reresolved_files.insert(path.clone());
                invalidation_map
                    .entry(path.clone())
                    .or_default()
                    .insert(InvalidationReason::ClosureUnprovenFallback);
            }
        }

        for path in next_files.keys() {
            if !report.reresolved_files.contains(path) {
                report.unchanged_reused_files.insert(path.clone());
            }
        }

        report.invalidations = invalidation_map
            .into_iter()
            .map(|(file, reasons)| FileInvalidationRecord { file, reasons })
            .collect();

        report.parsed_file_count = report.reparsed_files.len() as u64;
        report.resolved_file_count = report.reresolved_files.len() as u64;
        report.fully_reused_file_count = report.unchanged_reused_files.len() as u64;
        report.parse_reused_file_count = next_files
            .len()
            .saturating_sub(report.reparsed_files.len()) as u64;
        report.parser_init_count = local_parser_inits;
        report.parse_call_count = local_parse_calls;

        let next_graph = assemble_graph_ir(&next_files);
        let surviving_files: BTreeSet<String> = next_files.keys().cloned().collect();
        ir_verify_p1_ir_01(
            &old_deps,
            &next_graph.dependencies,
            &approx_body_changed,
            &surviving_files,
            &report,
        )?;
        next_graph.validate_invariants()?;
        post_check(&next_graph, &report)?;

        // Strongly atomic commit only after all invariants and post-checks succeed.
        self.files = next_files;
        self.graph = next_graph;

        Ok(report)
    }

    pub fn sync_dir(&mut self, root: &Path) -> Result<IncrementalUpdateReport, IrInvariantError> {
        let current = collect_python_sources(root);
        let mut deleted = BTreeSet::new();
        for existing in self.files.keys() {
            if !current.contains_key(existing) {
                deleted.insert(existing.clone());
            }
        }
        self.apply_changes(&current, &deleted)
    }

    pub fn try_sync_dir(&mut self, root: &Path) -> Result<IncrementalUpdateReport, PythonDirBuildError> {
        let snap = crate::scanner::scan_python_worktree(root)?;
        let mut deleted = BTreeSet::new();
        for existing in self.files.keys() {
            if !snap.sources.contains_key(existing) {
                deleted.insert(existing.clone());
            }
        }
        Ok(self.apply_changes(&snap.sources, &deleted)?)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PythonDirBuildError {
    #[error(transparent)]
    Scan(#[from] crate::scanner::SnapshotScanError),
    #[error(transparent)]
    Invariant(#[from] IrInvariantError),
}

pub fn collect_python_sources(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    collect_recursive(root, root, &mut out);
    out
}

fn collect_recursive(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if p.is_dir() {
            if matches!(
                name,
                ".git" | "target" | "__pycache__" | ".venv" | "venv" | "node_modules" | ".mypy_cache"
            ) {
                continue;
            }
            collect_recursive(root, &p, out);
        } else if p.is_file() && (name.ends_with(".py") || name.ends_with(".pyi")) {
            if let Ok(rel) = p.strip_prefix(root) {
                let rel_s = normalize_rel_path(&rel.to_string_lossy());
                if let Ok(bytes) = fs::read(&p) {
                    out.insert(rel_s, bytes);
                }
            }
        }
    }
}

mod cache_codec {
    use super::*;
    use crate::ir_cache::{
        completeness_str, ExportedPartitionFile, FileCapabilityDto,
        FileIrSummaryDto, FingerprintDto, HydratedPartitionFile, IrCacheError, IrEdgeDto,
        IrNodeDto, ProbedTargetDto, SymbolKeyDto, UnresolvedReferenceDto,
    };
    #[cfg(any(test, feature = "compact-test-support"))]
    use crate::ir_cache::decode_rkyv;
    use crate::python::{
        IdentityStability, LocalBinding, PythonImport, PythonParam, PythonParamKind, PythonScope,
        ResolutionMetadataCompleteness, ScopeKind,
    };

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum RawNameExprDto {
        Simple(String),
        Attribute {
            receiver_chain: Vec<String>,
            attr: String,
        },
        Dynamic(String),
    }

    impl From<&RawNameExpr> for RawNameExprDto {
        fn from(v: &RawNameExpr) -> Self {
            match v {
                RawNameExpr::Simple(s) => Self::Simple(s.clone()),
                RawNameExpr::Attribute {
                    receiver_chain,
                    attr,
                } => Self::Attribute {
                    receiver_chain: receiver_chain.clone(),
                    attr: attr.clone(),
                },
                RawNameExpr::Dynamic(s) => Self::Dynamic(s.clone()),
            }
        }
    }

    impl From<RawNameExprDto> for RawNameExpr {
        fn from(d: RawNameExprDto) -> Self {
            match d {
                RawNameExprDto::Simple(s) => Self::Simple(s),
                RawNameExprDto::Attribute {
                    receiver_chain,
                    attr,
                } => Self::Attribute {
                    receiver_chain,
                    attr,
                },
                RawNameExprDto::Dynamic(s) => Self::Dynamic(s),
            }
        }
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum RawCalleeExprDto {
        Simple(String),
        Attribute {
            receiver_chain: Vec<String>,
            attr: String,
        },
        SuperAttribute {
            attr: String,
        },
        Dynamic(String),
    }

    impl From<&RawCalleeExpr> for RawCalleeExprDto {
        fn from(v: &RawCalleeExpr) -> Self {
            match v {
                RawCalleeExpr::Simple(s) => Self::Simple(s.clone()),
                RawCalleeExpr::Attribute {
                    receiver_chain,
                    attr,
                } => Self::Attribute {
                    receiver_chain: receiver_chain.clone(),
                    attr: attr.clone(),
                },
                RawCalleeExpr::SuperAttribute { attr } => {
                    Self::SuperAttribute { attr: attr.clone() }
                }
                RawCalleeExpr::Dynamic(s) => Self::Dynamic(s.clone()),
            }
        }
    }

    impl From<RawCalleeExprDto> for RawCalleeExpr {
        fn from(d: RawCalleeExprDto) -> Self {
            match d {
                RawCalleeExprDto::Simple(s) => Self::Simple(s),
                RawCalleeExprDto::Attribute {
                    receiver_chain,
                    attr,
                } => Self::Attribute {
                    receiver_chain,
                    attr,
                },
                RawCalleeExprDto::SuperAttribute { attr } => Self::SuperAttribute { attr },
                RawCalleeExprDto::Dynamic(s) => Self::Dynamic(s),
            }
        }
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RawCallSiteDto {
        enclosing_symbol: String,
        scope_id: u64,
        callee: RawCalleeExprDto,
        raw_text: String,
        line: u32,
        byte_offset: u64,
        has_parse_error: bool,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum RawRefKindDto {
        Decorator,
        TypeAnnotation,
        ValueAlias,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RawReferenceSiteDto {
        enclosing_symbol: String,
        scope_id: u64,
        target: RawNameExprDto,
        raw_text: String,
        line: u32,
        byte_offset: u64,
        kind: RawRefKindDto,
        alias_lhs_name: Option<String>,
        has_parse_error: bool,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RawBaseSiteDto {
        class_key: String,
        enclosing_scope_id: u64,
        raw_base: String,
        base_expr: RawNameExprDto,
        generic_arg_exprs: Vec<RawNameExprDto>,
        line: u32,
        byte_offset: u64,
        has_parse_error: bool,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum RawReturnExprDto {
        Call(RawCalleeExprDto),
        Name(String),
        NoneLiteral,
        Other,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RawAliasDefDto {
        target: RawNameExprDto,
        byte_offset: u64,
        is_conditional: bool,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct SelfAttrBindingDto {
        attr_name: String,
        scope_id: u64,
        byte_offset: u64,
        type_hint: Option<RawNameExprDto>,
        inferred_call: Option<RawCalleeExprDto>,
        inferred_name: Option<String>,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct RawScopedImportDto {
        scope_id: u64,
        enclosing_symbol: String,
        byte_offset: u64,
        line: u32,
        is_conditional: bool,
        module: Option<String>,
        names: Vec<(String, Option<String>)>,
        relative_level: u64,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum ParseStatusDto {
        Ok,
        PartialError,
        Failed,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum ScopeKindDto {
        Module,
        Class,
        Function,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum BindingKindDto {
        Parameter,
        LocalVar,
        AnnotatedVar,
        Import,
        Function,
        Class,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum PythonParamKindDto {
        PositionalOnly,
        PositionalOrKeyword,
        VarPositional,
        KeywordOnly,
        VarKeyword,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct PythonParamDto {
        name: String,
        kind: PythonParamKindDto,
        annotation: Option<String>,
        has_default: bool,
        annotation_canonical_hash: Option<String>,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum ResolutionMetadataCompletenessDto {
        ConservativeApproximate,
        Complete,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum IdentityStabilityDto {
        DurableCanonical,
        SnapshotOrdinalOnly,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct LocalBindingDto {
        name: String,
        kind: BindingKindDto,
        type_hint: Option<String>,
        inferred_call: Option<String>,
        defined_line: u32,
        defined_byte: u64,
        is_conditional: bool,
        is_overload: bool,
        symbol_key: Option<String>,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct PythonScopeDto {
        id: u64,
        parent: Option<u64>,
        kind: ScopeKindDto,
        name: String,
        start_line: u32,
        end_line: u32,
        start_byte: u64,
        end_byte: u64,
        bindings: Vec<LocalBindingDto>,
        global_names: Vec<String>,
        nonlocal_names: Vec<String>,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct PythonImportDto {
        module: Option<String>,
        names: Vec<(String, Option<String>)>,
        relative_level: u64,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct PythonSymbolDto {
        key: SymbolKeyDto,
        qualified_name: String,
        name: String,
        kind: String,
        container: Option<String>,
        is_async: bool,
        decorators: Vec<String>,
        parameters: Vec<String>,
        param_specs: Vec<PythonParamDto>,
        return_annotation: Option<String>,
        base_classes: Vec<String>,
        docstring: Option<String>,
        start_line: u32,
        def_line: u32,
        end_line: u32,
        start_byte: u64,
        end_byte: u64,
        has_parse_error: bool,
        fingerprint: Option<FingerprintDto>,
        resolution_fp: String,
        resolution_metadata: ResolutionMetadataCompletenessDto,
        identity_stability: IdentityStabilityDto,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct PythonFileExtractionDto {
        rel_path: String,
        parse_status: ParseStatusDto,
        symbols: Vec<PythonSymbolDto>,
        imports: Vec<PythonImportDto>,
        scopes: Vec<PythonScopeDto>,
        capability: FileCapabilityDto,
        parse_error_count: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ParsedPythonFileDto {
        rel_path: String,
        module_name: String,
        content_blake3: String,
        body_fp: String,
        resolution_fp: String,
        resolution_completeness: crate::ir_cache::IrResolutionCompletenessDto,
        extraction: PythonFileExtractionDto,
        scoped_imports: Vec<RawScopedImportDto>,
        call_sites: Vec<RawCallSiteDto>,
        ref_sites: Vec<RawReferenceSiteDto>,
        base_sites: Vec<RawBaseSiteDto>,
        return_exprs: BTreeMap<String, Vec<RawReturnExprDto>>,
        self_attr_bindings: BTreeMap<String, Vec<SelfAttrBindingDto>>,
        module_aliases: BTreeMap<String, Vec<RawAliasDefDto>>,
        static_all_exports: Option<Vec<String>>,
        has_wildcard_import: bool,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ResolvedPythonFileDto {
        summary: FileIrSummaryDto,
        nodes: Vec<IrNodeDto>,
        edges: Vec<IrEdgeDto>,
        unresolved_references: Vec<UnresolvedReferenceDto>,
        forward_file_deps: Vec<String>,
        unresolved_module_deps: Vec<String>,
        probed_targets: Vec<ProbedTargetDto>,
    }

    crate::ir_cache::decode_heap_inline!(
        RawRefKindDto, ParseStatusDto, ScopeKindDto, BindingKindDto, PythonParamKindDto,
        ResolutionMetadataCompletenessDto, IdentityStabilityDto,
    );
    crate::ir_cache::decode_heap_struct! {
        RawCallSiteDto => ArchivedRawCallSiteDto { enclosing_symbol, scope_id, callee, raw_text, line, byte_offset, has_parse_error };
        RawReferenceSiteDto => ArchivedRawReferenceSiteDto {
            enclosing_symbol, scope_id, target, raw_text, line, byte_offset, kind, alias_lhs_name, has_parse_error,
        };
        RawBaseSiteDto => ArchivedRawBaseSiteDto {
            class_key, enclosing_scope_id, raw_base, base_expr, generic_arg_exprs, line, byte_offset, has_parse_error,
        };
        RawAliasDefDto => ArchivedRawAliasDefDto { target, byte_offset, is_conditional };
        SelfAttrBindingDto => ArchivedSelfAttrBindingDto { attr_name, scope_id, byte_offset, type_hint, inferred_call, inferred_name };
        RawScopedImportDto => ArchivedRawScopedImportDto {
            scope_id, enclosing_symbol, byte_offset, line, is_conditional, module, names, relative_level,
        };
        PythonParamDto => ArchivedPythonParamDto { name, kind, annotation, has_default, annotation_canonical_hash };
        LocalBindingDto => ArchivedLocalBindingDto {
            name, kind, type_hint, inferred_call, defined_line, defined_byte, is_conditional, is_overload, symbol_key,
        };
        PythonScopeDto => ArchivedPythonScopeDto {
            id, parent, kind, name, start_line, end_line, start_byte, end_byte, bindings, global_names, nonlocal_names,
        };
        PythonImportDto => ArchivedPythonImportDto { module, names, relative_level, line };
        PythonSymbolDto => ArchivedPythonSymbolDto {
            key, qualified_name, name, kind, container, is_async, decorators, parameters, param_specs,
            return_annotation, base_classes, docstring, start_line, def_line, end_line, start_byte, end_byte,
            has_parse_error, fingerprint, resolution_fp, resolution_metadata, identity_stability,
        };
        PythonFileExtractionDto => ArchivedPythonFileExtractionDto {
            rel_path, parse_status, symbols, imports, scopes, capability, parse_error_count,
        };
        ParsedPythonFileDto => ArchivedParsedPythonFileDto {
            rel_path, module_name, content_blake3, body_fp, resolution_fp, resolution_completeness, extraction,
            scoped_imports, call_sites, ref_sites, base_sites, return_exprs, self_attr_bindings, module_aliases,
            static_all_exports, has_wildcard_import,
        };
        ResolvedPythonFileDto => ArchivedResolvedPythonFileDto {
            summary, nodes, edges, unresolved_references, forward_file_deps, unresolved_module_deps, probed_targets,
        };
    }
    crate::ir_cache::decode_heap_enum! {
        RawNameExprDto => ArchivedRawNameExprDto {
            Simple(name: String), Attribute { receiver_chain: Vec<String>, attr: String }, Dynamic(raw: String),
        }
    }
    crate::ir_cache::decode_heap_enum! {
        RawCalleeExprDto => ArchivedRawCalleeExprDto {
            Simple(name: String), Attribute { receiver_chain: Vec<String>, attr: String },
            SuperAttribute { attr: String }, Dynamic(raw: String),
        }
    }
    crate::ir_cache::decode_heap_enum! {
        RawReturnExprDto => ArchivedRawReturnExprDto { Call(callee: RawCalleeExprDto), Name(name: String), NoneLiteral, Other }
    }

    /// Owned bytes `parsed_from_dto` allocates beyond the consumed DTO: every
    /// converted vector (symbols, parameters, imports, scopes, bindings,
    /// scoped imports, call/reference/base sites, generic arguments) and the
    /// three site-group vectors with their converted rows.
    fn parsed_conversion_bytes(
        archived: &ArchivedParsedPythonFileDto, acc: &mut crate::ir_cache::DecodeBytes,
    ) -> Result<(), ResourceBudgetError> {
        parsed_conversion_bytes_for(archived, acc, false)
    }

    /// `provider`: the provider summary omits imports, call and reference
    /// sites and self-attribute bindings, which convert as empty vectors.
    fn parsed_conversion_bytes_for(
        archived: &ArchivedParsedPythonFileDto, acc: &mut crate::ir_cache::DecodeBytes, provider: bool,
    ) -> Result<(), ResourceBudgetError> {
        let full = |len: usize| if provider { 0 } else { len };
        let ext = &archived.extraction;
        acc.rows::<PythonSymbol>(ext.symbols.len())?;
        ext.symbols.iter().try_for_each(|symbol| acc.rows::<PythonParam>(symbol.param_specs.len()))?;
        acc.rows::<PythonImport>(full(ext.imports.len()))?;
        acc.rows::<PythonScope>(ext.scopes.len())?;
        ext.scopes.iter().try_for_each(|scope| acc.rows::<LocalBinding>(scope.bindings.len()))?;
        acc.rows::<RawScopedImport>(archived.scoped_imports.len())?;
        acc.rows::<RawCallSite>(full(archived.call_sites.len()))?;
        acc.rows::<RawReferenceSite>(full(archived.ref_sites.len()))?;
        acc.rows::<RawBaseSite>(archived.base_sites.len())?;
        archived.base_sites.iter().try_for_each(|base| acc.rows::<RawNameExpr>(base.generic_arg_exprs.len()))?;
        acc.rows::<(String, Vec<RawReturnExpr>)>(archived.return_exprs.len())?;
        acc.rows::<(String, Vec<SelfAttrBinding>)>(full(archived.self_attr_bindings.len()))?;
        acc.rows::<(String, Vec<RawAliasDef>)>(archived.module_aliases.len())?;
        let mut groups = Ok(());
        archived.return_exprs.visit(|_, rows| {
            groups = acc.rows::<RawReturnExpr>(rows.len());
            if groups.is_ok() { std::ops::ControlFlow::Continue(()) } else { std::ops::ControlFlow::Break(()) }
        });
        groups?;
        let mut groups = Ok(());
        archived.self_attr_bindings.visit(|_, rows| {
            groups = acc.rows::<SelfAttrBinding>(full(rows.len()));
            if groups.is_ok() { std::ops::ControlFlow::Continue(()) } else { std::ops::ControlFlow::Break(()) }
        });
        groups?;
        let mut groups = Ok(());
        archived.module_aliases.visit(|_, rows| {
            groups = acc.rows::<RawAliasDef>(rows.len());
            if groups.is_ok() { std::ops::ControlFlow::Continue(()) } else { std::ops::ControlFlow::Break(()) }
        });
        groups
    }

    /// Decodes a stored (`source == false`) or freshly encoded (`source ==
    /// true`) parsed payload under an exact archive-derived reservation.
    fn decode_parsed_admitted(
        bytes: &[u8], max_blob: usize, max_total: usize, acc: &mut usize, gov: &mut ResourceGovernor, source: bool,
    ) -> Result<(ParsedPythonFileIr, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        crate::ir_cache::decode_rkyv_admitted::<ParsedPythonFileDto, _, _>(
            bytes, max_blob, max_total, acc, gov, "python-cache-parsed", source, parsed_conversion_bytes, parsed_from_dto,
        )
    }

    type Budget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
    type BudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;

    fn name_expr_dto(b: &mut Budget<'_>, v: &RawNameExpr) -> BudgetResult<RawNameExprDto> {
        Ok(match v {
            RawNameExpr::Simple(s) => RawNameExprDto::Simple(b.string(s)?),
            RawNameExpr::Attribute { receiver_chain, attr } => RawNameExprDto::Attribute {
                receiver_chain: b.strings(receiver_chain)?,
                attr: b.string(attr)?,
            },
            RawNameExpr::Dynamic(s) => RawNameExprDto::Dynamic(b.string(s)?),
        })
    }

    fn callee_expr_dto(b: &mut Budget<'_>, v: &RawCalleeExpr) -> BudgetResult<RawCalleeExprDto> {
        Ok(match v {
            RawCalleeExpr::Simple(s) => RawCalleeExprDto::Simple(b.string(s)?),
            RawCalleeExpr::Attribute { receiver_chain, attr } => RawCalleeExprDto::Attribute {
                receiver_chain: b.strings(receiver_chain)?,
                attr: b.string(attr)?,
            },
            RawCalleeExpr::SuperAttribute { attr } => RawCalleeExprDto::SuperAttribute { attr: b.string(attr)? },
            RawCalleeExpr::Dynamic(s) => RawCalleeExprDto::Dynamic(b.string(s)?),
        })
    }

    fn import_names(b: &mut Budget<'_>, names: &[(String, Option<String>)]) -> BudgetResult<Vec<(String, Option<String>)>> {
        b.vec(names.iter(), |b, (name, alias)| Ok((b.string(name)?, b.opt_string(alias.as_deref())?)))
    }

    /// Builds the parsed DTO with every owned allocation admitted first.
    fn parsed_dto(b: &mut Budget<'_>, p: &ParsedPythonFileIr) -> BudgetResult<ParsedPythonFileDto> {
        Ok(ParsedPythonFileDto {
            rel_path: b.string(&p.rel_path)?,
            module_name: b.string(&p.module_name)?,
            content_blake3: b.string(&p.content_blake3)?,
            body_fp: b.string(&p.body_fp)?,
            resolution_fp: b.string(&p.resolution_fp)?,
            resolution_completeness: p.resolution_completeness.into(),
            extraction: PythonFileExtractionDto {
                rel_path: b.string(&p.extraction.rel_path)?,
                parse_status: match p.extraction.parse_status {
                    ParseStatus::Ok => ParseStatusDto::Ok,
                    ParseStatus::PartialError => ParseStatusDto::PartialError,
                    ParseStatus::Failed => ParseStatusDto::Failed,
                },
                symbols: b.vec(p.extraction.symbols.iter(), |b, s| Ok(PythonSymbolDto {
                    key: b.symbol_key(&s.key)?,
                    qualified_name: b.string(&s.qualified_name)?,
                    name: b.string(&s.name)?,
                    kind: b.string(&s.kind)?,
                    container: b.opt_string(s.container.as_deref())?,
                    is_async: s.is_async,
                    decorators: b.strings(&s.decorators)?,
                    parameters: b.strings(&s.parameters)?,
                    param_specs: b.vec(s.param_specs.iter(), |b, ps| Ok(PythonParamDto {
                        name: b.string(&ps.name)?,
                        kind: match ps.kind {
                            PythonParamKind::PositionalOnly => PythonParamKindDto::PositionalOnly,
                            PythonParamKind::PositionalOrKeyword => PythonParamKindDto::PositionalOrKeyword,
                            PythonParamKind::VarPositional => PythonParamKindDto::VarPositional,
                            PythonParamKind::KeywordOnly => PythonParamKindDto::KeywordOnly,
                            PythonParamKind::VarKeyword => PythonParamKindDto::VarKeyword,
                        },
                        annotation: b.opt_string(ps.annotation.as_deref())?,
                        has_default: ps.has_default,
                        annotation_canonical_hash: b.opt_string(ps.annotation_canonical_hash.as_deref())?,
                    }))?,
                    return_annotation: b.opt_string(s.return_annotation.as_deref())?,
                    base_classes: b.strings(&s.base_classes)?,
                    docstring: b.opt_string(s.docstring.as_deref())?,
                    start_line: s.start_line,
                    def_line: s.def_line,
                    end_line: s.end_line,
                    start_byte: s.start_byte as u64,
                    end_byte: s.end_byte as u64,
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref().map(|fp| b.fingerprint(fp)).transpose()?,
                    resolution_fp: b.string(&s.resolution_fp)?,
                    resolution_metadata: match s.resolution_metadata {
                        ResolutionMetadataCompleteness::ConservativeApproximate => {
                            ResolutionMetadataCompletenessDto::ConservativeApproximate
                        }
                        ResolutionMetadataCompleteness::Complete => ResolutionMetadataCompletenessDto::Complete,
                    },
                    identity_stability: match s.identity_stability {
                        IdentityStability::DurableCanonical => IdentityStabilityDto::DurableCanonical,
                        IdentityStability::SnapshotOrdinalOnly => IdentityStabilityDto::SnapshotOrdinalOnly,
                    },
                }))?,
                imports: b.vec(p.extraction.imports.iter(), |b, i| Ok(PythonImportDto {
                    module: b.opt_string(i.module.as_deref())?,
                    names: import_names(b, &i.names)?,
                    relative_level: i.relative_level as u64,
                    line: i.line,
                }))?,
                scopes: b.vec(p.extraction.scopes.iter(), |b, sc| Ok(PythonScopeDto {
                    id: sc.id as u64,
                    parent: sc.parent.map(|x| x as u64),
                    kind: match sc.kind {
                        ScopeKind::Module => ScopeKindDto::Module,
                        ScopeKind::Class => ScopeKindDto::Class,
                        ScopeKind::Function => ScopeKindDto::Function,
                    },
                    name: b.string(&sc.name)?,
                    start_line: sc.start_line,
                    end_line: sc.end_line,
                    start_byte: sc.start_byte as u64,
                    end_byte: sc.end_byte as u64,
                    bindings: b.vec(sc.bindings.iter(), |b, lb| Ok(LocalBindingDto {
                        name: b.string(&lb.name)?,
                        kind: match lb.kind {
                            BindingKind::Parameter => BindingKindDto::Parameter,
                            BindingKind::LocalVar => BindingKindDto::LocalVar,
                            BindingKind::AnnotatedVar => BindingKindDto::AnnotatedVar,
                            BindingKind::Import => BindingKindDto::Import,
                            BindingKind::Function => BindingKindDto::Function,
                            BindingKind::Class => BindingKindDto::Class,
                        },
                        type_hint: b.opt_string(lb.type_hint.as_deref())?,
                        inferred_call: b.opt_string(lb.inferred_call.as_deref())?,
                        defined_line: lb.defined_line,
                        defined_byte: lb.defined_byte as u64,
                        is_conditional: lb.is_conditional,
                        is_overload: lb.is_overload,
                        symbol_key: b.opt_string(lb.symbol_key.as_deref())?,
                    }))?,
                    global_names: b.strings(&sc.global_names)?,
                    nonlocal_names: b.strings(&sc.nonlocal_names)?,
                }))?,
                capability: b.capability(&p.extraction.capability)?,
                parse_error_count: p.extraction.parse_error_count,
            },
            scoped_imports: b.vec(p.scoped_imports.iter(), |b, si| Ok(RawScopedImportDto {
                scope_id: si.scope_id as u64,
                enclosing_symbol: b.string(&si.enclosing_symbol)?,
                byte_offset: si.byte_offset as u64,
                line: si.line,
                is_conditional: si.is_conditional,
                module: b.opt_string(si.module.as_deref())?,
                names: import_names(b, &si.names)?,
                relative_level: si.relative_level as u64,
            }))?,
            call_sites: b.vec(p.call_sites.iter(), |b, c| Ok(RawCallSiteDto {
                enclosing_symbol: b.string(&c.enclosing_symbol)?,
                scope_id: c.scope_id as u64,
                callee: callee_expr_dto(b, &c.callee)?,
                raw_text: b.string(&c.raw_text)?,
                line: c.line,
                byte_offset: c.byte_offset as u64,
                has_parse_error: c.has_parse_error,
            }))?,
            ref_sites: b.vec(p.ref_sites.iter(), |b, r| Ok(RawReferenceSiteDto {
                enclosing_symbol: b.string(&r.enclosing_symbol)?,
                scope_id: r.scope_id as u64,
                target: name_expr_dto(b, &r.target)?,
                raw_text: b.string(&r.raw_text)?,
                line: r.line,
                byte_offset: r.byte_offset as u64,
                kind: match r.kind {
                    RawRefKind::Decorator => RawRefKindDto::Decorator,
                    RawRefKind::TypeAnnotation => RawRefKindDto::TypeAnnotation,
                    RawRefKind::ValueAlias => RawRefKindDto::ValueAlias,
                },
                alias_lhs_name: b.opt_string(r.alias_lhs_name.as_deref())?,
                has_parse_error: r.has_parse_error,
            }))?,
            base_sites: b.vec(p.base_sites.iter(), |b, bs| Ok(RawBaseSiteDto {
                class_key: b.string(&bs.class_key)?,
                enclosing_scope_id: bs.enclosing_scope_id as u64,
                raw_base: b.string(&bs.raw_base)?,
                base_expr: name_expr_dto(b, &bs.base_expr)?,
                generic_arg_exprs: b.vec(bs.generic_arg_exprs.iter(), name_expr_dto)?,
                line: bs.line,
                byte_offset: bs.byte_offset as u64,
                has_parse_error: bs.has_parse_error,
            }))?,
            return_exprs: b.tree_map(p.return_exprs.iter(), |b, (k, vs)| Ok((
                b.string(k)?,
                b.vec(vs.iter(), |b, re| Ok(match re {
                    RawReturnExpr::Call(c) => RawReturnExprDto::Call(callee_expr_dto(b, c)?),
                    RawReturnExpr::Name(n) => RawReturnExprDto::Name(b.string(n)?),
                    RawReturnExpr::NoneLiteral => RawReturnExprDto::NoneLiteral,
                    RawReturnExpr::Other => RawReturnExprDto::Other,
                }))?,
            )))?,
            self_attr_bindings: b.tree_map(p.self_attr_bindings.iter(), |b, (k, vs)| Ok((
                b.string(k)?,
                b.vec(vs.iter(), |b, sa| Ok(SelfAttrBindingDto {
                    attr_name: b.string(&sa.attr_name)?,
                    scope_id: sa.scope_id as u64,
                    byte_offset: sa.byte_offset as u64,
                    type_hint: sa.type_hint.as_ref().map(|t| name_expr_dto(b, t)).transpose()?,
                    inferred_call: sa.inferred_call.as_ref().map(|c| callee_expr_dto(b, c)).transpose()?,
                    inferred_name: b.opt_string(sa.inferred_name.as_deref())?,
                }))?,
            )))?,
            module_aliases: b.tree_map(p.module_aliases.iter(), |b, (k, vs)| Ok((
                b.string(k)?,
                b.vec(vs.iter(), |b, a| Ok(RawAliasDefDto {
                    target: name_expr_dto(b, &a.target)?,
                    byte_offset: a.byte_offset as u64,
                    is_conditional: a.is_conditional,
                }))?,
            )))?,
            static_all_exports: p.static_all_exports.as_ref().map(|names| b.strings(names)).transpose()?,
            has_wildcard_import: p.has_wildcard_import,
        })
    }

    /// Governed parsed payload: DTO allocations are admitted as they are made,
    /// the payload is written by the budgeted rkyv writer, and the DTO's
    /// admission is released only after the DTO is dropped.
    pub(super) fn encode_parsed_admitted(
        p: &ParsedPythonFileIr,
        gov: &mut ResourceGovernor,
    ) -> BudgetResult<(Vec<u8>, crate::resource::AdmissionGuard)> {
        let mut b = Budget::new(gov, "python-cache-parsed-dto")?;
        let dto = parsed_dto(&mut b, p)?;
        let encoded = b.encode(&dto, &[]);
        drop(dto);
        drop(b);
        encoded
    }

    fn resolved_dto<'a, E, U, D: PythonDependencyRows>(
        b: &mut Budget<'_>,
        parsed: &ParsedPythonFileIr,
        r: &ResolvedFileIr<E, U, D>,
        edges: impl ExactSizeIterator<Item = &'a PartitionEdge>,
        unresolved: impl ExactSizeIterator<Item = &'a UnresolvedReference>,
    ) -> BudgetResult<ResolvedPythonFileDto> {
        let node_count = parsed.extraction.symbols.len() + 1;
        let node_sources = std::iter::once(None).chain(parsed.extraction.symbols.iter().map(Some));
        let nodes = b.vec_counted(node_count, node_sources, |b, symbol| {
            let key = match symbol {
                Some(symbol) => b.concat(&symbol.key.canonical_parts())?,
                None => b.concat(&[&parsed.rel_path, "::<module>#module"])?,
            };
            let fingerprint = symbol
                .and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|fingerprint| b.fingerprint_storage(fingerprint))
                .transpose()?;
            let node = b.node_fields(&parsed.rel_path, python_node_fields(parsed, &key, symbol, fingerprint.as_deref()))?;
            let temporaries = key.len() + fingerprint.as_ref().map_or(0, String::len);
            drop(key);
            drop(fingerprint);
            b.release(temporaries);
            Ok(node)
        })?;
        let deps = r.forward_file_deps.iter_keys().count();
        let waiters = r.unresolved_module_deps.iter_keys().count();
        Ok(ResolvedPythonFileDto {
            summary: b.summary(&r.summary)?,
            nodes,
            edges: b.vec(edges, |b, e| b.edge(e))?,
            unresolved_references: b.vec(unresolved, |b, u| b.unresolved(u))?,
            forward_file_deps: b.vec_counted(deps, r.forward_file_deps.iter_keys(), |b, d| b.string(d))?,
            unresolved_module_deps: b.vec_counted(waiters, r.unresolved_module_deps.iter_keys(), |b, d| b.string(d))?,
            probed_targets: b.vec(r.probed_targets.iter(), |b, t| b.probed_target(t))?,
        })
    }

    /// Governed cold/warm cache row: metadata, parsed payload and resolved
    /// payload are each admitted before allocation and returned with guards.
    pub(super) fn encode_cache_row_admitted<'a, E, U, D: PythonDependencyRows>(
        parsed: &ParsedPythonFileIr,
        resolved: &ResolvedFileIr<E, U, D>,
        edges: impl ExactSizeIterator<Item = &'a PartitionEdge>,
        unresolved: impl ExactSizeIterator<Item = &'a UnresolvedReference>,
        gov: &mut ResourceGovernor,
    ) -> BudgetResult<crate::ir_cache::AdmittedCacheRow> {
        let mut meta = Budget::new(gov, "python-cache-row-meta")?;
        let rel_path = meta.string(&parsed.rel_path)?;
        let content_blake3 = meta.string(&parsed.content_blake3)?;
        let body_fp = meta.string(&parsed.body_fp)?;
        let file_resolution_fp = meta.string(&parsed.resolution_fp)?;
        let resolution_fp = meta.string(&resolved.summary.resolution_fp)?;
        let parse_status = meta.string(parsed.extraction.parse_status.as_str())?;
        let forward_file_deps = meta.tree_set(resolved.forward_file_deps.iter_keys().map(String::as_str))?;
        let unresolved_waiter_keys = meta.tree_set(resolved.unresolved_module_deps.iter_keys().map(String::as_str))?;
        let meta_guard = meta.into_guard();
        let (parsed_payload, parsed_guard) = encode_parsed_admitted(parsed, gov)?;
        let mut b = Budget::new(gov, "python-cache-resolved-dto")?;
        let dto = resolved_dto(&mut b, parsed, resolved, edges, unresolved)?;
        let encoded = b.encode(&dto, &[]);
        drop(dto);
        drop(b);
        let (resolved_payload, resolved_guard) = encoded?;
        crate::ir_cache::AdmittedCacheRow::new(
            ExportedPartitionFile {
                rel_path,
                partition: "python",
                content_blake3,
                body_fp,
                file_resolution_fp,
                resolution_fp,
                resolution_completeness: completeness_str(resolved.summary.resolution_completeness),
                parse_status,
                parse_error_count: parsed.extraction.parse_error_count,
                has_wildcard_import: parsed.has_wildcard_import,
                parsed_payload,
                resolved_payload,
                forward_file_deps,
                dep_group: None,
                unresolved_waiter_keys,
            },
            parsed_guard,
            resolved_guard,
            meta_guard,
        )
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn encode_parsed(p: &ParsedPythonFileIr) -> Result<Vec<u8>, IrCacheError> {
        use crate::ir_cache::encode_rkyv;
        let dto = ParsedPythonFileDto {
            rel_path: p.rel_path.clone(),
            module_name: p.module_name.clone(),
            content_blake3: p.content_blake3.clone(),
            body_fp: p.body_fp.clone(),
            resolution_fp: p.resolution_fp.clone(),
            resolution_completeness: p.resolution_completeness.into(),
            extraction: PythonFileExtractionDto {
                rel_path: p.extraction.rel_path.clone(),
                parse_status: match p.extraction.parse_status {
                    ParseStatus::Ok => ParseStatusDto::Ok,
                    ParseStatus::PartialError => ParseStatusDto::PartialError,
                    ParseStatus::Failed => ParseStatusDto::Failed,
                },
                symbols: p
                    .extraction
                    .symbols
                    .iter()
                    .map(|s| PythonSymbolDto {
                        key: (&s.key).into(),
                        qualified_name: s.qualified_name.clone(),
                        name: s.name.clone(),
                        kind: s.kind.clone(),
                        container: s.container.clone(),
                        is_async: s.is_async,
                        decorators: s.decorators.clone(),
                        parameters: s.parameters.clone(),
                        param_specs: s
                            .param_specs
                            .iter()
                            .map(|ps| PythonParamDto {
                                name: ps.name.clone(),
                                kind: match ps.kind {
                                    PythonParamKind::PositionalOnly => {
                                        PythonParamKindDto::PositionalOnly
                                    }
                                    PythonParamKind::PositionalOrKeyword => {
                                        PythonParamKindDto::PositionalOrKeyword
                                    }
                                    PythonParamKind::VarPositional => {
                                        PythonParamKindDto::VarPositional
                                    }
                                    PythonParamKind::KeywordOnly => PythonParamKindDto::KeywordOnly,
                                    PythonParamKind::VarKeyword => PythonParamKindDto::VarKeyword,
                                },
                                annotation: ps.annotation.clone(),
                                has_default: ps.has_default,
                                annotation_canonical_hash: ps.annotation_canonical_hash.clone(),
                            })
                            .collect(),
                        return_annotation: s.return_annotation.clone(),
                        base_classes: s.base_classes.clone(),
                        docstring: s.docstring.clone(),
                        start_line: s.start_line,
                        def_line: s.def_line,
                        end_line: s.end_line,
                        start_byte: s.start_byte as u64,
                        end_byte: s.end_byte as u64,
                        has_parse_error: s.has_parse_error,
                        fingerprint: s.fingerprint.as_ref().map(Into::into),
                        resolution_fp: s.resolution_fp.clone(),
                        resolution_metadata: match s.resolution_metadata {
                            ResolutionMetadataCompleteness::ConservativeApproximate => {
                                ResolutionMetadataCompletenessDto::ConservativeApproximate
                            }
                            ResolutionMetadataCompleteness::Complete => {
                                ResolutionMetadataCompletenessDto::Complete
                            }
                        },
                        identity_stability: match s.identity_stability {
                            IdentityStability::DurableCanonical => {
                                IdentityStabilityDto::DurableCanonical
                            }
                            IdentityStability::SnapshotOrdinalOnly => {
                                IdentityStabilityDto::SnapshotOrdinalOnly
                            }
                        },
                    })
                    .collect(),
                imports: p
                    .extraction
                    .imports
                    .iter()
                    .map(|i| PythonImportDto {
                        module: i.module.clone(),
                        names: i.names.clone(),
                        relative_level: i.relative_level as u64,
                        line: i.line,
                    })
                    .collect(),
                scopes: p
                    .extraction
                    .scopes
                    .iter()
                    .map(|sc| PythonScopeDto {
                        id: sc.id as u64,
                        parent: sc.parent.map(|x| x as u64),
                        kind: match sc.kind {
                            ScopeKind::Module => ScopeKindDto::Module,
                            ScopeKind::Class => ScopeKindDto::Class,
                            ScopeKind::Function => ScopeKindDto::Function,
                        },
                        name: sc.name.clone(),
                        start_line: sc.start_line,
                        end_line: sc.end_line,
                        start_byte: sc.start_byte as u64,
                        end_byte: sc.end_byte as u64,
                        bindings: sc
                            .bindings
                            .iter()
                            .map(|b| LocalBindingDto {
                                name: b.name.clone(),
                                kind: match b.kind {
                                    BindingKind::Parameter => BindingKindDto::Parameter,
                                    BindingKind::LocalVar => BindingKindDto::LocalVar,
                                    BindingKind::AnnotatedVar => BindingKindDto::AnnotatedVar,
                                    BindingKind::Import => BindingKindDto::Import,
                                    BindingKind::Function => BindingKindDto::Function,
                                    BindingKind::Class => BindingKindDto::Class,
                                },
                                type_hint: b.type_hint.clone(),
                                inferred_call: b.inferred_call.clone(),
                                defined_line: b.defined_line,
                                defined_byte: b.defined_byte as u64,
                                is_conditional: b.is_conditional,
                                is_overload: b.is_overload,
                                symbol_key: b.symbol_key.clone(),
                            })
                            .collect(),
                        global_names: sc.global_names.clone(),
                        nonlocal_names: sc.nonlocal_names.clone(),
                    })
                    .collect(),
                capability: (&p.extraction.capability).into(),
                parse_error_count: p.extraction.parse_error_count,
            },
            scoped_imports: p
                .scoped_imports
                .iter()
                .map(|si| RawScopedImportDto {
                    scope_id: si.scope_id as u64,
                    enclosing_symbol: si.enclosing_symbol.clone(),
                    byte_offset: si.byte_offset as u64,
                    line: si.line,
                    is_conditional: si.is_conditional,
                    module: si.module.clone(),
                    names: si.names.clone(),
                    relative_level: si.relative_level as u64,
                })
                .collect(),
            call_sites: p
                .call_sites
                .iter()
                .map(|c| RawCallSiteDto {
                    enclosing_symbol: c.enclosing_symbol.clone(),
                    scope_id: c.scope_id as u64,
                    callee: (&c.callee).into(),
                    raw_text: c.raw_text.clone(),
                    line: c.line,
                    byte_offset: c.byte_offset as u64,
                    has_parse_error: c.has_parse_error,
                })
                .collect(),
            ref_sites: p
                .ref_sites
                .iter()
                .map(|r| RawReferenceSiteDto {
                    enclosing_symbol: r.enclosing_symbol.clone(),
                    scope_id: r.scope_id as u64,
                    target: (&r.target).into(),
                    raw_text: r.raw_text.clone(),
                    line: r.line,
                    byte_offset: r.byte_offset as u64,
                    kind: match r.kind {
                        RawRefKind::Decorator => RawRefKindDto::Decorator,
                        RawRefKind::TypeAnnotation => RawRefKindDto::TypeAnnotation,
                        RawRefKind::ValueAlias => RawRefKindDto::ValueAlias,
                    },
                    alias_lhs_name: r.alias_lhs_name.clone(),
                    has_parse_error: r.has_parse_error,
                })
                .collect(),
            base_sites: p
                .base_sites
                .iter()
                .map(|b| RawBaseSiteDto {
                    class_key: b.class_key.clone(),
                    enclosing_scope_id: b.enclosing_scope_id as u64,
                    raw_base: b.raw_base.clone(),
                    base_expr: (&b.base_expr).into(),
                    generic_arg_exprs: b.generic_arg_exprs.iter().map(Into::into).collect(),
                    line: b.line,
                    byte_offset: b.byte_offset as u64,
                    has_parse_error: b.has_parse_error,
                })
                .collect(),
            return_exprs: p
                .return_exprs
                .iter()
                .map(|(k, vs)| {
                    (
                        k.clone(),
                        vs.iter()
                            .map(|re| match re {
                                RawReturnExpr::Call(c) => RawReturnExprDto::Call(c.into()),
                                RawReturnExpr::Name(n) => RawReturnExprDto::Name(n.clone()),
                                RawReturnExpr::NoneLiteral => RawReturnExprDto::NoneLiteral,
                                RawReturnExpr::Other => RawReturnExprDto::Other,
                            })
                            .collect(),
                    )
                })
                .collect(),
            self_attr_bindings: p
                .self_attr_bindings
                .iter()
                .map(|(k, vs)| {
                    (
                        k.clone(),
                        vs.iter()
                            .map(|sa| SelfAttrBindingDto {
                                attr_name: sa.attr_name.clone(),
                                scope_id: sa.scope_id as u64,
                                byte_offset: sa.byte_offset as u64,
                                type_hint: sa.type_hint.as_ref().map(Into::into),
                                inferred_call: sa.inferred_call.as_ref().map(Into::into),
                                inferred_name: sa.inferred_name.clone(),
                            })
                            .collect(),
                    )
                })
                .collect(),
            module_aliases: p
                .module_aliases
                .iter()
                .map(|(k, vs)| {
                    (
                        k.clone(),
                        vs.iter()
                            .map(|a| RawAliasDefDto {
                                target: (&a.target).into(),
                                byte_offset: a.byte_offset as u64,
                                is_conditional: a.is_conditional,
                            })
                            .collect(),
                    )
                })
                .collect(),
            static_all_exports: p
                .static_all_exports
                .as_ref()
                .map(|s| s.iter().cloned().collect()),
            has_wildcard_import: p.has_wildcard_import,
        };
        encode_rkyv(&dto)
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn decode_parsed(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ParsedPythonFileIr, IrCacheError> {
        let d: ParsedPythonFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
        parsed_from_dto(d)
    }

    fn parsed_from_dto(d: ParsedPythonFileDto) -> Result<ParsedPythonFileIr, IrCacheError> {
        Ok(ParsedPythonFileIr {
            rel_path: d.rel_path,
            module_name: d.module_name,
            content_blake3: d.content_blake3,
            body_fp: d.body_fp,
            resolution_fp: d.resolution_fp,
            resolution_completeness: d.resolution_completeness.into(),
            extraction: PythonFileExtraction {
                rel_path: d.extraction.rel_path,
                parse_status: match d.extraction.parse_status {
                    ParseStatusDto::Ok => ParseStatus::Ok,
                    ParseStatusDto::PartialError => ParseStatus::PartialError,
                    ParseStatusDto::Failed => ParseStatus::Failed,
                },
                symbols: d
                    .extraction
                    .symbols
                    .into_iter()
                    .map(|s| PythonSymbol {
                        key: s.key.into(),
                        qualified_name: s.qualified_name,
                        name: s.name,
                        kind: s.kind,
                        container: s.container,
                        is_async: s.is_async,
                        decorators: s.decorators,
                        parameters: s.parameters,
                        param_specs: s
                            .param_specs
                            .into_iter()
                            .map(|ps| PythonParam {
                                name: ps.name,
                                kind: match ps.kind {
                                    PythonParamKindDto::PositionalOnly => {
                                        PythonParamKind::PositionalOnly
                                    }
                                    PythonParamKindDto::PositionalOrKeyword => {
                                        PythonParamKind::PositionalOrKeyword
                                    }
                                    PythonParamKindDto::VarPositional => {
                                        PythonParamKind::VarPositional
                                    }
                                    PythonParamKindDto::KeywordOnly => PythonParamKind::KeywordOnly,
                                    PythonParamKindDto::VarKeyword => PythonParamKind::VarKeyword,
                                },
                                annotation: ps.annotation,
                                has_default: ps.has_default,
                                annotation_canonical_hash: ps.annotation_canonical_hash,
                            })
                            .collect(),
                        return_annotation: s.return_annotation,
                        base_classes: s.base_classes,
                        docstring: s.docstring,
                        start_line: s.start_line,
                        def_line: s.def_line,
                        end_line: s.end_line,
                        start_byte: s.start_byte as usize,
                        end_byte: s.end_byte as usize,
                        has_parse_error: s.has_parse_error,
                        fingerprint: s.fingerprint.map(Into::into),
                        resolution_fp: s.resolution_fp,
                        resolution_metadata: match s.resolution_metadata {
                            ResolutionMetadataCompletenessDto::ConservativeApproximate => {
                                ResolutionMetadataCompleteness::ConservativeApproximate
                            }
                            ResolutionMetadataCompletenessDto::Complete => {
                                ResolutionMetadataCompleteness::Complete
                            }
                        },
                        identity_stability: match s.identity_stability {
                            IdentityStabilityDto::DurableCanonical => {
                                IdentityStability::DurableCanonical
                            }
                            IdentityStabilityDto::SnapshotOrdinalOnly => {
                                IdentityStability::SnapshotOrdinalOnly
                            }
                        },
                    })
                    .collect(),
                imports: d
                    .extraction
                    .imports
                    .into_iter()
                    .map(|i| PythonImport {
                        module: i.module,
                        names: i.names,
                        relative_level: i.relative_level as usize,
                        line: i.line,
                    })
                    .collect(),
                scopes: d
                    .extraction
                    .scopes
                    .into_iter()
                    .map(|sc| PythonScope {
                        id: sc.id as usize,
                        parent: sc.parent.map(|x| x as usize),
                        kind: match sc.kind {
                            ScopeKindDto::Module => ScopeKind::Module,
                            ScopeKindDto::Class => ScopeKind::Class,
                            ScopeKindDto::Function => ScopeKind::Function,
                        },
                        name: sc.name,
                        start_line: sc.start_line,
                        end_line: sc.end_line,
                        start_byte: sc.start_byte as usize,
                        end_byte: sc.end_byte as usize,
                        bindings: sc
                            .bindings
                            .into_iter()
                            .map(|b| LocalBinding {
                                name: b.name,
                                kind: match b.kind {
                                    BindingKindDto::Parameter => BindingKind::Parameter,
                                    BindingKindDto::LocalVar => BindingKind::LocalVar,
                                    BindingKindDto::AnnotatedVar => BindingKind::AnnotatedVar,
                                    BindingKindDto::Import => BindingKind::Import,
                                    BindingKindDto::Function => BindingKind::Function,
                                    BindingKindDto::Class => BindingKind::Class,
                                },
                                type_hint: b.type_hint,
                                inferred_call: b.inferred_call,
                                defined_line: b.defined_line,
                                defined_byte: b.defined_byte as usize,
                                is_conditional: b.is_conditional,
                                is_overload: b.is_overload,
                                symbol_key: b.symbol_key,
                            })
                            .collect(),
                        global_names: sc.global_names,
                        nonlocal_names: sc.nonlocal_names,
                    })
                    .collect(),
                capability: d.extraction.capability.into(),
                parse_error_count: d.extraction.parse_error_count,
            },
            scoped_imports: d
                .scoped_imports
                .into_iter()
                .map(|si| RawScopedImport {
                    scope_id: si.scope_id as usize,
                    enclosing_symbol: si.enclosing_symbol,
                    byte_offset: si.byte_offset as usize,
                    line: si.line,
                    is_conditional: si.is_conditional,
                    module: si.module,
                    names: si.names,
                    relative_level: si.relative_level as usize,
                })
                .collect(),
            call_sites: d
                .call_sites
                .into_iter()
                .map(|c| RawCallSite {
                    enclosing_symbol: c.enclosing_symbol,
                    scope_id: c.scope_id as usize,
                    callee: c.callee.into(),
                    raw_text: c.raw_text,
                    line: c.line,
                    byte_offset: c.byte_offset as usize,
                    has_parse_error: c.has_parse_error,
                })
                .collect(),
            ref_sites: d
                .ref_sites
                .into_iter()
                .map(|r| RawReferenceSite {
                    enclosing_symbol: r.enclosing_symbol,
                    scope_id: r.scope_id as usize,
                    target: r.target.into(),
                    raw_text: r.raw_text,
                    line: r.line,
                    byte_offset: r.byte_offset as usize,
                    kind: match r.kind {
                        RawRefKindDto::Decorator => RawRefKind::Decorator,
                        RawRefKindDto::TypeAnnotation => RawRefKind::TypeAnnotation,
                        RawRefKindDto::ValueAlias => RawRefKind::ValueAlias,
                    },
                    alias_lhs_name: r.alias_lhs_name,
                    has_parse_error: r.has_parse_error,
                })
                .collect(),
            base_sites: d
                .base_sites
                .into_iter()
                .map(|b| RawBaseSite {
                    class_key: b.class_key,
                    enclosing_scope_id: b.enclosing_scope_id as usize,
                    raw_base: b.raw_base,
                    base_expr: b.base_expr.into(),
                    generic_arg_exprs: b.generic_arg_exprs.into_iter().map(Into::into).collect(),
                    line: b.line,
                    byte_offset: b.byte_offset as usize,
                    has_parse_error: b.has_parse_error,
                })
                .collect(),
            return_exprs: d
                .return_exprs
                .into_iter()
                .map(|(k, vs)| {
                    (
                        k,
                        vs.into_iter()
                            .map(|re| match re {
                                RawReturnExprDto::Call(c) => RawReturnExpr::Call(c.into()),
                                RawReturnExprDto::Name(n) => RawReturnExpr::Name(n),
                                RawReturnExprDto::NoneLiteral => RawReturnExpr::NoneLiteral,
                                RawReturnExprDto::Other => RawReturnExpr::Other,
                            })
                            .collect(),
                    )
                })
                .collect(),
            self_attr_bindings: d
                .self_attr_bindings
                .into_iter()
                .map(|(k, vs)| {
                    (
                        k,
                        vs.into_iter()
                            .map(|sa| SelfAttrBinding {
                                attr_name: sa.attr_name,
                                scope_id: sa.scope_id as usize,
                                byte_offset: sa.byte_offset as usize,
                                type_hint: sa.type_hint.map(Into::into),
                                inferred_call: sa.inferred_call.map(Into::into),
                                inferred_name: sa.inferred_name,
                            })
                            .collect(),
                    )
                })
                .collect(),
            module_aliases: d
                .module_aliases
                .into_iter()
                .map(|(k, vs)| {
                    (
                        k,
                        vs.into_iter()
                            .map(|a| RawAliasDef {
                                target: a.target.into(),
                                byte_offset: a.byte_offset as usize,
                                is_conditional: a.is_conditional,
                            })
                            .collect(),
                    )
                })
                .collect(),
            static_all_exports: d.static_all_exports.map(|mut names| {
                names.sort_unstable();
                names.dedup();
                names
            }),
            has_wildcard_import: d.has_wildcard_import,
        })
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn encode_resolved<'a, E, U, D: PythonDependencyRows>(
        r: &ResolvedFileIr<E, U, D>,
        nodes: Vec<IrNodeDto>,
        edges: impl Iterator<Item = &'a PartitionEdge>,
        unresolved: impl Iterator<Item = &'a UnresolvedReference>,
    ) -> Result<Vec<u8>, IrCacheError> {
        let dto = ResolvedPythonFileDto {
            summary: (&r.summary).into(),
            nodes,
            edges: edges.map(IrEdgeDto::from_partition_edge).collect(),
            unresolved_references: unresolved.map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter_keys().cloned().collect(),
            unresolved_module_deps: r.unresolved_module_deps.iter_keys().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
        };
        crate::ir_cache::encode_rkyv(&dto)
    }

    #[cfg(test)]
    pub(super) fn encode_cache_row<'a, E, U, D: PythonDependencyRows>(
        parsed: &ParsedPythonFileIr,
        resolved: &ResolvedFileIr<E, U, D>,
        edges: impl Iterator<Item = &'a PartitionEdge>,
        unresolved: impl Iterator<Item = &'a UnresolvedReference>,
    ) -> Result<ExportedPartitionFile, IrCacheError> {
        let nodes = std::iter::once(None)
            .chain(parsed.extraction.symbols.iter().map(Some))
            .map(|symbol| {
                let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                    .unwrap_or_else(|| format!("{}::<module>#module", parsed.rel_path));
                let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                    .map(|fingerprint| fingerprint.as_storage_string());
                IrNodeDto::from_compact_fields(
                    &parsed.rel_path, python_node_fields(parsed, &key, symbol, fingerprint.as_deref()),
                )
            })
            .collect();
        encode_cache_row_with_nodes(parsed, resolved, nodes, edges, unresolved)
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn encode_cache_row_with_nodes<'a, E, U, D: PythonDependencyRows>(
        parsed: &ParsedPythonFileIr,
        resolved: &ResolvedFileIr<E, U, D>,
        nodes: Vec<IrNodeDto>,
        edges: impl Iterator<Item = &'a PartitionEdge>,
        unresolved: impl Iterator<Item = &'a UnresolvedReference>,
    ) -> Result<ExportedPartitionFile, IrCacheError> {
        Ok(ExportedPartitionFile {
            rel_path: parsed.rel_path.clone(),
            partition: "python",
            content_blake3: parsed.content_blake3.clone(),
            body_fp: parsed.body_fp.clone(),
            file_resolution_fp: parsed.resolution_fp.clone(),
            resolution_fp: resolved.summary.resolution_fp.clone(),
            resolution_completeness: completeness_str(resolved.summary.resolution_completeness),
            parse_status: parsed.extraction.parse_status.as_str().to_string(),
            parse_error_count: parsed.extraction.parse_error_count,
            has_wildcard_import: parsed.has_wildcard_import,
            parsed_payload: encode_parsed(parsed)?,
            resolved_payload: encode_resolved(resolved, nodes, edges, unresolved)?,
            forward_file_deps: resolved.forward_file_deps.iter_keys().cloned().collect(),
            dep_group: None,
            unresolved_waiter_keys: resolved.unresolved_module_deps.iter_keys().cloned().collect(),
        })
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn resolved_from_wire(d: ResolvedPythonFileDto) -> ResolvedFileIr {
        ResolvedFileIr {
            summary: d.summary.into(),
            nodes: d.nodes.into_iter().map(Into::into).collect(),
            edges: d.edges.into_iter().map(IrEdgeDto::into_partition_edge).collect(),
            unresolved_references: d.unresolved_references.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_module_deps: d.unresolved_module_deps.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
        }
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    fn decode_verified_resolution(
        row: &HydratedPartitionFile,
        max_blob: usize,
        max_total: usize,
        decoded_acc: &mut usize,
    ) -> Result<ResolvedFileIr, IrCacheError> {
        let mut resolved: ResolvedPythonFileDto = decode_rkyv(
            &row.resolved_payload, max_blob, max_total, decoded_acc,
        )?;
        resolved.forward_file_deps.sort_unstable();
        resolved.forward_file_deps.dedup();
        resolved.unresolved_module_deps.sort_unstable();
        resolved.unresolved_module_deps.dedup();
        let summary = &resolved.summary;
        if summary.rel_path != row.rel_path
            || summary.content_blake3 != row.content_blake3
            || summary.body_fp != row.body_fp
            || summary.resolution_fp != row.resolution_fp
            || completeness_str(summary.resolution_completeness.into()) != row.resolution_completeness
            || !resolved.forward_file_deps.iter().eq(&row.expected_file_deps)
            || !resolved.unresolved_module_deps.iter().eq(&row.expected_waiter_keys)
        {
            return Err(IrCacheError::Integrity(format!(
                "hydrated python metadata mismatch for '{}'", row.rel_path,
            )));
        }
        Ok(resolved_from_wire(resolved))
    }

    fn decode_verified_resolution_wire(
        row: &HydratedPartitionFile,
        limits: priornoesis_storage::IrCacheLimits,
        gov: &mut ResourceGovernor,
        decoded_acc: &mut usize,
    ) -> Result<(ResolvedPythonFileDto, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
        let (mut resolved, scratch) = crate::ir_cache::decode_rkyv_admitted::<ResolvedPythonFileDto, _, _>(
            &resolved_bytes, limits.max_blob_bytes, limits.max_total_hydrated_bytes, decoded_acc, gov,
            "python-cache-resolved", false, |_, _| Ok::<_, ResourceBudgetError>(()), Ok,
        )?;
        drop(resolved_bytes);
        resolved.forward_file_deps.sort_unstable();
        resolved.forward_file_deps.dedup();
        resolved.unresolved_module_deps.sort_unstable();
        resolved.unresolved_module_deps.dedup();
        let summary = &resolved.summary;
        if summary.rel_path != row.rel_path
            || summary.content_blake3 != row.content_blake3
            || summary.body_fp != row.body_fp
            || summary.resolution_fp != row.resolution_fp
            || completeness_str(summary.resolution_completeness.into()) != row.resolution_completeness
            || !resolved.forward_file_deps.iter().eq(&row.expected_file_deps)
            || !resolved.unresolved_module_deps.iter().eq(&row.expected_waiter_keys)
        {
            return Err(IrCacheError::Integrity(format!(
                "hydrated python metadata mismatch for '{}'", row.rel_path,
            )).into());
        }
        Ok((resolved, scratch))
    }

    /// Owned bytes `read_provider_summary` holds at once: the copied header
    /// strings, the deserialized provider fields (symbols, scopes,
    /// capability, scoped imports, base sites, return and alias groups,
    /// static exports) and their conversion by `parsed_from_dto`.
    fn archived_python_provider_summary_bytes(
        a: &ArchivedParsedPythonFileDto,
    ) -> Result<usize, crate::ir_cache::CompactCacheLoadError> {
        let mut acc = crate::ir_cache::DecodeBytes::default();
        for text in [&a.rel_path, &a.module_name, &a.content_blake3, &a.body_fp, &a.resolution_fp, &a.extraction.rel_path] {
            acc.text(text)?;
        }
        let ext = &a.extraction;
        acc.decoded::<Vec<PythonSymbolDto>>(&ext.symbols)?;
        acc.decoded::<Vec<PythonScopeDto>>(&ext.scopes)?;
        acc.decoded::<FileCapabilityDto>(&ext.capability)?;
        acc.decoded::<Vec<RawScopedImportDto>>(&a.scoped_imports)?;
        acc.decoded::<Vec<RawBaseSiteDto>>(&a.base_sites)?;
        acc.decoded::<BTreeMap<String, Vec<RawReturnExprDto>>>(&a.return_exprs)?;
        acc.decoded::<BTreeMap<String, Vec<RawAliasDefDto>>>(&a.module_aliases)?;
        acc.decoded::<Option<Vec<String>>>(&a.static_all_exports)?;
        parsed_conversion_bytes_for(a, &mut acc, true)?;
        Ok(acc.bytes())
    }

    fn with_verified_parsed_archive<T>(
        row: &HydratedPartitionFile,
        gov: &mut ResourceGovernor,
        limits: priornoesis_storage::IrCacheLimits,
        decoded: &mut usize,
        use_archive: impl FnOnce(&ArchivedParsedPythonFileDto, &mut ResourceGovernor) -> Result<T, crate::ir_cache::CompactCacheLoadError>,
    ) -> Result<T, crate::ir_cache::CompactCacheLoadError> {
        let bytes = row.parsed_payload_admitted(limits, gov)?;
        if bytes.len() > limits.max_blob_bytes {
            return Err(IrCacheError::CapExceeded("Python parsed payload exceeds the cache cap".into()).into());
        }
        let total = decoded.checked_add(bytes.len()).filter(|&n| n <= limits.max_total_hydrated_bytes)
            .ok_or_else(|| IrCacheError::CapExceeded("Python cache exceeds the hydrated byte cap".into()))?;
        let result = crate::ir_cache::with_checked_cache_archive_gov::<ParsedPythonFileDto, _>(
            &bytes, gov, "python-cache-archive", |parsed, gov| {
                let status = match parsed.extraction.parse_status {
                    ArchivedParseStatusDto::Ok => ParseStatus::Ok,
                    ArchivedParseStatusDto::PartialError => ParseStatus::PartialError,
                    ArchivedParseStatusDto::Failed => ParseStatus::Failed,
                };
                if parsed.rel_path.as_str() != row.rel_path
                    || parsed.content_blake3.as_str() != row.content_blake3
                    || parsed.body_fp.as_str() != row.body_fp
                    || parsed.resolution_fp.as_str() != row.file_resolution_fp
                    || status.as_str() != row.parse_status
                    || parsed.extraction.parse_error_count.to_native() != row.parse_error_count
                    || parsed.has_wildcard_import != row.has_wildcard_import
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated python metadata mismatch for '{}'", row.rel_path,
                    )).into());
                }
                use_archive(parsed, gov)
            },
        )?;
        *decoded = total;
        Ok(result)
    }

    fn read_provider_summary(
        archived: &ArchivedParsedPythonFileDto,
        gov: &mut ResourceGovernor,
    ) -> Result<(ParsedPythonFileIr, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        let summary_bytes = archived_python_provider_summary_bytes(archived)?;
        let summary_guard = crate::ir_cache::admit_cache_working_set(
            gov,
            "python-provider-summary",
            &[(1, summary_bytes)],
        )?;
        macro_rules! read {
            ($field:expr) => {
                rkyv::deserialize::<_, rkyv::rancor::Error>($field)
                    .map_err(|error| IrCacheError::Codec(format!("Python provider summary decode failed: {error}")))?
            };
        }
        let ext = &archived.extraction;
        let mut symbols: Vec<PythonSymbolDto> = read!(&ext.symbols);
        for symbol in &mut symbols {
            symbol.docstring = None;
        }
        let parsed = parsed_from_dto(ParsedPythonFileDto {
            rel_path: archived.rel_path.as_str().to_owned(),
            module_name: archived.module_name.as_str().to_owned(),
            content_blake3: archived.content_blake3.as_str().to_owned(),
            body_fp: archived.body_fp.as_str().to_owned(),
            resolution_fp: archived.resolution_fp.as_str().to_owned(),
            resolution_completeness: read!(&archived.resolution_completeness),
            extraction: PythonFileExtractionDto {
                rel_path: ext.rel_path.as_str().to_owned(),
                parse_status: read!(&ext.parse_status),
                symbols,
                imports: Vec::new(),
                scopes: read!(&ext.scopes),
                capability: read!(&ext.capability),
                parse_error_count: ext.parse_error_count.to_native(),
            },
            scoped_imports: read!(&archived.scoped_imports),
            call_sites: Vec::new(),
            ref_sites: Vec::new(),
            base_sites: read!(&archived.base_sites),
            return_exprs: read!(&archived.return_exprs),
            self_attr_bindings: BTreeMap::new(),
            module_aliases: read!(&archived.module_aliases),
            static_all_exports: read!(&archived.static_all_exports),
            has_wildcard_import: archived.has_wildcard_import,
        })?;
        Ok((parsed, summary_guard))
    }

    pub(crate) fn emit_cached_python_nodes(
        rows: &[HydratedPartitionFile],
        limits: priornoesis_storage::IrCacheLimits,
        sink: &mut crate::compact_ir::CompactGraphSink,
        gov: &mut ResourceGovernor,
    ) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
        use crate::partition_driver::{compact_error, visit_borrowed_declarations};
        let mut decoded = 0;
        for row in rows {
            with_verified_parsed_archive(row, gov, limits, &mut decoded, |_, _| Ok(()))?;
            let (records, _resolved_guard) = decode_verified_resolution_wire(row, limits, gov, &mut decoded)?;
            let summary: FileIrSummary = records.summary.into();
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            visit_borrowed_declarations(
                &records.nodes, |node| node.canonical_key.as_str(), gov,
                |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
            )?;
        }
        Ok(())
    }

    pub(crate) fn emit_cached_python_relationships(
        rows: &[HydratedPartitionFile],
        limits: priornoesis_storage::IrCacheLimits,
        sink: &mut crate::compact_ir::CompactGraphSink,
        deps: &mut crate::partition_driver::DependencySink,
        gov: &mut ResourceGovernor,
    ) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
        use crate::partition_driver::compact_error;
        use crate::workspace_ir::PartitionKind;
        let mut decoded = 0;
        for row in rows {
            let (records, _resolved_guard) = decode_verified_resolution_wire(row, limits, gov, &mut decoded)?;
            for edge in &records.edges {
                sink.emit_edge_fields(edge.compact_fields(), gov).map_err(compact_error)?;
            }
            for unresolved in records.unresolved_references {
                sink.emit_unresolved(&unresolved.into(), gov).map_err(compact_error)?;
            }
            deps.emit(
                sink, PartitionKind::Python, &row.rel_path,
                records.forward_file_deps.iter().map(String::as_str),
                records.unresolved_module_deps.iter().map(String::as_str), false, gov,
            )?;
        }
        Ok(())
    }

    pub(crate) fn hydrate_cached_python(
        rows: &[HydratedPartitionFile],
        limits: priornoesis_storage::IrCacheLimits,
        gov: &mut ResourceGovernor,
    ) -> Result<crate::compact_ir::CompactGraphStore, crate::ir_cache::CompactCacheLoadError> {
        use crate::compact_ir::{CompactGraphSink, CompactValidationError};
        use crate::partition_driver::{compact_error, DependencySink};
        let mut sink = CompactGraphSink::new(gov).map_err(compact_error)?;
        let mut deps = DependencySink::new(gov)?;
        emit_cached_python_nodes(rows, limits, &mut sink, gov)?;
        sink.finalize_nodes(gov).map_err(compact_error)?;
        emit_cached_python_relationships(rows, limits, &mut sink, &mut deps, gov)?;
        let store = deps.finish(sink)?;
        store.validate_invariants_direct(gov).map_err(|error| match error {
            CompactValidationError::Legacy(error) => crate::ir_cache::CompactCacheLoadError::Cache(error.into()),
            CompactValidationError::Resource(error) => error.into(),
            CompactValidationError::InvalidReference => IrCacheError::Integrity("invalid compact Python cache reference".into()).into(),
        })?;
        Ok(store)
    }

    pub(crate) fn resolve_cached_edits(
        rows: &mut Vec<HydratedPartitionFile>,
        batches: &crate::partition_driver::SourceBatches<'_>,
        old_dependencies: &crate::dep_store::DependencyStore,
        limits: priornoesis_storage::IrCacheLimits,
        gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        use crate::compact_ir::CompactGraphSink;
        use crate::python_ir::compact_driver::PythonExports;
        use crate::dep_store::{CompactFileId, DependencyStore, GenerationFileReconciliation, GenerationReconcileError};
        use crate::ir_cache::CompactCacheLoadError;
        use crate::partition_driver::{admit_working_set, compact_error, declaration_file, DependencySink};
        use crate::workspace_ir::PartitionKind;

        fn dependency_projection(
            rows: &[HydratedPartitionFile],
            include: impl Fn(usize) -> bool,
            gov: &mut ResourceGovernor,
        ) -> Result<crate::compact_ir::CompactGraphStore, CompactCacheLoadError> {
            let mut sink = CompactGraphSink::new(gov).map_err(compact_error)?;
            let mut deps = DependencySink::new(gov)?;
            for row in rows {
                let file = declaration_file(&row.rel_path, "", &row.content_blake3);
                sink.emit_file(&file, gov).map_err(compact_error)?;
            }
            sink.finalize_nodes(gov).map_err(compact_error)?;
            for (_, row) in rows.iter().enumerate().filter(|(index, _)| include(*index)) {
                deps.emit(&mut sink, PartitionKind::Python, &row.rel_path,
                    row.expected_file_deps.iter().map(String::as_str), std::iter::empty(), false, gov)?;
            }
            Ok(deps.finish(sink)?)
        }

        let reconcile_error = |error| match error {
            GenerationReconcileError::Resource(error) => CompactCacheLoadError::Resource(error),
            other => IrCacheError::Integrity(other.to_string()).into(),
        };
        let entries: Vec<_> = batches.entries(PartitionKind::Python).collect();
        let _planning = admit_working_set(gov, "python-cache-edit-plan", &[
            (rows.len(), 512), (entries.len(), 512),
        ])?;
        let old_rows = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Python);
        let old_paths: Vec<_> = old_rows.iter().map(|row| row.rel_path.as_str()).collect();
        let next_paths: Vec<_> = entries.iter().map(|entry| entry.rel_path.as_str()).collect();
        let namespace = GenerationFileReconciliation::from_sorted_canonical_paths(&old_paths, &next_paths, gov)
            .map_err(reconcile_error)?;
        let surviving = namespace.surviving_new_file_bitset(gov).map_err(reconcile_error)?;
        let old_shared = |index| namespace.old_to_shared(CompactFileId(index as u32)).expect("old file namespace");
        let new_shared = |index| namespace.new_to_shared(CompactFileId(index as u32)).expect("new file namespace");
        let surviving_index = |shared| namespace.shared_to_new(shared).map(|id| id.0 as usize);
        let mut seeds = BTreeSet::new();
        let mut approx_seeds = BTreeSet::new();
        let mut precedence = BTreeSet::new();
        let mut changed_modules = BTreeSet::new();
        let mut changed_paths = BTreeSet::new();
        let mut scheduled = BTreeSet::new();

        for (index, row) in old_rows.iter().enumerate() {
            if next_paths.binary_search(&row.rel_path.as_str()).is_err() {
                let shared = old_shared(index);
                changed_paths.insert(row.rel_path.as_str());
                seeds.insert(shared);
                if row.resolution_completeness == "conservative_approximate" {
                    approx_seeds.insert(shared);
                }
            }
        }
        let old_positions: Vec<_> = next_paths.iter().enumerate().map(|(index, path)| {
            match old_paths.binary_search(path) {
                Ok(previous) => Some(previous),
                Err(_) => {
                    changed_paths.insert(*path);
                    changed_modules.extend(module_keys_for_file(path));
                    scheduled.insert(index);
                    None
                }
            }
        }).collect();

        if !changed_paths.is_empty() {
            let before = ModuleIndex::from_paths(old_paths.iter().copied());
            let after = ModuleIndex::from_paths(next_paths.iter().copied());
            let all_keys: BTreeSet<_> = before.by_module.keys().chain(after.by_module.keys()).collect();
            for key in all_keys {
                let old_file = before.resolve_module(key);
                if old_file == after.resolve_module(key) {
                    continue;
                }
                changed_modules.insert(key.clone());
                if let Some(old_file) = old_file {
                    precedence.insert(old_shared(old_paths.binary_search(&old_file).expect("old module provider")));
                }
                if let Some((parent, _)) = key.rsplit_once('.') {
                    changed_modules.insert(parent.to_owned());
                    if let Some(old_parent) = before.resolve_module(parent) {
                        precedence.insert(old_shared(old_paths.binary_search(&old_parent).expect("old parent provider")));
                    }
                    if let Some(new_parent) = after.resolve_module(parent) {
                        precedence.insert(new_shared(next_paths.binary_search(&new_parent).expect("new parent provider")));
                    }
                }
            }
            let mut decoded = 0;
            for (index, row) in old_rows.iter().enumerate() {
                let shared = old_shared(index);
                let Some(current) = surviving_index(shared) else { continue };
                let waiter = row.expected_waiter_keys.iter().any(|key| changed_modules.contains(key));
                let probed_change = if waiter {
                    false
                } else {
                    let (validation, _val_guard) = decode_verified_resolution_wire(
                        row, limits, gov, &mut decoded,
                    )?;
                    validation.probed_targets.iter().any(|probe| changed_paths.contains(probe.probed_rel_path.as_str()))
                };
                if waiter || probed_change {
                    seeds.insert(shared);
                    scheduled.insert(current);
                }
            }
        }
        drop(changed_paths);
        drop(old_paths);
        let mut old_rows: Vec<_> = old_rows.into_iter().map(Some).collect();
        let mut exports = PythonExports::new(gov)?;
        let mut staged_parsed = BTreeMap::new();
        let mut driver = PythonPartitionDriver::default();
        let mut decoded = 0;
        for (index, (entry, previous)) in entries.into_iter().zip(old_positions).enumerate() {
            let old_row = previous.and_then(|previous| old_rows[previous].take());
            let unchanged = old_row.as_ref().is_some_and(|row| {
                let mut old_digest = [0; 32];
                hex::decode_to_slice(&row.content_blake3, &mut old_digest).is_ok()
                    && old_digest == entry.content_blake3
            });
            if unchanged {
                let row = old_row.expect("content match implies a row");
                let (provider, _provider_guard) =
                    with_verified_parsed_archive(&row, gov, limits, &mut decoded, read_provider_summary)?;
                exports.try_push(provider, gov)?;
                drop(_provider_guard);
                rows.push(row);
                continue;
            }

            let batch = batches.read_batch(entry, gov)?;
            let mut scratch = batch.rust_scratch(gov)?;
            let mut parsed = driver.parse(&batch, &mut scratch)?;
            if let Some(row) = &old_row {
                let (previous, _prev_guard) = decode_verified_resolution_wire(
                    row, limits, gov, &mut decoded,
                )?;
                let summary: FileIrSummary = previous.summary.into();
                let reasons = evaluate_reverse_invalidation(&summary, &parsed);
                if !reasons.is_empty() {
                    seeds.insert(new_shared(index));
                }
                if reasons.contains(&InvalidationReason::ConservativeApproximateMetadata) {
                    approx_seeds.insert(new_shared(index));
                }
            }
            scheduled.insert(index);
            let (payload, hold) = encode_parsed_admitted(&parsed, gov)?;
            staged_parsed.insert(index, (payload, hold));
            rows.push(old_row.unwrap_or_else(|| HydratedPartitionFile {
                rel_path: parsed.rel_path.clone(), partition: "python".into(),
                content_blake3: parsed.content_blake3.clone(), body_fp: parsed.body_fp.clone(),
                file_resolution_fp: parsed.resolution_fp.clone(), resolution_fp: parsed.resolution_fp.clone(),
                resolution_completeness: completeness_str(parsed.resolution_completeness).into(),
                parse_status: parsed.extraction.parse_status.as_str().into(),
                parse_error_count: parsed.extraction.parse_error_count,
                has_wildcard_import: parsed.has_wildcard_import,
                parsed_payload: Vec::new(), resolved_payload: Vec::new(),
                expected_file_deps: BTreeSet::new(),
                expected_dep_group: None,
                expected_waiter_keys: BTreeSet::new(),
                row_guard: None,
            }));
            // Release (not just clear) resolver-only collections: the summary
            // admission covers only the retained provider fields.
            drop(std::mem::take(&mut parsed.call_sites));
            drop(std::mem::take(&mut parsed.ref_sites));
            parsed.self_attr_bindings.clear();
            drop(std::mem::take(&mut parsed.extraction.imports));
            for symbol in &mut parsed.extraction.symbols {
                symbol.docstring = None;
            }
            exports.try_push(parsed, gov)?;
        }

        let expand = |new: &DependencyStore,
                      seeds: &BTreeSet<u32>| -> Result<BTreeSet<usize>, CompactCacheLoadError> {
            let seeds: Vec<_> = seeds.iter().copied().collect();
            let found = DependencyStore::expand_transitive_dependents_union(
                old_dependencies, new, &namespace, &seeds, &surviving, namespace.shared_count(),
            ).map_err(reconcile_error)?;
            Ok(found.iter().map(|&shared| surviving_index(shared).expect("closure contains surviving files")).collect())
        };
        let empty = dependency_projection(rows, |_| false, gov)?;
        scheduled.extend(precedence.iter().filter_map(|&shared| surviving_index(shared)));
        scheduled.extend(expand(&empty.dependencies, &precedence)?);
        scheduled.extend(expand(&empty.dependencies, &seeds)?);
        drop(empty);
        let edits = staged_parsed.len();
        let mut resolved_indices = BTreeSet::new();
        let mut modules = ModuleIndex::from_compact_files(exports.files(), gov)?;
        let max_rounds = rows.len().min(64) + 1;
        for round in 0..=max_rounds {
            let mut wave: BTreeSet<_> = scheduled.difference(&resolved_indices).copied().collect();
            if wave.is_empty() {
                break;
            }
            if round == max_rounds {
                wave.extend(0..rows.len());
            }
            for &index in &wave {
                let row = &mut rows[index];
                let current_bytes = staged_parsed.remove(&index);
                let (parsed, _parsed_guard) = if let Some((bytes, _hold)) = current_bytes.as_ref() {
                    decode_parsed_admitted(bytes, usize::MAX, limits.max_total_hydrated_bytes.max(bytes.len()), &mut 0, gov, true)?
                } else {
                    let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                    decode_parsed_admitted(&parsed_bytes, limits.max_blob_bytes,
                        limits.max_total_hydrated_bytes.max(parsed_bytes.len()), &mut 0, gov, false)?
                };
                drop(current_bytes);
                modules.output_admission = Some(PythonOutputAdmission::new(gov));
                let edges = gov.budgeted_vec(CapacityClass::TransientWorking, "python-overlay-output", "resolved-edge-rows")?;
                let unresolved = gov.budgeted_vec(CapacityClass::TransientWorking, "python-overlay-output", "unresolved-rows")?;
                let resolved: ResolvedFileIr<_, _, ExportVec<String>> = resolve_file_with_admission(&parsed, &exports, &modules, (edges, unresolved), true)?;
                *row = encode_cache_row_admitted(&parsed, &resolved, resolved.edges.as_slice().iter(),
                    resolved.unresolved_references.as_slice().iter(), gov)?.into_hydrated(gov)?;
                drop(resolved);
                drop(parsed);
                drop(_parsed_guard);
                modules.output_admission = None;
            }
            resolved_indices.extend(&wave);
            let active_seeds: BTreeSet<_> = wave.iter().map(|&index| new_shared(index)).filter(|shared| seeds.contains(shared)).collect();
            if !active_seeds.is_empty() {
                let current = dependency_projection(rows, |index| wave.contains(&index), gov)?;
                scheduled.extend(expand(&current.dependencies, &active_seeds)?);
            }
        }
        let current = dependency_projection(rows, |_| true, gov)?;
        if !expand(&current.dependencies, &approx_seeds)?.is_subset(&resolved_indices) {
            return Err(IrCacheError::Integrity("Python incremental invalidation closure was incomplete".into()).into());
        }
        Ok((edits, resolved_indices.len()))
    }

    #[cfg(all(test, feature = "compact-test-support"))]
    #[test]
    fn s4_hydration_python_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        use crate::ir_cache::decode_admission_controls::{covered, covered_and_denied, rows};
        use crate::workspace_ir::WorkspaceGraphBuilder;
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("    missing_target_{i:05}(x + {})\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("def declared_{i:05}(a: int, b: str = 'x', *rest) -> int:\n    v: int = a\n    return v\n")).collect();
            let sources = BTreeMap::from([
                ("pkg/heavy.py".to_owned(), format!("from pkg.tiny import tiny_value\n\n{defs}def heavy_entry(x):\n    tiny_value()\n{body}").into_bytes()),
                ("pkg/tiny.py".to_owned(), b"def tiny_value():\n    return 1\n".to_vec()),
            ]);
            let mut builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &BTreeMap::new()).unwrap();
            let rows = rows(builder.export_cache_snapshot().unwrap());
            for row in rows.iter().filter(|row| row.partition == "python") {
                let label = format!("python calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| decode_verified_resolution_wire(row, limits, gov, &mut 0));
                covered_and_denied(&format!("{label} provider summary"), |gov| {
                    with_verified_parsed_archive(row, gov, limits, &mut 0, read_provider_summary)
                });
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
        }
    }

    #[cfg(all(test, feature = "compact-test-support"))]
    #[test]
    fn python_v2_cached_body_edit_expands_compact_old_and_new_dependencies() {
        use crate::partition_driver::SourceBatches;
        use crate::resource::ResourceBudgetConfig;
        use crate::scanner::{scan_workspace_inventory_with_options, ScanOptions};
        use crate::workspace_ir::WorkspaceGraphBuilder;

        let root = tempfile::tempdir().unwrap();
        let sources = BTreeMap::from([
            ("provider.py".to_owned(), b"def ready():\n    return 1\n".to_vec()),
            ("consumer.py".to_owned(), b"from provider import ready\nready()\n".to_vec()),
            ("unrelated.py".to_owned(), b"def other():\n    return 42\n".to_vec()),
        ]);
        for (path, bytes) in &sources {
            std::fs::write(root.path().join(path), bytes).unwrap();
        }
        let mut legacy = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &BTreeMap::new()).unwrap();
        let mut rows: Vec<_> = legacy.export_cache_snapshot().unwrap().into_iter()
            .map(ExportedPartitionFile::into_hydrated).collect();
        let updated = BTreeMap::from([("provider.py".to_owned(), b"def ready():\n    return 2\n".to_vec())]);
        std::fs::write(root.path().join("provider.py"), &updated["provider.py"]).unwrap();
        let report = legacy.apply_changes(&updated, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let opts = ScanOptions::default();
        let inventory = scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
        let batches = SourceBatches::open(root.path(), &inventory, opts.enabled_langs_mask).unwrap();
        let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default()).for_dirty_overlay();
        let limits = priornoesis_storage::IrCacheLimits::default();
        let old = hydrate_cached_python(&rows, limits, &mut gov).unwrap();
        let (parsed, resolved) = resolve_cached_edits(
            &mut rows, &batches, &old.dependencies, limits, &mut gov,
        ).unwrap();
        drop(old);
        assert_eq!((parsed, resolved), (1, 2));
        assert_eq!(parsed as u64, report.parsed_file_count);
        assert_eq!(resolved as u64, report.resolved_file_count);
        let graph = hydrate_cached_python(&rows, limits, &mut gov).unwrap();
        assert_eq!(&graph.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());

        std::fs::create_dir(root.path().join("src")).unwrap();
        std::fs::rename(root.path().join("provider.py"), root.path().join("src/provider.py")).unwrap();
        let moved = BTreeMap::from([("src/provider.py".to_owned(), updated["provider.py"].clone())]);
        let removed = BTreeSet::from(["provider.py".to_owned()]);
        let report = legacy.apply_changes(&moved, &removed, &BTreeMap::new(), &BTreeSet::new()).unwrap();
        let inventory = scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
        let batches = SourceBatches::open(root.path(), &inventory, opts.enabled_langs_mask).unwrap();
        let (parsed, resolved) = resolve_cached_edits(&mut rows, &batches, &graph.dependencies, limits, &mut gov).unwrap();
        assert_eq!((parsed as u64, resolved as u64), (report.parsed_file_count, report.resolved_file_count));
        assert!(report.reresolved_files.contains("consumer.py"));
        drop(graph);
        let moved = hydrate_cached_python(&rows, limits, &mut gov).unwrap();
        assert_eq!(&moved.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
        drop(moved);
        assert!(gov.ledger_snapshot().managed_total_bytes > 0);
        drop(rows);
        assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
    }

    #[cfg(all(test, feature = "compact-test-support"))]
    #[test]
    fn s3d_python_cached_resolution_projects_directly() {
        use crate::compact_ir::CompactGraphSink;
        use crate::partition_driver::{emit_declaration_nodes, DependencySink};
        use crate::resource::ResourceBudgetConfig;
        use crate::workspace_ir::{PartitionKind, WorkspaceGraphBuilder};

        let sources = BTreeMap::from([
            ("pkg.py".into(), b"def run():\n    return 1\n".to_vec()),
            ("use.py".into(), b"from pkg import run\nimport missing\nrun()\n".to_vec()),
        ]);
        let workspace = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
            &sources, &BTreeMap::new(),
        ).unwrap();
        let rows: Vec<_> = workspace.export_cache_snapshot().unwrap().into_iter().map(|row| {
            HydratedPartitionFile {
                rel_path: row.rel_path,
                partition: row.partition.into(),
                content_blake3: row.content_blake3,
                body_fp: row.body_fp,
                file_resolution_fp: row.file_resolution_fp,
                resolution_fp: row.resolution_fp,
                resolution_completeness: row.resolution_completeness.into(),
                parse_status: row.parse_status,
                parse_error_count: row.parse_error_count,
                has_wildcard_import: row.has_wildcard_import,
                parsed_payload: row.parsed_payload,
                resolved_payload: row.resolved_payload,
                expected_file_deps: row.forward_file_deps,
                expected_dep_group: row.dep_group,
                expected_waiter_keys: row.unresolved_waiter_keys,
                row_guard: None,
            }
        }).collect();

        let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
        let mut sink = CompactGraphSink::new(&mut governor).unwrap();
        let mut deps = DependencySink::new(&governor).unwrap();
        let limits = priornoesis_storage::IrCacheLimits::default();
        let decode = |row: &HydratedPartitionFile, acc: &mut usize| {
            decode_verified_resolution(row, limits.max_blob_bytes, limits.max_total_hydrated_bytes, acc)
                .unwrap()
        };
        let mut decoded = 0;
        for row in &rows {
            let (provider, _provider_guard) =
                with_verified_parsed_archive(row, &mut governor, limits, &mut decoded, read_provider_summary).unwrap();
            let mut ordinary = decode_parsed(&row.parsed_payload, limits.max_blob_bytes,
                limits.max_total_hydrated_bytes, &mut 0).unwrap();
            ordinary.call_sites.clear();
            ordinary.ref_sites.clear();
            ordinary.self_attr_bindings.clear();
            ordinary.extraction.imports.clear();
            for symbol in &mut ordinary.extraction.symbols {
                symbol.docstring = None;
            }
            assert_eq!(encode_parsed(&provider).unwrap(), encode_parsed(&ordinary).unwrap());
            let records = decode(row, &mut decoded);
            let file = sink.emit_file(&records.summary, &mut governor).unwrap();
            emit_declaration_nodes(file, records.nodes, &mut sink, &mut governor).unwrap();
        }
        sink.finalize_nodes(&governor).unwrap();
        decoded = 0;
        for row in &rows {
            let records = decode(row, &mut decoded);
            for edge in &records.edges {
                sink.emit_partition_edge(edge, &mut governor).unwrap();
            }
            for unresolved in &records.unresolved_references {
                sink.emit_unresolved(unresolved, &mut governor).unwrap();
            }
            deps.emit(
                &mut sink, PartitionKind::Python, &row.rel_path,
                records.forward_file_deps.iter().map(String::as_str),
                records.unresolved_module_deps.iter().map(String::as_str), false, &mut governor,
            ).unwrap();
        }
        let graph = deps.finish(sink).unwrap();
        assert_eq!(&graph.to_legacy_graph_ir_for_test().unwrap(), workspace.graph());
        drop(graph);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    impl PythonGraphBuilder {
        pub(crate) fn export_cache_entries(
            &self,
        ) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
            self.files.values().map(|entry| {
                let resolved = &entry.resolved;
                encode_cache_row_with_nodes(
                    &entry.parsed, resolved, resolved.nodes.iter().map(Into::into).collect(),
                    resolved.edges.iter(), resolved.unresolved_references.iter(),
                )
            }).collect()
        }

        pub(crate) fn from_hydrated_entries(
            entries: &[&HydratedPartitionFile],
            max_blob: usize,
            max_total: usize,
            decoded_acc: &mut usize,
        ) -> Result<Self, IrCacheError> {
            let mut files = BTreeMap::new();
            for h in entries {
                let parsed = decode_parsed(&h.parsed_payload, max_blob, max_total, decoded_acc)?;
                let resolved = decode_verified_resolution(h, max_blob, max_total, decoded_acc)?;
                if parsed.rel_path != h.rel_path
                    || parsed.content_blake3 != h.content_blake3
                    || parsed.body_fp != h.body_fp
                    || parsed.resolution_fp != h.file_resolution_fp
                    || parsed.extraction.parse_status.as_str() != h.parse_status
                    || parsed.extraction.parse_error_count != h.parse_error_count
                    || parsed.has_wildcard_import != h.has_wildcard_import
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated python metadata mismatch for '{}'",
                        h.rel_path
                    )));
                }
                files.insert(h.rel_path.clone(), FileIrCacheEntry { parsed, resolved });
            }
            let graph = assemble_graph_ir(&files);
            graph.validate_invariants()?;
            Ok(Self { files, graph })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c3_mro_cross_file_cycle_exercises_cyclic_branch() {
        let sources = BTreeMap::from([
            (
                "cyc_a.py".to_string(),
                b"from cyc_b import CycB\n\nclass CycA(CycB):\n    pass\n".to_vec(),
            ),
            (
                "cyc_b.py".to_string(),
                b"from cyc_a import CycA\n\nclass CycB(CycA):\n    pass\n".to_vec(),
            ),
            (
                "bad_obj.py".to_string(),
                b"class A:\n    pass\n\nclass D(object, A):\n    pass\n".to_vec(),
            ),
        ]);
        let builder = PythonGraphBuilder::build_full_from_map(&sources).unwrap();
        let mod_index = ModuleIndex::from_files(&builder.files);

        let cyc_res = compute_c3_mro(
            "cyc_a.py::CycA#class",
            &builder.files,
            &mod_index,
        ).unwrap();
        assert!(matches!(cyc_res, MroResolution::Cyclic { .. }));

        let inc_res = compute_c3_mro(
            "bad_obj.py::D#class",
            &builder.files,
            &mod_index,
        ).unwrap();
        assert!(matches!(inc_res, MroResolution::Inconsistent { .. }));
    }
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::SummaryCapacity;
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        admit_partition_index, admit_working_set, compact_error, declaration_file,
        DependencySink, LanguagePartitionDriver, RustBatchScratch,
        SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::python::{LocalBinding, PythonScope};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;

    #[derive(Default)]
    pub(crate) struct PythonPartitionDriver {
        parser: Option<Parser>,
        exports: Option<PythonExports>,
    }

    pub(super) struct PythonExports {
        rows: BudgetedVec<(usize, ParsedPythonFileIr)>,
        payload: AdmissionGuard,
    }

    impl PythonExports {
        const RESOURCE: &'static str = "python-export-summaries";

        pub(super) fn new(gov: &mut ResourceGovernor) -> Result<Self, ResourceBudgetError> {
            Ok(Self {
                rows: gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-builder", Self::RESOURCE)?,
                payload: admit_partition_index(gov, Self::RESOURCE, &[])?,
            })
        }

        pub(super) fn try_push(
            &mut self, parsed: ParsedPythonFileIr, gov: &mut ResourceGovernor,
        ) -> Result<(), ResourceBudgetError> {
            let bytes = summary_capacity(&parsed)?.bytes();
            let hold = admit_partition_index(gov, Self::RESOURCE, &[(1, bytes)])?;
            self.rows.try_push((self.rows.len(), parsed))?;
            self.payload.absorb(hold);
            Ok(())
        }

        pub(super) fn files(&self) -> impl Iterator<Item = &ParsedPythonFileIr> {
            self.rows.as_slice().iter().map(|(_, file)| file)
        }
    }

    impl PythonFiles for PythonExports {
        fn parsed_entry(&self, path: &str) -> Option<(&str, &ParsedPythonFileIr)> {
            let rows = self.rows.as_slice();
            let index = rows.binary_search_by(|(_, parsed)| parsed.rel_path.as_str().cmp(path)).ok()?;
            let (_, parsed) = &rows[index];
            Some((&parsed.rel_path, parsed))
        }
    }

    fn tree_row<K, V>() -> usize {
        // Allow a full B-tree node of keys, values and child slots per inserted row.
        12 * (size_of::<(K, V)>() + size_of::<usize>()) + 128
    }

    fn names(bytes: &mut SummaryCapacity, expr: &RawNameExpr) -> Result<(), ResourceBudgetError> {
        match expr {
            RawNameExpr::Simple(text) | RawNameExpr::Dynamic(text) => bytes.text(text),
            RawNameExpr::Attribute { receiver_chain, attr } => {
                bytes.strings(receiver_chain)?;
                bytes.text(attr)
            }
        }
    }

    fn callee_bytes(bytes: &mut SummaryCapacity, expr: &RawCalleeExpr) -> Result<(), ResourceBudgetError> {
        match expr {
            RawCalleeExpr::Simple(text) | RawCalleeExpr::Dynamic(text) | RawCalleeExpr::SuperAttribute { attr: text } => bytes.text(text),
            RawCalleeExpr::Attribute { receiver_chain, attr } => {
                bytes.strings(receiver_chain)?;
                bytes.text(attr)
            }
        }
    }

    fn summary_capacity(file: &ParsedPythonFileIr) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        let ext = &file.extraction;
        let cap = &ext.capability;
        bytes.texts([
            &file.rel_path, &file.module_name, &file.content_blake3, &file.body_fp, &file.resolution_fp,
            &ext.rel_path, &cap.language, &cap.parse_status, &cap.symbol_resolution, &cap.call_graph,
        ])?;
        bytes.rows(&ext.symbols)?;
        for sym in &ext.symbols {
            bytes.key(&sym.key)?;
            bytes.texts([&sym.name, &sym.qualified_name, &sym.kind, &sym.resolution_fp])?;
            bytes.texts(sym.container.iter().chain(&sym.return_annotation))?;
            bytes.strings(&sym.decorators)?;
            bytes.strings(&sym.parameters)?;
            bytes.strings(&sym.base_classes)?;
            bytes.fingerprint(&sym.fingerprint)?;
            bytes.rows(&sym.param_specs)?;
            for param in &sym.param_specs {
                bytes.text(&param.name)?;
                bytes.texts(param.annotation.iter().chain(&param.annotation_canonical_hash))?;
            }
        }
        bytes.rows(&ext.scopes)?;
        for scope in &ext.scopes {
            bytes.text(&scope.name)?;
            bytes.strings(&scope.global_names)?;
            bytes.strings(&scope.nonlocal_names)?;
            bytes.rows(&scope.bindings)?;
            for binding in &scope.bindings {
                bytes.text(&binding.name)?;
                bytes.texts(binding.type_hint.iter().chain(&binding.inferred_call).chain(&binding.symbol_key))?;
            }
        }
        bytes.rows(&file.scoped_imports)?;
        for import in &file.scoped_imports {
            bytes.text(&import.enclosing_symbol)?;
            bytes.texts(&import.module)?;
            bytes.rows(&import.names)?;
            for (name, alias) in &import.names {
                bytes.text(name)?;
                bytes.texts(alias)?;
            }
        }
        bytes.rows(&file.base_sites)?;
        for base in &file.base_sites {
            bytes.texts([&base.class_key, &base.raw_base])?;
            names(&mut bytes, &base.base_expr)?;
            bytes.rows(&base.generic_arg_exprs)?;
            for argument in &base.generic_arg_exprs {
                names(&mut bytes, argument)?;
            }
        }
        bytes.rows(&file.return_exprs.0)?;
        for (key, entries) in file.return_exprs.iter() {
            bytes.text(key)?;
            bytes.rows(entries)?;
            for entry in entries {
                match entry {
                    RawReturnExpr::Call(callee) => callee_bytes(&mut bytes, callee)?,
                    RawReturnExpr::Name(name) => bytes.text(name)?,
                    RawReturnExpr::NoneLiteral | RawReturnExpr::Other => {}
                }
            }
        }
        bytes.rows(&file.module_aliases.0)?;
        for (key, aliases) in file.module_aliases.iter() {
            bytes.text(key)?;
            bytes.rows(aliases)?;
            for alias in aliases {
                names(&mut bytes, &alias.target)?;
            }
        }
        if let Some(exports) = &file.static_all_exports {
            bytes.rows(exports)?;
            for export in exports {
                bytes.text(export)?;
            }
        }
        Ok(bytes)
    }

    fn parser_rows(node: Node<'_>) -> usize {
        match node.kind() {
            "function_definition" | "class_definition" =>
                size_of::<PythonSymbol>() + size_of::<PythonScope>() + size_of::<LocalBinding>()
                    + size_of::<crate::compact_ir::CompactNodeFields<'_>>() + size_of::<RawBaseSite>(),
            "call" => size_of::<RawCallSite>() + size_of::<RawCalleeExpr>(),
            "assignment" | "augmented_assignment" =>
                size_of::<LocalBinding>() + size_of::<RawAliasDef>() + size_of::<RawReferenceSite>()
                    + size_of::<SelfAttrBinding>(),
            "global_statement" | "nonlocal_statement" => node.named_child_count() * size_of::<String>(),
            "return_statement" => size_of::<RawReturnExpr>(),
            "decorator" | "type" => size_of::<RawReferenceSite>(),
            "import_statement" | "import_from_statement" =>
                size_of::<RawScopedImport>() + size_of::<crate::python::PythonImport>()
                    + node.named_child_count() * (size_of::<(String, Option<String>)>() + size_of::<LocalBinding>()),
            "parameters" | "typed_parameter" | "typed_default_parameter" | "default_parameter" =>
                node.named_child_count().max(1) * (size_of::<crate::python::PythonParam>() + size_of::<LocalBinding>()),
            _ => 0,
        }
    }

    impl PythonPartitionDriver {
        pub(super) fn parse(
            &mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch,
        ) -> Result<ParsedPythonFileIr, ResourceBudgetError> {
            let parser = self.parser.get_or_insert_with(crate::python::new_python_parser);
            let parsed = parse_python_file_ir_with_syntax(&batch.entry.rel_path, batch.bytes(), parser, Some(scratch), |tree, scratch| {
                scratch.admit_syntax(tree.root_node(), parser_rows, |kind| {
                    matches!(kind, "attribute" | "type" | "subscript" | "dotted_name" | "decorator")
                })
            })?;
            parser.reset();
            Ok(parsed)
        }
    }

    fn emit_python_declarations(
        file: u32,
        parsed: &ParsedPythonFileIr,
        sink: &mut CompactGraphSink,
        gov: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        crate::partition_driver::visit_keyed_declarations(
            &parsed.rel_path, &parsed.extraction.symbols, |symbol| &symbol.key, gov,
            |key, symbol, gov| {
                // Extraction owns the fingerprint through the synchronous interner copy.
                let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                    .map(|fingerprint| fingerprint.as_storage_string());
                let fields = python_node_fields(parsed, key, symbol, fingerprint.as_deref());
                sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
            },
        )
    }

    impl LanguagePartitionDriver for PythonPartitionDriver {
        fn kind(&self) -> PartitionKind {
            PartitionKind::Python
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let mut parsed = self.parse(batch, &mut scratch)?;
            let summary = declaration_file(&parsed.rel_path, &parsed.module_name, &parsed.content_blake3);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            emit_python_declarations(file, &parsed, sink, gov)?;

            // Resolution reads these from the current file's reread only.
            parsed.call_sites = Vec::new();
            parsed.ref_sites = Vec::new();
            parsed.self_attr_bindings = PythonSiteGroups::default();
            parsed.extraction.imports = Vec::new();
            for sym in &mut parsed.extraction.symbols {
                sym.docstring = None;
            }
            if self.exports.is_none() {
                self.exports = Some(PythonExports::new(gov)?);
            }
            self.exports.as_mut().expect("export index initialized").try_push(parsed, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let Some(mut exports) = self.exports.take() else { return Ok(()); };
            exports.rows.sort_unstable_by(|(a_order, a), (b_order, b)| {
                a.rel_path.cmp(&b.rel_path).then_with(|| b_order.cmp(a_order))
            });
            exports.rows.dedup_by(|(_, a), (_, b)| a.rel_path == b.rel_path);
            let mut names = SummaryCapacity::default();
            let rows = exports.rows.as_slice();
            for (_, file) in rows {
                let path = &file.rel_path;
                names.add(tree_row::<String, ()>())?;
                names.text(path)?;
                for sym in &file.extraction.symbols {
                    names.add(tree_row::<String, ExportLookup>() + size_of::<String>())?;
                    names.texts([&sym.name, &sym.kind, path])?;
                }
            }
            let mut imports = ModuleIndex::from_compact_files(rows.iter().map(|(_, file)| file), gov)?;
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let parsed = self.parse(batch, &mut scratch)?;
                let local_sites = parsed.call_sites.len() + parsed.ref_sites.len() + parsed.base_sites.len();
                // Named lookups reuse one namespace candidate window. A wildcard
                // lookup may enumerate the provider surface. These capacities do
                // not multiply by the number of caller events.
                let _query = admit_working_set(gov, "python-resolver", &[
                    (1, names.bytes()),
                    (local_sites, size_of::<PartitionEdge>() + size_of::<UnresolvedReference>()),
                    (parsed.scoped_imports.len(), size_of::<RawScopedImport>()),
                ])?;
                imports.output_admission = Some(PythonOutputAdmission::new(gov));
                let edges = gov.budgeted_vec(CapacityClass::TransientWorking, "python-overlay-output", "resolved-edge-rows")?;
                let unresolved = gov.budgeted_vec(CapacityClass::TransientWorking, "python-overlay-output", "unresolved-rows")?;
                let resolved: ResolvedFileIr<_, _, ExportVec<String>> = resolve_file_with_admission(
                    &parsed, &exports, &imports, (edges, unresolved), cache_rows.is_some(),
                )?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                for edge in resolved.edges.as_slice() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in resolved.unresolved_references.as_slice() {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(sink, kind, &parsed.rel_path,
                    resolved.forward_file_deps.iter().map(String::as_str),
                    resolved.unresolved_module_deps.iter().map(String::as_str), false, gov)?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let row = cache_codec::encode_cache_row_admitted(
                        &parsed, &resolved, resolved.edges.as_slice().iter(),
                        resolved.unresolved_references.as_slice().iter(), gov,
                    );
                    if !crate::ir_cache::deliver_cache_row(capture, row)? {
                        cache_rows = None;
                    }
                }
                drop(resolved);
                imports.output_admission = None;
                Ok(())
            })
        }
    }
}

pub(crate) use cache_codec::{
    emit_cached_python_nodes, emit_cached_python_relationships, hydrate_cached_python, resolve_cached_edits,
};
pub(crate) use compact_driver::PythonPartitionDriver;

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3d_python_streaming_projection() {

    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("src/pkg/__init__.py".to_owned(), b"from .providers import Item as Item\n".to_vec()),
        ("src/pkg/providers.pyi".to_owned(), b"class Item:\n    def ready(self) -> int: ...\n".to_vec()),
        ("src/pkg/providers.py".to_owned(), b"class Item:\n    def ready(self) -> int: return 1\n".to_vec()),
        ("caller.py".to_owned(), b"from pkg import Item\nfrom missing import discarded\ndef use(x: Item):\n    return x.ready()\n".to_vec()),
    ]);
    for (path, source) in &sources {
        let target = root.path().join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, source).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &BTreeMap::new(),
    ).unwrap();
    let options = crate::scanner::ScanOptions::default();
    let inventory = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), options).unwrap();
    let mut governor = ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &inventory, options.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    assert!(legacy.graph().edges.iter().any(|edge|
        edge.relation == RelationKind::Calls && edge.provenance.site_file == "caller.py"));
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

    let mut rows = Vec::new();
    let graph = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish_with_cache(
        root.path(), &inventory, options.enabled_langs_mask, &mut governor,
        Some(&mut |row| { rows.push(row.unwrap().into_parts().0); true }),
    ).unwrap();
    rows.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    assert_eq!(rows, legacy.export_cache_snapshot().unwrap());
    assert_eq!(&graph.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(graph);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}
