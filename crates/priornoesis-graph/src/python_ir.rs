use crate::resource::{allocate_admitted_vec, AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use std::cell::RefCell;
use crate::ast_v2::{
    classify_python_ast_node, has_parse_error_in_subtree_or_scope, is_allowlisted_python_pragma,
    AstTokenClass,
};
use crate::ir::{
    union_dependency_index, verify_p1_ir_01_postcondition as ir_verify_p1_ir_01, EdgeProvenanceKind,
    FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport, InvalidationReason,
    IrEdge, IrIdentityStability, IrInvariantError, IrNode, IrResolutionCompleteness,
    NodeIdentityKind, ProbeOutcome, ProbedTarget, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::python::{
    BindingKind, NameResolution, ParseStatus, PythonFileExtraction, PythonSymbol,
};
use crate::RelationKind;
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    return_exprs: BTreeMap<String, Vec<RawReturnExpr>>,
    self_attr_bindings: BTreeMap<String, Vec<SelfAttrBinding>>,
    module_aliases: BTreeMap<String, Vec<RawAliasDef>>,
    static_all_exports: Option<BTreeSet<String>>,
    has_wildcard_import: bool,
}

fn parse_name_expr(node: Node<'_>, source: &[u8]) -> RawNameExpr {
    match node.kind() {
        "identifier" => RawNameExpr::Simple(node_text(node, source)),
        "attribute" => {
            let mut chain = Vec::new();
            let mut cur = node;
            let mut attr_opt = None;
            while cur.kind() == "attribute" {
                let Some(attr_n) = cur.child_by_field_name("attribute") else {
                    return RawNameExpr::Dynamic(node_text(node, source));
                };
                let attr_txt = node_text(attr_n, source);
                if attr_opt.is_none() {
                    attr_opt = Some(attr_txt);
                } else {
                    chain.push(attr_txt);
                }
                let Some(obj) = cur.child_by_field_name("object") else {
                    return RawNameExpr::Dynamic(node_text(node, source));
                };
                cur = obj;
            }
            if cur.kind() == "identifier" {
                chain.push(node_text(cur, source));
                chain.reverse();
                if let Some(attr) = attr_opt {
                    return RawNameExpr::Attribute {
                        receiver_chain: chain,
                        attr,
                    };
                }
            }
            RawNameExpr::Dynamic(node_text(node, source))
        }
        "subscript" => {
            if let Some(val) = node.child_by_field_name("value") {
                parse_name_expr(val, source)
            } else {
                RawNameExpr::Dynamic(node_text(node, source))
            }
        }
        _ => RawNameExpr::Dynamic(node_text(node, source)),
    }
}

fn parse_callee_expr(func_node: Node<'_>, source: &[u8]) -> RawCalleeExpr {
    match func_node.kind() {
        "identifier" => RawCalleeExpr::Simple(node_text(func_node, source)),
        "attribute" => {
            if let (Some(obj), Some(attr_n)) = (
                func_node.child_by_field_name("object"),
                func_node.child_by_field_name("attribute"),
            ) {
                let attr = node_text(attr_n, source);
                if obj.kind() == "call" {
                    if let Some(inner_fn) = obj.child_by_field_name("function") {
                        if inner_fn.kind() == "identifier"
                            && node_text(inner_fn, source) == "super"
                        {
                            return RawCalleeExpr::SuperAttribute { attr };
                        }
                    }
                    return RawCalleeExpr::Dynamic(node_text(func_node, source));
                }
                match parse_name_expr(func_node, source) {
                    RawNameExpr::Attribute {
                        receiver_chain,
                        attr,
                    } => RawCalleeExpr::Attribute {
                        receiver_chain,
                        attr,
                    },
                    _ => RawCalleeExpr::Dynamic(node_text(func_node, source)),
                }
            } else {
                RawCalleeExpr::Dynamic(node_text(func_node, source))
            }
        }
        _ => RawCalleeExpr::Dynamic(node_text(func_node, source)),
    }
}

fn collect_annotation_exprs(node: Node<'_>, source: &[u8], out: &mut Vec<(RawNameExpr, String)>) {
    match node.kind() {
        "type" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                collect_annotation_exprs(ch, source, out);
            }
        }
        "identifier" | "attribute" => {
            out.push((parse_name_expr(node, source), node_text(node, source)));
        }
        "subscript" => {
            if let Some(v) = node.child_by_field_name("value") {
                collect_annotation_exprs(v, source, out);
            }
            if let Some(s) = node.child_by_field_name("subscript") {
                collect_annotation_exprs(s, source, out);
            }
        }
        "generic_type" | "union_type" | "binary_operator" | "tuple" | "list" => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                collect_annotation_exprs(ch, source, out);
            }
        }
        _ => {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                collect_annotation_exprs(ch, source, out);
            }
        }
    }
}

fn extract_static_string_literal(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let raw = node_text(node, source);
    let trimmed = raw.trim();
    if trimmed.starts_with("f\"") || trimmed.starts_with("f'") || trimmed.starts_with("b\"") || trimmed.starts_with("b'") {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| trimmed.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
    (!unquoted.is_empty()).then(|| unquoted.to_string())
}

struct SiteCollector<'a> {
    source: &'a [u8],
    symbol_by_start_byte: BTreeMap<usize, &'a PythonSymbol>,
    scope_by_span: Vec<(usize, usize, usize, String)>,
    scoped_imports: Vec<RawScopedImport>,
    call_sites: Vec<RawCallSite>,
    ref_sites: Vec<RawReferenceSite>,
    base_sites: Vec<RawBaseSite>,
    return_exprs: BTreeMap<String, Vec<RawReturnExpr>>,
    self_attr_bindings: BTreeMap<String, Vec<SelfAttrBinding>>,
    module_aliases: BTreeMap<String, Vec<RawAliasDef>>,
    static_all_exports: Option<BTreeSet<String>>,
    all_mutated_dynamically: bool,
    module_key: String,
    scope_stack: Vec<usize>,
    symbol_stack: Vec<String>,
    class_stack: Vec<String>,
    branch_depth: usize,
}

impl<'a> SiteCollector<'a> {
    fn current_symbol(&self) -> &str {
        self.symbol_stack
            .last()
            .map(String::as_str)
            .unwrap_or(&self.module_key)
    }

    fn current_scope_id(&self) -> usize {
        *self.scope_stack.last().unwrap_or(&0)
    }

    fn find_scope_id(&self, name: &str, start_byte: usize, end_byte: usize) -> Option<usize> {
        self.scope_by_span
            .iter()
            .find(|(_, sb, eb, n)| n == name && *sb == start_byte && *eb == end_byte)
            .or_else(|| {
                self.scope_by_span
                    .iter()
                    .rev()
                    .find(|(_, sb, eb, n)| n == name && *sb <= start_byte && *eb >= end_byte)
            })
            .map(|(id, _, _, _)| *id)
    }

    fn walk_module(&mut self, root: Node<'_>) {
        let mut c = root.walk();
        for ch in root.named_children(&mut c) {
            self.visit_stmt_or_expr(ch);
        }
    }

    fn visit_stmt_or_expr(&mut self, node: Node<'_>) {
        match node.kind() {
            "decorated_definition" => {
                let mut decorators = Vec::new();
                let mut inner_def = None;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "decorator" {
                        decorators.push(ch);
                    } else if matches!(ch.kind(), "class_definition" | "function_definition") {
                        inner_def = Some(ch);
                    }
                }
                let enc_sym = self.current_symbol().to_string();
                let enc_scope = self.current_scope_id();
                for dec in decorators {
                    self.collect_decorator(dec, &enc_sym, enc_scope);
                }
                if let Some(def_n) = inner_def {
                    if def_n.kind() == "class_definition" {
                        self.visit_class(def_n, node.start_byte());
                    } else {
                        self.visit_function(def_n, node.start_byte());
                    }
                }
            }
            "class_definition" => self.visit_class(node, node.start_byte()),
            "function_definition" => self.visit_function(node, node.start_byte()),
            "import_statement" => self.visit_import(node),
            "import_from_statement" => self.visit_import_from(node),
            "with_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch);
                }
            }
            "if_statement" | "for_statement" | "while_statement" | "try_statement"
            | "match_statement" | "elif_clause" | "else_clause" | "except_clause"
            | "finally_clause" | "case_clause" => {
                self.branch_depth += 1;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch);
                }
                self.branch_depth = self.branch_depth.saturating_sub(1);
            }
            "return_statement" => {
                let enc_sym = self.current_symbol().to_string();
                let mut c = node.walk();
                let val_opt = node.named_children(&mut c).next();
                if let Some(val) = val_opt {
                    let r_expr = match val.kind() {
                        "call" => {
                            if let Some(fn_n) = val.child_by_field_name("function") {
                                RawReturnExpr::Call(parse_callee_expr(fn_n, self.source))
                            } else {
                                RawReturnExpr::Other
                            }
                        }
                        "identifier" => RawReturnExpr::Name(node_text(val, self.source)),
                        "none" => RawReturnExpr::NoneLiteral,
                        _ => RawReturnExpr::Other,
                    };
                    self.return_exprs
                        .entry(enc_sym)
                        .or_default()
                        .push(r_expr);
                }
                let mut c2 = node.walk();
                for ch in node.named_children(&mut c2) {
                    self.visit_stmt_or_expr(ch);
                }
            }
            "assignment" => {
                self.handle_assignment(node);
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch);
                }
            }
            "augmented_assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "identifier" && node_text(left, self.source) == "__all__" {
                        self.all_mutated_dynamically = true;
                        self.static_all_exports = None;
                    }
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch);
                }
            }
            "call" => {
                self.handle_call(node);
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch);
                }
            }
            _ => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.visit_stmt_or_expr(ch);
                }
            }
        }
    }

    fn visit_import(&mut self, node: Node<'_>) {
        let line = (node.start_position().row + 1) as u32;
        let byte_offset = node.start_byte();
        let mut names = Vec::new();
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            match ch.kind() {
                "dotted_name" => {
                    let mod_name = node_text(ch, self.source);
                    if !mod_name.is_empty() {
                        names.push((mod_name, None));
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
                    if !orig.is_empty() {
                        names.push((orig, alias));
                    }
                }
                _ => {}
            }
        }
        self.scoped_imports.push(RawScopedImport {
            scope_id: self.current_scope_id(),
            enclosing_symbol: self.current_symbol().to_string(),
            byte_offset,
            line,
            is_conditional: self.branch_depth > 0,
            module: None,
            names,
            relative_level: 0,
        });
    }

    fn visit_import_from(&mut self, node: Node<'_>) {
        let line = (node.start_position().row + 1) as u32;
        let byte_offset = node.start_byte();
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

        let mod_id = node.child_by_field_name("module_name").map(|m| m.id());
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            if Some(ch.id()) == mod_id {
                continue;
            }
            match ch.kind() {
                "dotted_name" => {
                    let item = node_text(ch, self.source);
                    if !item.is_empty() {
                        names.push((item, None));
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
                    if !orig.is_empty() {
                        names.push((orig, alias));
                    }
                }
                "wildcard_import" => {
                    names.push(("*".to_string(), None));
                }
                _ => {}
            }
        }
        self.scoped_imports.push(RawScopedImport {
            scope_id: self.current_scope_id(),
            enclosing_symbol: self.current_symbol().to_string(),
            byte_offset,
            line,
            is_conditional: self.branch_depth > 0,
            module,
            names,
            relative_level,
        });
    }

    fn collect_decorator(&mut self, dec_node: Node<'_>, enc_sym: &str, enc_scope: usize) {
        let line = (dec_node.start_position().row + 1) as u32;
        let has_err = has_parse_error_in_subtree_or_scope(dec_node);
        let mut c = dec_node.walk();
        for ch in dec_node.named_children(&mut c) {
            match ch.kind() {
                "identifier" | "attribute" => {
                    self.ref_sites.push(RawReferenceSite {
                        enclosing_symbol: enc_sym.to_string(),
                        scope_id: enc_scope,
                        target: parse_name_expr(ch, self.source),
                        raw_text: node_text(ch, self.source),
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
                            enclosing_symbol: enc_sym.to_string(),
                            scope_id: enc_scope,
                            target: parse_name_expr(fn_n, self.source),
                            raw_text: node_text(fn_n, self.source),
                            line,
                            byte_offset: fn_n.start_byte(),
                            kind: RawRefKind::Decorator,
                            alias_lhs_name: None,
                            has_parse_error: has_err,
                        });
                    }
                    self.visit_stmt_or_expr(ch);
                }
                _ => self.visit_stmt_or_expr(ch),
            }
        }
    }

    fn visit_class(&mut self, cls_node: Node<'_>, span_start_byte: usize) {
        let Some(sym) = self.symbol_by_start_byte.get(&span_start_byte).copied() else {
            return;
        };
        let cls_key = sym.key.to_canonical_string();
        let enc_scope = self.current_scope_id();

        if let Some(supers) = cls_node.child_by_field_name("superclasses") {
            let mut c = supers.walk();
            for ch in supers.named_children(&mut c) {
                if ch.kind() == "keyword_argument" {
                    continue;
                }
                let raw_base = node_text(ch, self.source).trim().to_string();
                if raw_base.is_empty() {
                    continue;
                }
                let base_expr = parse_name_expr(ch, self.source);
                let mut generic_arg_exprs = Vec::new();
                if ch.kind() == "subscript" {
                    if let Some(sub) = ch.child_by_field_name("subscript") {
                        let mut ann = Vec::new();
                        collect_annotation_exprs(sub, self.source, &mut ann);
                        for (e, _) in ann {
                            generic_arg_exprs.push(e);
                        }
                    }
                }
                self.base_sites.push(RawBaseSite {
                    class_key: cls_key.clone(),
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
        self.symbol_stack.push(cls_key.clone());
        self.class_stack.push(cls_key);

        if let Some(body) = cls_node.child_by_field_name("body") {
            let mut c = body.walk();
            for ch in body.named_children(&mut c) {
                self.visit_stmt_or_expr(ch);
            }
        }

        self.class_stack.pop();
        self.symbol_stack.pop();
        self.scope_stack.pop();
    }

    fn visit_function(&mut self, fn_node: Node<'_>, span_start_byte: usize) {
        let Some(sym) = self.symbol_by_start_byte.get(&span_start_byte).copied() else {
            return;
        };
        let fn_key = sym.key.to_canonical_string();
        let new_scope = self
            .find_scope_id(&sym.name, sym.start_byte, sym.end_byte)
            .unwrap_or_else(|| self.current_scope_id());

        // Collect parameter & return type annotation references inside function scope
        if let Some(params_n) = fn_node.child_by_field_name("parameters") {
            let mut ann = Vec::new();
            collect_annotation_exprs(params_n, self.source, &mut ann);
            let line = (params_n.start_position().row + 1) as u32;
            let has_err = has_parse_error_in_subtree_or_scope(params_n);
            for (target, raw_text) in ann {
                if let RawNameExpr::Simple(ref s) = target {
                    if sym.parameters.iter().any(|p| p == s) {
                        continue;
                    }
                }
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: fn_key.clone(),
                    scope_id: new_scope,
                    target,
                    raw_text,
                    line,
                    byte_offset: params_n.start_byte(),
                    kind: RawRefKind::TypeAnnotation,
                    alias_lhs_name: None,
                    has_parse_error: has_err,
                });
            }
        }
        if let Some(ret_n) = fn_node.child_by_field_name("return_type") {
            let mut ann = Vec::new();
            collect_annotation_exprs(ret_n, self.source, &mut ann);
            let line = (ret_n.start_position().row + 1) as u32;
            let has_err = has_parse_error_in_subtree_or_scope(ret_n);
            for (target, raw_text) in ann {
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: fn_key.clone(),
                    scope_id: new_scope,
                    target,
                    raw_text,
                    line,
                    byte_offset: ret_n.start_byte(),
                    kind: RawRefKind::TypeAnnotation,
                    alias_lhs_name: None,
                    has_parse_error: has_err,
                });
            }
        }

        self.scope_stack.push(new_scope);
        self.symbol_stack.push(fn_key);

        if let Some(body) = fn_node.child_by_field_name("body") {
            let mut c = body.walk();
            for ch in body.named_children(&mut c) {
                self.visit_stmt_or_expr(ch);
            }
        }

        self.symbol_stack.pop();
        self.scope_stack.pop();
    }

    fn handle_assignment(&mut self, assign_node: Node<'_>) {
        let line = (assign_node.start_position().row + 1) as u32;
        let scope_id = self.current_scope_id();
        let enc_sym = self.current_symbol().to_string();
        let has_err = has_parse_error_in_subtree_or_scope(assign_node);
        let left = assign_node.child_by_field_name("left");
        let right = assign_node.child_by_field_name("right");
        let type_n = assign_node.child_by_field_name("type");

        if let Some(tn) = type_n {
            let mut ann = Vec::new();
            collect_annotation_exprs(tn, self.source, &mut ann);
            for (target, raw_text) in ann {
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: enc_sym.clone(),
                    scope_id,
                    target,
                    raw_text,
                    line,
                    byte_offset: tn.start_byte(),
                    kind: RawRefKind::TypeAnnotation,
                    alias_lhs_name: None,
                    has_parse_error: has_err,
                });
            }
        }

        if let (Some(lhs), Some(rhs)) = (left, right) {
            // Check `__all__ = [...]` at module scope
            if scope_id == 0
                && self.branch_depth == 0
                && lhs.kind() == "identifier"
                && node_text(lhs, self.source) == "__all__"
                && !self.all_mutated_dynamically
            {
                if matches!(rhs.kind(), "list" | "tuple") {
                    let mut exports = BTreeSet::new();
                    let mut ok = true;
                    let mut c = rhs.walk();
                    for item in rhs.named_children(&mut c) {
                        if let Some(s) = extract_static_string_literal(item, self.source) {
                            exports.insert(s);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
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
                let lhs_name = node_text(lhs, self.source);
                if lhs_name != "__all__"
                    && matches!(rhs.kind(), "identifier" | "attribute")
                {
                    let target = parse_name_expr(rhs, self.source);
                    self.module_aliases
                        .entry(lhs_name.clone())
                        .or_default()
                        .push(RawAliasDef {
                            target: target.clone(),
                            byte_offset: assign_node.start_byte(),
                            is_conditional: self.branch_depth > 0,
                        });
                    self.ref_sites.push(RawReferenceSite {
                        enclosing_symbol: enc_sym.clone(),
                        scope_id,
                        target,
                        raw_text: node_text(rhs, self.source),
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
                let lhs_name = node_text(lhs, self.source);
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: enc_sym,
                    scope_id,
                    target: parse_name_expr(rhs, self.source),
                    raw_text: node_text(rhs, self.source),
                    line,
                    byte_offset: rhs.start_byte(),
                    kind: RawRefKind::ValueAlias,
                    alias_lhs_name: Some(lhs_name),
                    has_parse_error: has_err,
                });
            }

            // `self.attr = ...` inside a class method
            if let Some(cls_key) = self.class_stack.last().cloned() {
                if let RawNameExpr::Attribute {
                    receiver_chain,
                    attr,
                } = parse_name_expr(lhs, self.source)
                {
                    if receiver_chain.as_slice() == ["self"] {
                        let type_hint = type_n.map(|t| {
                            let mut ann = Vec::new();
                            collect_annotation_exprs(t, self.source, &mut ann);
                            ann.into_iter()
                                .next()
                                .map(|(e, _)| e)
                                .unwrap_or_else(|| RawNameExpr::Dynamic(node_text(t, self.source)))
                        });
                        let inferred_call = if rhs.kind() == "call" {
                            rhs.child_by_field_name("function")
                                .map(|f| parse_callee_expr(f, self.source))
                        } else {
                            None
                        };
                        let inferred_name = (rhs.kind() == "identifier")
                            .then(|| node_text(rhs, self.source));
                        self.self_attr_bindings
                            .entry(cls_key)
                            .or_default()
                            .push(SelfAttrBinding {
                                attr_name: attr,
                                scope_id,
                                byte_offset: rhs.start_byte(),
                                type_hint,
                                inferred_call,
                                inferred_name,
                            });
                    }
                }
            }
        }
    }

    fn handle_call(&mut self, call_node: Node<'_>) {
        let line = (call_node.start_position().row + 1) as u32;
        let enc_sym = self.current_symbol().to_string();
        let scope_id = self.current_scope_id();
        let has_err = has_parse_error_in_subtree_or_scope(call_node);
        let raw_text = node_text(call_node, self.source);

        if let Some(fn_node) = call_node.child_by_field_name("function") {
            let callee = parse_callee_expr(fn_node, self.source);
            if let RawCalleeExpr::Attribute {
                ref receiver_chain,
                ref attr,
            } = callee
            {
                if receiver_chain.is_empty() && attr == "__all__" {
                    return;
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
                raw_text: node_text(fn_node, self.source),
                line,
                byte_offset: fn_node.start_byte(),
                has_parse_error: has_err,
            });
        } else {
            self.call_sites.push(RawCallSite {
                enclosing_symbol: enc_sym,
                scope_id,
                callee: RawCalleeExpr::Dynamic(raw_text.clone()),
                raw_text,
                line,
                byte_offset: call_node.start_byte(),
                has_parse_error: true,
            });
        }
    }
}

fn compute_file_resolution_fp(
    rel_path: &str,
    extraction: &PythonFileExtraction,
    scoped_imports: &[RawScopedImport],
    static_all_exports: &Option<BTreeSet<String>>,
    module_aliases: &BTreeMap<String, Vec<RawAliasDef>>,
    return_exprs: &BTreeMap<String, Vec<RawReturnExpr>>,
) -> String {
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
        hash_frame(
            &mut h,
            b"IMP",
            format!(
                "{}:{}:{}:{:?}:{:?}",
                imp.scope_id, imp.is_conditional, imp.relative_level, imp.module, imp.names
            )
            .as_bytes(),
        );
    }
    for (name, defs) in module_aliases {
        hash_frame(&mut h, b"MAL", name.as_bytes());
        for d in defs {
            hash_frame(
                &mut h,
                b"MD",
                format!("{}:{:?}", d.is_conditional, d.target).as_bytes(),
            );
        }
    }
    for sym in &extraction.symbols {
        let ck = sym.key.to_canonical_string();
        hash_frame(&mut h, b"SYM", ck.as_bytes());
        hash_frame(&mut h, b"RFP", sym.resolution_fp.as_bytes());
        hash_frame(
            &mut h,
            b"STAB",
            format!("{:?}", sym.identity_stability).as_bytes(),
        );
        hash_frame(
            &mut h,
            b"BASES",
            sym.base_classes.join(",").as_bytes(),
        );
        if let Some(re) = return_exprs.get(&ck) {
            hash_frame(&mut h, b"RETS", format!("{re:?}").as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

fn parse_python_file_ir_with_parser(
    rel_path: &str,
    source_bytes: &[u8],
    parser: &mut Parser,
) -> ParsedPythonFileIr {
    let norm_path = normalize_rel_path(rel_path);
    let module_name = module_name_from_rel_path(&norm_path);
    let content_blake3 = hex::encode(blake3::hash(source_bytes).as_bytes());
    let (extraction, tree) =
        crate::python::extract_python_file_with_parser(&norm_path, source_bytes, parser);

    let body_fp;
    let mut scoped_imports = Vec::new();
    let mut call_sites = Vec::new();
    let mut ref_sites = Vec::new();
    let mut base_sites = Vec::new();
    let mut return_exprs = BTreeMap::new();
    let mut self_attr_bindings = BTreeMap::new();
    let mut module_aliases = BTreeMap::new();
    let mut static_all_exports = None;

    if let Some(ref tree) = tree {
        let root = tree.root_node();
        body_fp = compute_module_body_fp(root, source_bytes);
        let mut sym_map = BTreeMap::new();
        for sym in &extraction.symbols {
            sym_map.insert(sym.start_byte, sym);
        }
        let scope_spans: Vec<(usize, usize, usize, String)> = extraction
            .scopes
            .iter()
            .map(|sc| (sc.id, sc.start_byte, sc.end_byte, sc.name.clone()))
            .collect();
        let module_key = format!("{norm_path}::<module>#module");
        let mut collector = SiteCollector {
            source: source_bytes,
            symbol_by_start_byte: sym_map,
            scope_by_span: scope_spans,
            scoped_imports: Vec::new(),
            call_sites: Vec::new(),
            ref_sites: Vec::new(),
            base_sites: Vec::new(),
            return_exprs: BTreeMap::new(),
            self_attr_bindings: BTreeMap::new(),
            module_aliases: BTreeMap::new(),
            static_all_exports: None,
            all_mutated_dynamically: false,
            module_key,
            scope_stack: vec![0],
            symbol_stack: Vec::new(),
            class_stack: Vec::new(),
            branch_depth: 0,
        };
        collector.walk_module(root);
        scoped_imports = collector.scoped_imports;
        call_sites = collector.call_sites;
        ref_sites = collector.ref_sites;
        base_sites = collector.base_sites;
        return_exprs = collector.return_exprs;
        self_attr_bindings = collector.self_attr_bindings;
        module_aliases = collector.module_aliases;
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
    );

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

    ParsedPythonFileIr {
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
    }
}

#[derive(Debug, Clone)]
struct ResolvedFileIr {
    summary: FileIrSummary,
    nodes: Vec<IrNode>,
    edges: BTreeSet<IrEdge>,
    unresolved_references: BTreeSet<UnresolvedReference>,
    forward_file_deps: BTreeSet<String>,
    unresolved_module_deps: BTreeSet<String>,
    probed_targets: BTreeSet<ProbedTarget>,
}

#[derive(Debug, Clone)]
struct FileIrCacheEntry {
    parsed: ParsedPythonFileIr,
    resolved: ResolvedFileIr,
}

struct ModuleIndex {
    by_module: BTreeMap<String, String>,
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

impl ModuleIndex {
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

    fn copy_evidence_path(&self, path: &str) -> Result<String, ResourceBudgetError> {
        match self.output_admission.as_ref() {
            Some(admission) => admission.copy_text(path, "provenance-copy"),
            None => Ok(path.to_owned()),
        }
    }

    fn from_files(files: &BTreeMap<String, FileIrCacheEntry>) -> Self {
        let mut by_module: BTreeMap<String, String> = BTreeMap::new();
        let mut src_fallbacks: BTreeMap<String, String> = BTreeMap::new();
        for path in files.keys() {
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
        Self { by_module, output_admission: None }
    }

    fn resolve_module(&self, mod_name: &str) -> Option<&str> {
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

enum ExportText {
    Ordinary(String),
    Governed(BudgetedVec<u8>),
}

impl ExportText {
    fn new(governor: Option<&ResourceGovernor>, parts: &[&str]) -> Result<Self, ResourceBudgetError> {
        let Some(governor) = governor else { return Ok(Self::Ordinary(parts.concat())); };
        const PHASE: &str = "python-named-export";
        const RESOURCE: &str = "candidate-text";
        let bytes = parts.iter().try_fold(0usize, |sum, part| sum.checked_add(part.len()))
            .ok_or_else(|| python_text_overflow(PHASE, RESOURCE))?;
        let mut buffer = governor.budgeted_vec_with_capacity(
            bytes, CapacityClass::TransientWorking, PHASE, RESOURCE,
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
    files: &'a BTreeMap<String, FileIrCacheEntry>,
    canonical_key: &str,
) -> Option<(&'a ParsedPythonFileIr, &'a PythonSymbol)> {
    let (file_part, _) = canonical_key.split_once("::")?;
    let entry = files.get(file_part)?;
    find_symbol_in_file(&entry.parsed, canonical_key)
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
    files: &BTreeMap<String, FileIrCacheEntry>,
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
    files: &'a BTreeMap<String, FileIrCacheEntry>,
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
    files: &'a BTreeMap<String, FileIrCacheEntry>,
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
    files: &'a BTreeMap<String, FileIrCacheEntry>,
    mod_index: &'a ModuleIndex,
    target_rel_path: &str,
    export_name: &str,
    depth: usize,
    visited: Option<&ExportVisit<'_>>,
    max_byte: Option<usize>,
    governor: Option<&ResourceGovernor>,
) -> Result<BorrowedExport<'a>, ResourceBudgetError> {
    let Some((target_rel_path, entry)) = files.get_key_value(target_rel_path) else {
        return Ok(ExportLookup::NotFound);
    };
    let target_rel_path = target_rel_path.as_str();
    let parsed = &entry.parsed;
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
        let Some(base_mod) =
            resolve_import_module(target_rel_path, imp.relative_level, imp.module.as_deref())
        else {
            return Ok(ExportLookup::NotFound);
        };
        let submod = format!("{base_mod}.{orig}");
        if let Some(sub_file) = mod_index.resolve_module(&submod) {
            return Ok(ExportLookup::Module {
                rel_path: ExportText::new(governor, &[sub_file])?,
                via_reexport: true,
                via_wildcard: false,
                evidence_files: export_paths(governor, &[target_rel_path, sub_file])?,
            });
        }
        let Some(src_file) = mod_index.resolve_module(&base_mod) else {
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
                let src_opt = resolve_import_module(
                    target_rel_path,
                    imp.relative_level,
                    imp.module.as_deref(),
                )
                .and_then(|bm| mod_index.resolve_module(&bm))
                .and_then(|sf| files.get(sf).map(|se| (sf, se)));

                if let Some((src_file, src_entry)) = src_opt {
                    dep_evidence_files.try_add_sorted(src_file)?;
                    let allowed = match &src_entry.parsed.static_all_exports {
                        Some(all) => all.contains(export_name),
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

struct CollectedPublicExports {
    exports: BTreeMap<String, ExportLookup>,
    has_unknown_wildcard_surface: bool,
    dependency_files: BTreeSet<String>,
}

fn collect_public_export_names_and_surface(
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    target_rel_path: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
    out_names: &mut BTreeSet<String>,
    out_deps: &mut BTreeSet<String>,
) -> bool {
    if depth > MAX_EXPORT_DEPTH || !visited.insert(target_rel_path.to_string()) {
        // Depth limit / cycle must NOT be treated as proven absence
        return true;
    }
    let Some(entry) = files.get(target_rel_path) else {
        return true;
    };
    out_deps.insert(target_rel_path.to_string());
    let parsed = &entry.parsed;

    if let Some(all) = &parsed.static_all_exports {
        out_names.extend(all.iter().cloned());
        return false;
    }

    for sym in &parsed.extraction.symbols {
        if sym.container.is_none() && !sym.name.starts_with('_') {
            out_names.insert(sym.name.clone());
        }
    }
    for alias in parsed.module_aliases.keys() {
        if !alias.starts_with('_') {
            out_names.insert(alias.clone());
        }
    }
    let mut has_unknown = false;
    for imp in parsed.scoped_imports.iter().filter(|i| i.scope_id == 0) {
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let b = alias
                    .as_deref()
                    .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                if !b.starts_with('_') {
                    out_names.insert(b.to_string());
                }
            }
            continue;
        }
        for (orig, alias) in &imp.names {
            if orig == "*" {
                let src_opt = resolve_import_module(
                    target_rel_path,
                    imp.relative_level,
                    imp.module.as_deref(),
                )
                .and_then(|bm| mod_index.resolve_module(&bm))
                .filter(|sf| files.contains_key(*sf));
                if let Some(src_file) = src_opt {
                    let mut branch_visited = visited.clone();
                    if collect_public_export_names_and_surface(
                        files,
                        mod_index,
                        src_file,
                        depth + 1,
                        &mut branch_visited,
                        out_names,
                        out_deps,
                    ) {
                        has_unknown = true;
                    }
                } else {
                    has_unknown = true;
                }
            } else {
                let b = alias.as_deref().unwrap_or(orig.as_str());
                if !b.starts_with('_') {
                    out_names.insert(b.to_string());
                }
            }
        }
    }
    has_unknown
}

fn collect_public_exports(
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    target_rel_path: &str,
) -> Result<CollectedPublicExports, ResourceBudgetError> {
    let mut candidate_names = BTreeSet::new();
    let mut visited_files = BTreeSet::new();
    let mut dependency_files = BTreeSet::new();
    let has_unknown_wildcard_surface = collect_public_export_names_and_surface(
        files,
        mod_index,
        target_rel_path,
        0,
        &mut visited_files,
        &mut candidate_names,
        &mut dependency_files,
    );

    let mut exports = BTreeMap::new();
    for name in candidate_names {
        let res = resolve_module_export(files, mod_index, target_rel_path, &name)?;
        if !matches!(res, ExportLookup::NotFound) {
            exports.insert(name, res);
        }
    }
    Ok(CollectedPublicExports {
        exports,
        has_unknown_wildcard_surface,
        dependency_files,
    })
}

#[derive(Debug, Clone)]
struct ModuleWildcardEntry {
    byte_offset: usize,
    is_conditional: bool,
    target: LocalNameTarget,
}

#[derive(Debug, Clone, Default)]
struct ScopedImportEnv {
    by_binding_key: BTreeMap<(usize, String), LocalNameTarget>,
    module_wildcards: BTreeMap<String, Vec<ModuleWildcardEntry>>,
    unresolved_wildcards: Vec<(usize, bool, String)>,
    imported_dotted_modules: BTreeMap<String, String>,
}

#[allow(clippy::too_many_arguments)]
fn resolve_import_env(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    _module_node_key: &str,
    edges: &mut BTreeSet<IrEdge>,
    unresolved: &mut BTreeSet<UnresolvedReference>,
    forward_file_deps: &mut BTreeSet<String>,
    unresolved_module_deps: &mut BTreeSet<String>,
) -> Result<ScopedImportEnv, ResourceBudgetError> {
    let mut env = ScopedImportEnv::default();

    for imp in &parsed.scoped_imports {
        let src_sym = &imp.enclosing_symbol;
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let bound = alias
                    .as_deref()
                    .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig))
                    .to_string();
                let bkey = (imp.byte_offset, bound);
                if alias.is_some() || !orig.contains('.') {
                    if let Some(target_file) = mod_index.resolve_module(orig) {
                        if target_file != parsed.rel_path {
                            forward_file_deps.insert(target_file.to_string());
                        }
                        let dst_mod = format!("{target_file}::<module>#module");
                        edges.insert(IrEdge::new(
                            src_sym,
                            dst_mod,
                            RelationKind::ImportsFrom,
                            EdgeProvenanceKind::ExplicitImportModule,
                            &parsed.rel_path,
                            imp.line,
                            vec![orig.clone()],
                        ));
                        env.by_binding_key.insert(
                            bkey,
                            LocalNameTarget::Module {
                                rel_path: target_file.to_string(),
                                evidence_files: mod_index.singleton_evidence(target_file)?,
                            },
                        );
                    } else {
                        if matches!(orig.as_str(), "typing" | "typing_extensions" | "abc") {
                            env.by_binding_key.insert(
                                bkey,
                                LocalNameTarget::ExternalStdlib {
                                    module: orig.clone(),
                                    symbol: None,
                                },
                            );
                        } else {
                            env.by_binding_key.insert(bkey, LocalNameTarget::Unbound);
                        }
                        unresolved_module_deps.insert(orig.clone());
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_sym.clone()),
                            line: imp.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: orig.clone(),
                            reason: UnresolvedRefReason::ExternalOrMissingModule,
                        });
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
                            env.imported_dotted_modules
                                .insert(cur_prefix.clone(), pf.to_string());
                        }
                    }
                    let sub_target = mod_index.resolve_module(orig);
                    let root_pkg = orig.split('.').next().unwrap_or(orig);
                    let root_target = mod_index.resolve_module(root_pkg);

                    if let Some(sub_file) = sub_target {
                        if sub_file != parsed.rel_path {
                            forward_file_deps.insert(sub_file.to_string());
                        }
                        let dst_mod = format!("{sub_file}::<module>#module");
                        edges.insert(IrEdge::new(
                            src_sym,
                            dst_mod,
                            RelationKind::ImportsFrom,
                            EdgeProvenanceKind::ExplicitImportModule,
                            &parsed.rel_path,
                            imp.line,
                            vec![orig.clone()],
                        ));
                    }
                    if let Some(pkg_file) = root_target {
                        if pkg_file != parsed.rel_path {
                            forward_file_deps.insert(pkg_file.to_string());
                        }
                        if Some(pkg_file) != sub_target {
                            let dst_mod = format!("{pkg_file}::<module>#module");
                            edges.insert(IrEdge::new(
                                src_sym,
                                dst_mod,
                                RelationKind::ImportsFrom,
                                EdgeProvenanceKind::ExplicitImportModule,
                                &parsed.rel_path,
                                imp.line,
                                vec![root_pkg.to_string()],
                            ));
                        }
                        env.by_binding_key.insert(
                            bkey,
                            LocalNameTarget::Module {
                                rel_path: pkg_file.to_string(),
                                evidence_files: mod_index.singleton_evidence(pkg_file)?,
                            },
                        );
                    } else if let Some(sub_file) = sub_target {
                        env.by_binding_key.insert(
                            bkey,
                            LocalNameTarget::NamespacePackage {
                                prefix: root_pkg.to_string(),
                                evidence_files: mod_index.singleton_evidence(sub_file)?,
                            },
                        );
                    } else {
                        env.by_binding_key.insert(bkey, LocalNameTarget::Unbound);
                        unresolved_module_deps.insert(orig.clone());
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(src_sym.clone()),
                            line: imp.line,
                            kind: UnresolvedRefKind::Import,
                            raw_target: orig.clone(),
                            reason: UnresolvedRefReason::ExternalOrMissingModule,
                        });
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
                    let bound = alias.as_deref().unwrap_or(orig.as_str()).to_string();
                    env.by_binding_key
                        .insert((imp.byte_offset, bound), LocalNameTarget::Unbound);
                }
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(src_sym.clone()),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: orig.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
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
                forward_file_deps.insert(base_file.to_string());
            }
            let dst_mod = format!("{base_file}::<module>#module");
            edges.insert(IrEdge::new(
                src_sym,
                dst_mod,
                RelationKind::ImportsFrom,
                mod_prov,
                &parsed.rel_path,
                imp.line,
                vec![base_mod.clone()],
            ));
        }

        for (orig, alias) in &imp.names {
            if orig == "*" {
                if let Some(base_file) = base_file_opt {
                    let collected = collect_public_exports(files, mod_index, base_file)?;
                    for df in &collected.dependency_files {
                        if df != &parsed.rel_path {
                            forward_file_deps.insert(df.clone());
                        }
                    }
                    if collected.has_unknown_wildcard_surface && imp.scope_id == 0 {
                        env.unresolved_wildcards.push((
                            imp.byte_offset,
                            imp.is_conditional,
                            base_mod.clone(),
                        ));
                    }
                    for (exp_name, lookup) in collected.exports {
                        match lookup {
                            ExportLookup::Symbol {
                                canonical_key,
                                kind,
                                mut evidence_files,
                                ..
                            } => {
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.insert(ef.clone());
                                    }
                                }
                                edges.insert(IrEdge::new(
                                    src_sym,
                                    canonical_key.clone(),
                                    RelationKind::ImportsFrom,
                                    EdgeProvenanceKind::WildcardImportResolution,
                                    &parsed.rel_path,
                                    imp.line,
                                    mod_index.copy_evidence(&evidence_files)?,
                                ));
                                if imp.scope_id == 0 {
                                    if !evidence_files.iter().any(|path| path == base_file) {
                                        let tail = evidence_files.len();
                                        mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(base_file)?)?;
                                        evidence_files[..=tail].rotate_right(1);
                                    }
                                    env.module_wildcards
                                        .entry(exp_name)
                                        .or_default()
                                        .push(ModuleWildcardEntry {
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
                                        });
                                }
                            }
                            ExportLookup::OrdinalTarget { candidates } if imp.scope_id == 0 => {
                                env.module_wildcards
                                    .entry(exp_name)
                                    .or_default()
                                    .push(ModuleWildcardEntry {
                                        byte_offset: imp.byte_offset,
                                        is_conditional: imp.is_conditional,
                                        target: LocalNameTarget::OrdinalTarget { candidates },
                                    });
                            }
                            ExportLookup::Ambiguous {
                                candidates,
                                evidence_files,
                            } if imp.scope_id == 0 => {
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.insert(ef.clone());
                                    }
                                }
                                env.module_wildcards
                                    .entry(exp_name)
                                    .or_default()
                                    .push(ModuleWildcardEntry {
                                        byte_offset: imp.byte_offset,
                                        is_conditional: imp.is_conditional,
                                        target: LocalNameTarget::Ambiguous { candidates },
                                    });
                            }
                            ExportLookup::UnknownWildcard { evidence_files }
                                if imp.scope_id == 0 =>
                            {
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.insert(ef.clone());
                                    }
                                }
                                env.module_wildcards
                                    .entry(exp_name.clone())
                                    .or_default()
                                    .push(ModuleWildcardEntry {
                                        byte_offset: imp.byte_offset,
                                        is_conditional: imp.is_conditional,
                                        target: LocalNameTarget::Ambiguous {
                                            candidates: vec![format!(
                                                "<unresolved_wildcard:{exp_name}>"
                                            )],
                                        },
                                    });
                            }
                            _ => {}
                        }
                    }
                } else {
                    if imp.scope_id == 0 {
                        env.unresolved_wildcards.push((
                            imp.byte_offset,
                            imp.is_conditional,
                            base_mod.clone(),
                        ));
                    }
                    unresolved_module_deps.insert(base_mod.clone());
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_sym.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: format!("{base_mod}.*"),
                        reason: UnresolvedRefReason::WildcardSourceUnavailable,
                    });
                }
                continue;
            }

            let bound = alias.as_deref().unwrap_or(orig.as_str()).to_string();
            let bkey = (imp.byte_offset, bound);
            let submod = format!("{base_mod}.{orig}");
            if let Some(sub_file) = mod_index.resolve_module(&submod) {
                if sub_file != parsed.rel_path {
                    forward_file_deps.insert(sub_file.to_string());
                }
                edges.insert(IrEdge::new(
                    src_sym,
                    format!("{sub_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    sym_prov,
                    &parsed.rel_path,
                    imp.line,
                    vec![submod],
                ));
                env.by_binding_key.insert(
                    bkey,
                    LocalNameTarget::Module {
                        rel_path: sub_file.to_string(),
                        evidence_files: mod_index.singleton_evidence(sub_file)?,
                    },
                );
                continue;
            }

            let Some(base_file) = base_file_opt else {
                if matches!(base_mod.as_str(), "typing" | "typing_extensions" | "abc") {
                    env.by_binding_key.insert(
                        bkey,
                        LocalNameTarget::ExternalStdlib {
                            module: base_mod.clone(),
                            symbol: Some(orig.clone()),
                        },
                    );
                } else {
                    env.by_binding_key.insert(bkey, LocalNameTarget::Unbound);
                }
                unresolved_module_deps.insert(base_mod.clone());
                unresolved_module_deps.insert(submod.clone());
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(src_sym.clone()),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: submod,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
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
                            forward_file_deps.insert(ef.clone());
                        }
                    }
                    let edge_prov = if via_wildcard {
                        EdgeProvenanceKind::WildcardImportResolution
                    } else if via_reexport {
                        EdgeProvenanceKind::ReExportChainImport
                    } else {
                        sym_prov
                    };
                    edges.insert(IrEdge::new(
                        src_sym,
                        canonical_key.clone(),
                        RelationKind::ImportsFrom,
                        edge_prov,
                        &parsed.rel_path,
                        imp.line,
                        copy_export_list(evidence_files.iter().map(String::as_str), mod_index.output_admission.as_ref(), "provenance-copy")?,
                    ));
                    let prov_override = if via_wildcard {
                        Some(EdgeProvenanceKind::WildcardImportResolution)
                    } else if via_reexport {
                        Some(EdgeProvenanceKind::ReExportChainImport)
                    } else if via_overload_impl {
                        Some(EdgeProvenanceKind::OverloadImplementationDispatch)
                    } else {
                        None
                    };
                    env.by_binding_key.insert(
                        bkey,
                        LocalNameTarget::Symbol {
                            canonical_key,
                            kind,
                            from_import: true,
                            provenance_override: prov_override,
                            evidence_files,
                        },
                    );
                }
                ExportLookup::Module {
                    rel_path,
                    via_reexport,
                    via_wildcard,
                    evidence_files,
                } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.insert(ef.clone());
                        }
                    }
                    let edge_prov = if via_wildcard {
                        EdgeProvenanceKind::WildcardImportResolution
                    } else if via_reexport {
                        EdgeProvenanceKind::ReExportChainImport
                    } else {
                        sym_prov
                    };
                    edges.insert(IrEdge::new(
                        src_sym,
                        format!("{rel_path}::<module>#module"),
                        RelationKind::ImportsFrom,
                        edge_prov,
                        &parsed.rel_path,
                        imp.line,
                        copy_export_list(evidence_files.iter().map(String::as_str), mod_index.output_admission.as_ref(), "provenance-copy")?,
                    ));
                    env.by_binding_key.insert(
                        bkey,
                        LocalNameTarget::Module {
                            rel_path,
                            evidence_files,
                        },
                    );
                }
                ExportLookup::OrdinalTarget { candidates } => {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_sym.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: copy_export_list(candidates.iter().map(String::as_str), mod_index.output_admission.as_ref(), "candidate-copy")?,
                        },
                    });
                    env.by_binding_key
                        .insert(bkey, LocalNameTarget::OrdinalTarget { candidates });
                }
                ExportLookup::Ambiguous {
                    candidates,
                    evidence_files,
                } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.insert(ef.clone());
                        }
                    }
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_sym.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates: copy_export_list(candidates.iter().map(String::as_str), mod_index.output_admission.as_ref(), "candidate-copy")?,
                        },
                    });
                    env.by_binding_key
                        .insert(bkey, LocalNameTarget::Ambiguous { candidates });
                }
                ExportLookup::Cycle => {
                    env.by_binding_key.insert(bkey, LocalNameTarget::Unbound);
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_sym.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::ReExportCycle,
                    });
                }
                ExportLookup::UnknownWildcard { evidence_files } => {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.insert(ef.clone());
                        }
                    }
                    env.by_binding_key.insert(bkey, LocalNameTarget::Unbound);
                    unresolved_module_deps.insert(submod.clone());
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_sym.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::WildcardSourceUnavailable,
                    });
                }
                ExportLookup::NotFound => {
                    env.by_binding_key.insert(bkey, LocalNameTarget::Unbound);
                    unresolved_module_deps.insert(submod.clone());
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(src_sym.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    });
                }
            }
        }
    }

    Ok(env)
}

fn resolve_single_binding(
    parsed: &ParsedPythonFileIr,
    env: &ScopedImportEnv,
    binding: &crate::python::LocalBinding,
    admission: Option<&PythonOutputAdmission>,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    if binding.kind == BindingKind::Import {
        return env
            .by_binding_key
            .get(&(binding.defined_byte, binding.name.clone()))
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
    env: &ScopedImportEnv,
    scope_id: usize,
    name: &str,
    byte_offset: usize,
    admission: Option<&PythonOutputAdmission>,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    let Some(entries) = env.module_wildcards.get(name) else {
        return Ok(LocalNameTarget::Unbound);
    };
    let active = entries.iter().filter(|e| scope_id != 0 || e.byte_offset <= byte_offset);
    let mut matches = active.clone();
    let Some(first) = matches.next() else { return Ok(LocalNameTarget::Unbound); };

    // Check if an unresolved wildcard import could also provide/shadow this name
    let min_active_byte = active.clone().map(|e| e.byte_offset).min().unwrap_or(0);
    let has_later_unresolved_wildcard = env.unresolved_wildcards.iter().any(|(bo, is_cond, _)| {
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
    env: &ScopedImportEnv,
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
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv,
    scope_id: usize,
    expr: &RawNameExpr,
    byte_offset: usize,
) -> Result<LocalNameTarget, ResourceBudgetError> {
    Ok(match expr {
        RawNameExpr::Simple(name) => {
            resolve_local_or_imported_name(parsed, env, scope_id, name, byte_offset, mod_index.output_admission.as_ref())?
        }
        RawNameExpr::Attribute {
            receiver_chain,
            attr,
        } => {
            let Some(head) = receiver_chain.first() else {
                return Ok(LocalNameTarget::Unbound);
            };
            let mut cur =
                resolve_local_or_imported_name(parsed, env, scope_id, head, byte_offset, mod_index.output_admission.as_ref())?;
            for seg in receiver_chain.iter().skip(1) {
                match cur {
                    LocalNameTarget::NamespacePackage {
                        prefix,
                        mut evidence_files,
                    } => {
                        let next_mod = format!("{prefix}.{seg}");
                        if let Some(sub_rel) = env.imported_dotted_modules.get(&next_mod) {
                            if !evidence_files.contains(sub_rel) {
                                mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                            }
                            cur = LocalNameTarget::Module {
                                rel_path: sub_rel.clone(),
                                evidence_files,
                            };
                        } else if env
                            .imported_dotted_modules
                            .keys()
                            .any(|k| k.starts_with(&format!("{next_mod}.")))
                        {
                            cur = LocalNameTarget::NamespacePackage {
                                prefix: next_mod,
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
                                let candidate = if pkg_mod.is_empty() {
                                    seg.clone()
                                } else {
                                    format!("{pkg_mod}.{seg}")
                                };
                                if let Some(sub_rel) = env.imported_dotted_modules.get(&candidate) {
                                    if !evidence_files.contains(sub_rel) {
                                        mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                                    }
                                    LocalNameTarget::Module {
                                        rel_path: sub_rel.clone(),
                                        evidence_files,
                                    }
                                } else if env
                                    .imported_dotted_modules
                                    .keys()
                                    .any(|k| k.starts_with(&format!("{candidate}.")))
                                {
                                    LocalNameTarget::NamespacePackage {
                                        prefix: candidate,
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
            match cur {
                LocalNameTarget::ExternalStdlib { module, symbol: None } => {
                    LocalNameTarget::ExternalStdlib {
                        module,
                        symbol: Some(attr.clone()),
                    }
                }
                LocalNameTarget::NamespacePackage {
                    prefix,
                    mut evidence_files,
                } => {
                    let next_mod = format!("{prefix}.{attr}");
                    if let Some(sub_rel) = env.imported_dotted_modules.get(&next_mod) {
                        if !evidence_files.contains(sub_rel) {
                            mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                        }
                        LocalNameTarget::Module {
                            rel_path: sub_rel.clone(),
                            evidence_files,
                        }
                    } else if env
                        .imported_dotted_modules
                        .keys()
                        .any(|k| k.starts_with(&format!("{next_mod}.")))
                    {
                        LocalNameTarget::NamespacePackage {
                            prefix: next_mod,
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
                            let candidate = if pkg_mod.is_empty() {
                                attr.clone()
                            } else {
                                format!("{pkg_mod}.{attr}")
                            };
                            if let Some(sub_rel) = env.imported_dotted_modules.get(&candidate) {
                                if !evidence_files.contains(sub_rel) {
                                    mod_index.append_evidence(&mut evidence_files, mod_index.copy_evidence_path(sub_rel)?)?;
                                }
                                LocalNameTarget::Module {
                                    rel_path: sub_rel.clone(),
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
            }
        }
        RawNameExpr::Dynamic(_) => LocalNameTarget::Unbound,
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

fn sentinel_mro(key: &str) -> Vec<String> {
    match key {
        SENTINEL_OBJECT => vec![SENTINEL_OBJECT.to_string()],
        SENTINEL_ABC => vec![SENTINEL_ABC.to_string(), SENTINEL_OBJECT.to_string()],
        SENTINEL_GENERIC => vec![SENTINEL_GENERIC.to_string(), SENTINEL_OBJECT.to_string()],
        SENTINEL_PROTOCOL => vec![
            SENTINEL_PROTOCOL.to_string(),
            SENTINEL_GENERIC.to_string(),
            SENTINEL_OBJECT.to_string(),
        ],
        _ => Vec::new(),
    }
}

enum DirectBaseKind {
    RepoClass { class_key: String, file: String },
    SentinelBase(&'static str),
    Unresolved { evidence_files: Vec<String> },
}

fn classify_sentinel_base(
    parsed: &ParsedPythonFileIr,
    env: &ScopedImportEnv,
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
                    && !env.module_wildcards.contains_key("object")
                    && !env
                        .unresolved_wildcards
                        .iter()
                        .any(|(bo, _, _)| base.enclosing_scope_id != 0 || *bo <= base.byte_offset)
                {
                    return Some(SENTINEL_OBJECT);
                }
            }
            None
        }
        _ => None,
    }
}

fn resolve_direct_bases_for_class(
    class_key: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
) -> Result<Vec<DirectBaseKind>, ResourceBudgetError> {
    let Some((file_part, _)) = class_key.split_once("::") else {
        return Ok(Vec::new());
    };
    let Some(entry) = files.get(file_part) else {
        return Ok(Vec::new());
    };
    let parsed = &entry.parsed;
    let module_node_key = format!("{}::<module>#module", parsed.rel_path);
    let mut dummy_edges = BTreeSet::new();
    let mut dummy_unres = BTreeSet::new();
    let mut dummy_deps = BTreeSet::new();
    let mut dummy_waiters = BTreeSet::new();
    let env = resolve_import_env(
        parsed,
        files,
        mod_index,
        &module_node_key,
        &mut dummy_edges,
        &mut dummy_unres,
        &mut dummy_deps,
        &mut dummy_waiters,
    )?;

    let mut out = Vec::new();
    for base in parsed.base_sites.iter().filter(|b| b.class_key == class_key) {
        if base.has_parse_error {
            out.push(DirectBaseKind::Unresolved {
                evidence_files: mod_index.singleton_evidence(&parsed.rel_path)?,
            });
            continue;
        }
        let target = resolve_name_expr_to_target(
            parsed,
            files,
            mod_index,
            &env,
            base.enclosing_scope_id,
            &base.base_expr,
            base.byte_offset,
        )?;
        match &target {
            LocalNameTarget::Symbol {
                canonical_key,
                kind,
                ..
            } if kind == "class" => {
                let bfile = canonical_key
                    .split_once("::")
                    .map(|(f, _)| f.to_string())
                    .unwrap_or_default();
                out.push(DirectBaseKind::RepoClass {
                    class_key: canonical_key.clone(),
                    file: bfile,
                });
            }
            _ => {
                if let Some(sentinel) = classify_sentinel_base(parsed, &env, base, &target) {
                    out.push(DirectBaseKind::SentinelBase(sentinel));
                } else {
                    out.push(DirectBaseKind::Unresolved {
                        evidence_files: mod_index.singleton_evidence(&parsed.rel_path)?,
                    });
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum MroResolution {
    Complete {
        mro: Vec<String>,
        dependency_files: BTreeSet<String>,
    },
    UnresolvedBase {
        dependency_files: BTreeSet<String>,
    },
    Cyclic {
        dependency_files: BTreeSet<String>,
    },
    Inconsistent {
        dependency_files: BTreeSet<String>,
    },
}

impl MroResolution {
    fn dependency_files(&self) -> &BTreeSet<String> {
        match self {
            Self::Complete { dependency_files, .. }
            | Self::UnresolvedBase { dependency_files }
            | Self::Cyclic { dependency_files }
            | Self::Inconsistent { dependency_files } => dependency_files,
        }
    }
}

fn c3_merge(mut sequences: Vec<VecDeque<String>>) -> Option<Vec<String>> {
    let mut result = Vec::new();
    loop {
        sequences.retain(|s| !s.is_empty());
        if sequences.is_empty() {
            return Some(result);
        }
        let mut candidate: Option<String> = None;
        'outer: for seq in &sequences {
            let head = seq.front().unwrap();
            let in_any_tail = sequences
                .iter()
                .any(|other| other.iter().skip(1).any(|x| x == head));
            if !in_any_tail {
                candidate = Some(head.clone());
                break 'outer;
            }
        }
        let chosen = candidate?;
        result.push(chosen.clone());
        for seq in &mut sequences {
            if seq.front() == Some(&chosen) {
                seq.pop_front();
            }
        }
    }
}

fn compute_c3_mro(
    class_key: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    stack: &mut BTreeSet<String>,
) -> Result<MroResolution, ResourceBudgetError> {
    let mut dep_files = BTreeSet::new();
    if let Some((f, _)) = class_key.split_once("::") {
        dep_files.insert(f.to_string());
    }
    if !stack.insert(class_key.to_string()) {
        return Ok(MroResolution::Cyclic {
            dependency_files: dep_files,
        });
    }

    let direct_bases = resolve_direct_bases_for_class(class_key, files, mod_index)?;
    let mut base_keys = Vec::new();
    let mut seen_direct = BTreeSet::new();
    let mut has_duplicate = false;
    let mut has_unresolved = false;
    for db in direct_bases {
        match db {
            DirectBaseKind::RepoClass {
                class_key: bk,
                file,
            } => {
                if !file.is_empty() {
                    dep_files.insert(file);
                }
                if !seen_direct.insert(bk.clone()) {
                    has_duplicate = true;
                }
                base_keys.push(bk);
            }
            DirectBaseKind::SentinelBase(sk) => {
                let s = sk.to_string();
                if !seen_direct.insert(s.clone()) {
                    has_duplicate = true;
                }
                base_keys.push(s);
            }
            DirectBaseKind::Unresolved { evidence_files } => {
                dep_files.extend(evidence_files);
                has_unresolved = true;
            }
        }
    }

    if has_unresolved {
        stack.remove(class_key);
        return Ok(MroResolution::UnresolvedBase {
            dependency_files: dep_files,
        });
    }

    if has_duplicate {
        stack.remove(class_key);
        return Ok(MroResolution::Inconsistent {
            dependency_files: dep_files,
        });
    }

    if base_keys.is_empty() {
        stack.remove(class_key);
        return Ok(MroResolution::Complete {
            mro: vec![class_key.to_string(), SENTINEL_OBJECT.to_string()],
            dependency_files: dep_files,
        });
    }

    let mut sequences: Vec<VecDeque<String>> = Vec::with_capacity(base_keys.len() + 1);
    for bk in &base_keys {
        if is_sentinel_base(bk) {
            sequences.push(VecDeque::from(sentinel_mro(bk)));
            continue;
        }
        match compute_c3_mro(bk, files, mod_index, stack)? {
            MroResolution::Complete {
                mro,
                dependency_files,
            } => {
                dep_files.extend(dependency_files);
                sequences.push(VecDeque::from(mro));
            }
            MroResolution::UnresolvedBase { dependency_files } => {
                dep_files.extend(dependency_files);
                stack.remove(class_key);
                return Ok(MroResolution::UnresolvedBase {
                    dependency_files: dep_files,
                });
            }
            MroResolution::Cyclic { dependency_files } => {
                dep_files.extend(dependency_files);
                stack.remove(class_key);
                return Ok(MroResolution::Cyclic {
                    dependency_files: dep_files,
                });
            }
            MroResolution::Inconsistent { dependency_files } => {
                dep_files.extend(dependency_files);
                stack.remove(class_key);
                return Ok(MroResolution::Inconsistent {
                    dependency_files: dep_files,
                });
            }
        }
    }
    sequences.push(VecDeque::from(base_keys));
    stack.remove(class_key);

    Ok(match c3_merge(sequences) {
        Some(tail) => {
            let mut mro = Vec::with_capacity(1 + tail.len());
            mro.push(class_key.to_string());
            mro.extend(tail);
            MroResolution::Complete {
                mro,
                dependency_files: dep_files,
            }
        }
        None => MroResolution::Inconsistent {
            dependency_files: dep_files,
        },
    })
}

enum MethodLookup {
    Found {
        method_key: String,
        inherited: bool,
        evidence_files: Vec<String>,
        dependency_files: BTreeSet<String>,
    },
    OrdinalTarget {
        candidates: Vec<String>,
        dependency_files: BTreeSet<String>,
    },
    Ambiguous {
        candidates: Vec<String>,
        dependency_files: BTreeSet<String>,
    },
    NotFound {
        dependency_files: BTreeSet<String>,
    },
}

fn find_direct_method_on_class(
    cls_key: &str,
    method_name: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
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
    mro_tail: &[String],
    inherited: bool,
    method_name: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
    dependency_files: BTreeSet<String>,
    mod_index: &ModuleIndex,
) -> Result<MethodLookup, ResourceBudgetError> {
    for cls_key in mro_tail {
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
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
) -> Result<MethodLookup, ResourceBudgetError> {
    let mut own_deps = BTreeSet::new();
    if let Some((f, _)) = class_key.split_once("::") {
        own_deps.insert(f.to_string());
    }
    // 1. Direct method on `class_key` itself (exact even if a base is unresolved)
    if let Some(res) = find_direct_method_on_class(class_key, method_name, files, mod_index)? {
        let ev_files = copy_export_list(own_deps.iter().map(String::as_str), mod_index.output_admission.as_ref(), "provenance-copy")?;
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
    let mut stack = BTreeSet::new();
    Ok(match compute_c3_mro(class_key, files, mod_index, &mut stack)? {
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
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv,
    scope_id: usize,
    byte_offset: usize,
) -> Result<InferredClass, ResourceBudgetError> {
    let trimmed = ann_str.trim();
    let (expr, builtin_candidate) = if let Some((head, _)) = trimmed.split_once('[') {
        let h = head.trim();
        (
            RawNameExpr::Simple(h.to_string()),
            is_builtin_python_name(h),
        )
    } else if trimmed.contains('.') {
        let parts: Vec<String> = trimmed.split('.').map(|s| s.trim().to_string()).collect();
        if parts.len() >= 2 {
            (
                RawNameExpr::Attribute {
                    receiver_chain: parts[..parts.len() - 1].to_vec(),
                    attr: parts.last().unwrap().clone(),
                },
                false,
            )
        } else {
            (
                RawNameExpr::Simple(trimmed.to_string()),
                is_builtin_python_name(trimmed),
            )
        }
    } else {
        (
            RawNameExpr::Simple(trimmed.to_string()),
            is_builtin_python_name(trimmed),
        )
    };
    Ok(match resolve_name_expr_to_target(parsed, files, mod_index, env, scope_id, &expr, byte_offset)? {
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
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Result<InferredClass, ResourceBudgetError> {
    if depth > MAX_INFER_DEPTH || !visited.insert(callee_target_key.to_string()) {
        return Ok(InferredClass::Unknown);
    }
    let Some((target_parsed, target_sym)) = find_symbol_in_workspace(files, callee_target_key)
    else {
        return Ok(InferredClass::Unknown);
    };
    if target_sym.kind == "class" {
        return Ok(InferredClass::Class {
            class_key: callee_target_key.to_string(),
            provenance: EdgeProvenanceKind::ConstructorBindingMethodDispatch,
            evidence_files: mod_index.singleton_evidence(&target_parsed.rel_path)?,
        });
    }

    let mod_key = format!("{}::<module>#module", target_parsed.rel_path);
    let mut dummy_edges = BTreeSet::new();
    let mut dummy_unres = BTreeSet::new();
    let mut dummy_deps = BTreeSet::new();
    let mut dummy_waiters = BTreeSet::new();
    let env = resolve_import_env(
        target_parsed,
        files,
        mod_index,
        &mod_key,
        &mut dummy_edges,
        &mut dummy_unres,
        &mut dummy_deps,
        &mut dummy_waiters,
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
                evidence_files.insert(0, target_parsed.rel_path.clone());
            }
            return Ok(InferredClass::Class {
                class_key,
                provenance: EdgeProvenanceKind::ReturnTypeMethodDispatch,
                evidence_files,
            });
        }
    }

    // 2. Unannotated return expressions in function body (fail closed if ANY branch is non-Class / None)
    let mut classes = BTreeSet::new();
    let mut ev_files = vec![target_parsed.rel_path.clone()];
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
                        classes.insert(class_key);
                        for ef in evidence_files {
                            if !ev_files.contains(&ef) {
                                ev_files.push(ef);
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
                        classes.insert(class_key);
                        for ef in evidence_files {
                            if !ev_files.contains(&ef) {
                                ev_files.push(ef);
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
        return Ok(InferredClass::Ambiguous(classes.into_iter().collect()));
    }
    if !has_non_class_return && classes.len() == 1 {
        return Ok(InferredClass::Class {
            class_key: classes.into_iter().next().unwrap(),
            provenance: EdgeProvenanceKind::InferredReturnCalleeMethodDispatch,
            evidence_files: ev_files,
        });
    }
    Ok(InferredClass::Unknown)
}

#[allow(clippy::too_many_arguments)]
fn infer_call_expr_return_class(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv,
    scope_id: usize,
    callee: &RawCalleeExpr,
    byte_offset: usize,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Result<Option<InferredClass>, ResourceBudgetError> {
    Ok(match callee {
        RawCalleeExpr::Simple(name) => {
            let expr = RawNameExpr::Simple(name.clone());
            match resolve_name_expr_to_target(
                parsed, files, mod_index, env, scope_id, &expr, byte_offset,
            )? {
                LocalNameTarget::Symbol { canonical_key, .. } => Some(
                    infer_callee_return_class(&canonical_key, files, mod_index, depth + 1, visited)?,
                ),
                LocalNameTarget::Ambiguous { candidates } => {
                    Some(InferredClass::Ambiguous(candidates))
                }
                LocalNameTarget::Unbound if is_builtin_python_name(name) => {
                    Some(InferredClass::Builtin)
                }
                _ => None,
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
            if let LocalNameTarget::Symbol { canonical_key, .. } = resolve_name_expr_to_target(
                parsed, files, mod_index, env, scope_id, &expr, byte_offset,
            )? {
                return Ok(Some(infer_callee_return_class(
                    &canonical_key,
                    files,
                    mod_index,
                    depth + 1,
                    visited,
                )?));
            }
            None
        }
        RawCalleeExpr::SuperAttribute { .. } | RawCalleeExpr::Dynamic(_) => None,
    })
}

#[allow(clippy::too_many_arguments)]
fn infer_local_var_class(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &ScopedImportEnv,
    scope_id: usize,
    var_name: &str,
    byte_offset: usize,
    depth: usize,
    visited: &mut BTreeSet<String>,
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
            if let Some(ref ic) = b.inferred_call {
                let c_expr = if ic.contains('.') {
                    let parts: Vec<String> = ic.split('.').map(|s| s.trim().to_string()).collect();
                    if parts.len() >= 2 {
                        RawCalleeExpr::Attribute {
                            receiver_chain: parts[..parts.len() - 1].to_vec(),
                            attr: parts.last().unwrap().clone(),
                        }
                    } else {
                        RawCalleeExpr::Simple(ic.clone())
                    }
                } else {
                    RawCalleeExpr::Simple(ic.clone())
                };
                if let Some(res) = infer_call_expr_return_class(
                    parsed,
                    files,
                    mod_index,
                    env,
                    scope_id,
                    &c_expr,
                    b.defined_byte,
                    depth + 1,
                    visited,
                )? {
                    return Ok(res);
                }
            }
            InferredClass::Unknown
        }
        NameResolution::Ambiguous(bs) => InferredClass::Ambiguous(
            bs.into_iter()
                .map(|b| format!("{}:L{}", b.name, b.defined_line))
                .collect(),
        ),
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

fn resolve_file(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
) -> ResolvedFileIr {
    resolve_file_with_admission(parsed, files, mod_index)
        .expect("ordinary Python resolution has no resource governor")
}

fn resolve_file_with_admission(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
) -> Result<ResolvedFileIr, ResourceBudgetError> {
    let mut nodes = Vec::new();
    let mut edges = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    let mut forward_file_deps = BTreeSet::new();
    let mut unresolved_module_deps = BTreeSet::new();

    let module_node_key = format!("{}::<module>#module", parsed.rel_path);
    let total_lines = parsed
        .extraction
        .scopes
        .first()
        .map(|s| s.end_line)
        .unwrap_or(1);

    nodes.push(IrNode {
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
    });

    for sym in &parsed.extraction.symbols {
        let ck = sym.key.to_canonical_string();
        let stability = IrIdentityStability::from(sym.identity_stability);
        if let Some(ref doc) = sym.docstring {
            if !doc.is_empty() && stability == IrIdentityStability::DurableCanonical {
                // Docstring rationale self-annotation on symbol is captured on IrNode;
                // RationaleFor edges can connect module/symbol docstrings cleanly when present.
            }
        }
        nodes.push(IrNode {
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
        });
    }

    // 1. Imports
    let env = resolve_import_env(
        parsed,
        files,
        mod_index,
        &module_node_key,
        &mut edges,
        &mut unresolved,
        &mut forward_file_deps,
        &mut unresolved_module_deps,
    )?;

    // 2. Inheritance (`Inherits` + generic arg `References`)
    for base in &parsed.base_sites {
        if base.has_parse_error {
            unresolved.insert(UnresolvedReference {
                file: parsed.rel_path.clone(),
                enclosing_symbol: Some(base.class_key.clone()),
                line: base.line,
                kind: UnresolvedRefKind::Inheritance,
                raw_target: base.raw_base.clone(),
                reason: UnresolvedRefReason::ParseErrorInSite,
            });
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
                            forward_file_deps.insert(ef.clone());
                        }
                    }
                    if canonical_key != base.class_key {
                        edges.insert(IrEdge::new(
                            &base.class_key,
                            canonical_key,
                            RelationKind::References,
                            EdgeProvenanceKind::TypeAnnotationReference,
                            &parsed.rel_path,
                            base.line,
                            evidence_files,
                        ));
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
                        forward_file_deps.insert(ef.clone());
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
                    edges.insert(IrEdge::new(
                        &base.class_key,
                        canonical_key,
                        RelationKind::Inherits,
                        prov,
                        &parsed.rel_path,
                        base.line,
                        evidence_files,
                    ));
                }
            }
            LocalNameTarget::OrdinalTarget { candidates } => {
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(base.class_key.clone()),
                    line: base.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: base.raw_base.clone(),
                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                });
            }
            LocalNameTarget::Ambiguous { candidates } => {
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(base.class_key.clone()),
                    line: base.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: base.raw_base.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                });
            }
            LocalNameTarget::Module { .. }
            | LocalNameTarget::NamespacePackage { .. }
            | LocalNameTarget::ExternalStdlib { .. }
            | LocalNameTarget::LocalValueBinding
            | LocalNameTarget::Unbound => {
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(base.class_key.clone()),
                    line: base.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: base.raw_base.clone(),
                    reason: UnresolvedRefReason::UnboundName,
                });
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
                        forward_file_deps.insert(ef.clone());
                    }
                }
                if canonical_key != base.class_key {
                    edges.insert(IrEdge::new(
                        &base.class_key,
                        canonical_key,
                        RelationKind::References,
                        EdgeProvenanceKind::TypeAnnotationReference,
                        &parsed.rel_path,
                        base.line,
                        evidence_files,
                    ));
                }
            }
        }
    }

    // 3. References (decorators, type annotations, value aliases)
    for rsite in &parsed.ref_sites {
        if rsite.has_parse_error {
            unresolved.insert(UnresolvedReference {
                file: parsed.rel_path.clone(),
                enclosing_symbol: Some(rsite.enclosing_symbol.clone()),
                line: rsite.line,
                kind: UnresolvedRefKind::Reference,
                raw_target: rsite.raw_text.clone(),
                reason: UnresolvedRefReason::ParseErrorInSite,
            });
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
                    forward_file_deps.insert(ef.clone());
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
            edges.insert(IrEdge::new(
                &rsite.enclosing_symbol,
                canonical_key,
                RelationKind::References,
                prov,
                &parsed.rel_path,
                rsite.line,
                evidence_files,
            ));
        }
    }

    // 4. Calls (`Calls` / `IndirectCall`)
    for csite in &parsed.call_sites {
        if csite.has_parse_error {
            unresolved.insert(UnresolvedReference {
                file: parsed.rel_path.clone(),
                enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                line: csite.line,
                kind: UnresolvedRefKind::Call,
                raw_target: csite.raw_text.clone(),
                reason: UnresolvedRefReason::ParseErrorInSite,
            });
            continue;
        }

        match &csite.callee {
            RawCalleeExpr::Dynamic(raw) => {
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                    line: csite.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: raw.clone(),
                    reason: UnresolvedRefReason::DynamicCallee,
                });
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
                                forward_file_deps.insert(ef.clone());
                            }
                        }
                        let prov = match provenance_override {
                            Some(p) => p,
                            None if from_import => EdgeProvenanceKind::ImportedDirectCall,
                            None => EdgeProvenanceKind::LexicalDirectCall,
                        };
                        edges.insert(IrEdge::new(
                            &csite.enclosing_symbol,
                            canonical_key,
                            RelationKind::Calls,
                            prov,
                            &parsed.rel_path,
                            csite.line,
                            evidence_files,
                        ));
                    }
                    LocalNameTarget::OrdinalTarget { candidates } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                        });
                    }
                    LocalNameTarget::Ambiguous { candidates } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        });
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
                                            forward_file_deps.insert(ef.clone());
                                        }
                                    }
                                    edges.insert(IrEdge::new(
                                        &csite.enclosing_symbol,
                                        canonical_key,
                                        RelationKind::IndirectCall,
                                        EdgeProvenanceKind::LocalCallableAlias,
                                        &parsed.rel_path,
                                        csite.line,
                                        evidence_files,
                                    ));
                                    continue;
                                }
                            }
                        }
                        if is_builtin_python_name(name) {
                            continue;
                        }
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::UnboundName,
                        });
                    }
                }
            }
            RawCalleeExpr::SuperAttribute { attr } => {
                let Some(cls_key) = find_enclosing_class_key(parsed, &csite.enclosing_symbol)
                else {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                        line: csite.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: csite.raw_text.clone(),
                        reason: UnresolvedRefReason::DynamicReceiver,
                    });
                    continue;
                };
                let mut stack = BTreeSet::new();
                let mro_res = compute_c3_mro(&cls_key, files, mod_index, &mut stack)?;
                for df in mro_res.dependency_files() {
                    if df != &parsed.rel_path {
                        forward_file_deps.insert(df.clone());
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
                                forward_file_deps.insert(ef.clone());
                            }
                        }
                        evidence_files.insert(0, format!("static_c3_super_of:{cls_key}"));
                        edges.insert(IrEdge::new(
                            &csite.enclosing_symbol,
                            method_key,
                            RelationKind::Calls,
                            EdgeProvenanceKind::SuperMethodDispatch,
                            &parsed.rel_path,
                            csite.line,
                            evidence_files,
                        ));
                    }
                    MethodLookup::OrdinalTarget { candidates, .. } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                        });
                    }
                    MethodLookup::Ambiguous { candidates, .. } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        });
                    }
                    MethodLookup::NotFound { .. } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        });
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
                                forward_file_deps.insert(ef.clone());
                            }
                        }
                        let prov = provenance_override
                            .unwrap_or(EdgeProvenanceKind::ModuleQualifiedCall);
                        edges.insert(IrEdge::new(
                            &csite.enclosing_symbol,
                            canonical_key,
                            RelationKind::Calls,
                            prov,
                            &parsed.rel_path,
                            csite.line,
                            evidence_files,
                        ));
                        continue;
                    }
                    LocalNameTarget::OrdinalTarget { candidates } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                        });
                        continue;
                    }
                    LocalNameTarget::Ambiguous { candidates } => {
                        unresolved.insert(UnresolvedReference {
                            file: parsed.rel_path.clone(),
                            enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                            line: csite.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: csite.raw_text.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        });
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
                                    for df in dependency_files {
                                        if df != parsed.rel_path {
                                            forward_file_deps.insert(df);
                                        }
                                    }
                                    for ef in &evidence_files {
                                        if ef != &parsed.rel_path {
                                            forward_file_deps.insert(ef.clone());
                                        }
                                    }
                                    let prov = if inherited {
                                        EdgeProvenanceKind::InheritedMethodDispatch
                                    } else {
                                        EdgeProvenanceKind::SelfDirectMethodCall
                                    };
                                    edges.insert(IrEdge::new(
                                        &csite.enclosing_symbol,
                                        method_key,
                                        RelationKind::Calls,
                                        prov,
                                        &parsed.rel_path,
                                        csite.line,
                                        evidence_files,
                                    ));
                                    continue;
                                }
                                MethodLookup::OrdinalTarget {
                                    candidates,
                                    dependency_files,
                                } => {
                                    for df in dependency_files {
                                        if df != parsed.rel_path {
                                            forward_file_deps.insert(df);
                                        }
                                    }
                                    unresolved.insert(UnresolvedReference {
                                        file: parsed.rel_path.clone(),
                                        enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                                        line: csite.line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: csite.raw_text.clone(),
                                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                            candidates,
                                        },
                                    });
                                    continue;
                                }
                                MethodLookup::Ambiguous {
                                    candidates,
                                    dependency_files,
                                } => {
                                    for df in dependency_files {
                                        if df != parsed.rel_path {
                                            forward_file_deps.insert(df);
                                        }
                                    }
                                    unresolved.insert(UnresolvedReference {
                                        file: parsed.rel_path.clone(),
                                        enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                                        line: csite.line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: csite.raw_text.clone(),
                                        reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                                    });
                                    continue;
                                }
                                MethodLookup::NotFound { dependency_files } => {
                                    for df in dependency_files {
                                        if df != parsed.rel_path {
                                            forward_file_deps.insert(df);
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
                                            let all_attr: Vec<&SelfAttrBinding> = bindings
                                                .iter()
                                                .filter(|b| &b.attr_name == sattr)
                                                .collect();
                                            if all_attr.len() == 1 {
                                                Some(all_attr[0])
                                            } else {
                                                None
                                            }
                                        }
                                    });
                                if let Some(sb) = matching_sb {
                                    let mut visited = BTreeSet::new();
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
                                                for df in dependency_files {
                                                    if df != parsed.rel_path {
                                                        forward_file_deps.insert(df);
                                                    }
                                                }
                                                for ef in m_ev {
                                                    if !evidence_files.contains(&ef) {
                                                        mod_index.append_evidence(&mut evidence_files, ef)?;
                                                    }
                                                }
                                                for ef in &evidence_files {
                                                    if ef != &parsed.rel_path {
                                                        forward_file_deps.insert(ef.clone());
                                                    }
                                                }
                                                edges.insert(IrEdge::new(
                                                    &csite.enclosing_symbol,
                                                    method_key,
                                                    RelationKind::Calls,
                                                    provenance,
                                                    &parsed.rel_path,
                                                    csite.line,
                                                    evidence_files,
                                                ));
                                                continue;
                                            }
                                            MethodLookup::OrdinalTarget { dependency_files, .. }
                                            | MethodLookup::Ambiguous { dependency_files, .. }
                                            | MethodLookup::NotFound { dependency_files } => {
                                                for df in dependency_files {
                                                    if df != parsed.rel_path {
                                                        forward_file_deps.insert(df);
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
                    let mut visited = BTreeSet::new();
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
                                for df in dependency_files {
                                    if df != parsed.rel_path {
                                        forward_file_deps.insert(df);
                                    }
                                }
                                for ef in m_ev {
                                    if !evidence_files.contains(&ef) {
                                        mod_index.append_evidence(&mut evidence_files, ef)?;
                                    }
                                }
                                for ef in &evidence_files {
                                    if ef != &parsed.rel_path {
                                        forward_file_deps.insert(ef.clone());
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
                                edges.insert(IrEdge::new(
                                    &csite.enclosing_symbol,
                                    method_key,
                                    RelationKind::Calls,
                                    final_prov,
                                    &parsed.rel_path,
                                    csite.line,
                                    evidence_files,
                                ));
                                continue;
                            }
                            MethodLookup::OrdinalTarget {
                                candidates,
                                dependency_files,
                            } => {
                                for df in dependency_files {
                                    if df != parsed.rel_path {
                                        forward_file_deps.insert(df);
                                    }
                                }
                                unresolved.insert(UnresolvedReference {
                                    file: parsed.rel_path.clone(),
                                    enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                                    line: csite.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: csite.raw_text.clone(),
                                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                        candidates,
                                    },
                                });
                                continue;
                            }
                            MethodLookup::Ambiguous {
                                candidates,
                                dependency_files,
                            } => {
                                for df in dependency_files {
                                    if df != parsed.rel_path {
                                        forward_file_deps.insert(df);
                                    }
                                }
                                unresolved.insert(UnresolvedReference {
                                    file: parsed.rel_path.clone(),
                                    enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                                    line: csite.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: csite.raw_text.clone(),
                                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                                });
                                continue;
                            }
                            MethodLookup::NotFound { dependency_files } => {
                                for df in dependency_files {
                                    if df != parsed.rel_path {
                                        forward_file_deps.insert(df);
                                    }
                                }
                            }
                        },
                        InferredClass::Ambiguous(candidates) => {
                            unresolved.insert(UnresolvedReference {
                                file: parsed.rel_path.clone(),
                                enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                                line: csite.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: csite.raw_text.clone(),
                                reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                            });
                            continue;
                        }
                        InferredClass::Unknown => {}
                    }
                }

                // Fallback fail-closed: dynamic/unknown receiver
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                    line: csite.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: csite.raw_text.clone(),
                    reason: UnresolvedRefReason::DynamicReceiver,
                });
            }
        }
    }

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
    for dep in &forward_file_deps {
        probed_targets.insert(ProbedTarget {
            specifier: dep.clone(),
            probed_rel_path: dep.clone(),
            outcome: ProbeOutcome::Positive,
        });
    }
    for m in &unresolved_module_deps {
        probed_targets.insert(ProbedTarget {
            specifier: m.clone(),
            probed_rel_path: m.clone(),
            outcome: ProbeOutcome::Negative,
        });
    }

    Ok(ResolvedFileIr {
        summary,
        nodes,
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

fn assemble_graph_ir(files: &BTreeMap<String, FileIrCacheEntry>) -> GraphIr {
    let mut ir = GraphIr::default();
    let mut deps = ReverseDependencyIndex::default();
    for (path, entry) in files {
        let resolved = &entry.resolved;
        append_resolved_metadata(&mut ir, &mut deps, path, resolved);
        ir.edges.extend(resolved.edges.iter().cloned().map(std::sync::Arc::new));
        ir.unresolved_references.extend(resolved.unresolved_references.iter().cloned().map(std::sync::Arc::new));
    }
    deps.rebuild_from_forward();
    ir.dependencies = deps;
    ir
}

fn assemble_dirty_graph_ir(files: &mut BTreeMap<String, FileIrCacheEntry>) -> GraphIr {
    let mut ir = GraphIr::default();
    let mut deps = ReverseDependencyIndex::default();
    for (path, entry) in files {
        let resolved = &mut entry.resolved;
        append_resolved_metadata(&mut ir, &mut deps, path, resolved);
        // A dirty partition is consumed immediately by the workspace adapter.
        // Move ownership of the evidence and candidates instead of cloning them.
        ir.edges.extend(std::mem::take(&mut resolved.edges).into_iter().map(std::sync::Arc::new));
        ir.unresolved_references.extend(
            std::mem::take(&mut resolved.unresolved_references).into_iter().map(std::sync::Arc::new),
        );
    }
    deps.rebuild_from_forward();
    ir.dependencies = deps;
    ir
}

#[derive(Debug, Clone, Default)]
pub struct PythonGraphBuilder {
    files: BTreeMap<String, FileIrCacheEntry>,
    graph: GraphIr,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PythonOverlayBuildError {
    #[error(transparent)]
    Resource(#[from] ResourceBudgetError),
    #[error(transparent)]
    Invariant(#[from] IrInvariantError),
}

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
        Self::build_with_admission(sources, None).map(|(builder, _)| builder).map_err(|error| match error {
            PythonOverlayBuildError::Invariant(error) => error,
            PythonOverlayBuildError::Resource(_) => unreachable!("ordinary Python builds have no admission mode"),
        })
    }

    pub(crate) fn build_dirty_partition(
        sources: &BTreeMap<String, Vec<u8>>,
        governor: &ResourceGovernor,
    ) -> Result<(Self, Option<AdmissionGuard>), PythonOverlayBuildError> {
        Self::build_with_admission(sources, Some(governor))
    }

    fn build_with_admission(
        sources: &BTreeMap<String, Vec<u8>>,
        governor: Option<&ResourceGovernor>,
    ) -> Result<(Self, Option<AdmissionGuard>), PythonOverlayBuildError> {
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

        let mut mod_index = ModuleIndex::from_files(&parsed_map);
        mod_index.output_admission = governor.map(PythonOutputAdmission::new);
        let mut resolved_map = BTreeMap::new();
        for (path, entry) in &parsed_map {
            let resolved = resolve_file_with_admission(&entry.parsed, &parsed_map, &mod_index)?;
            resolved_map.insert(
                path.clone(),
                FileIrCacheEntry {
                    parsed: entry.parsed.clone(),
                    resolved,
                },
            );
        }

        let graph = if governor.is_some() {
            assemble_dirty_graph_ir(&mut resolved_map)
        } else {
            assemble_graph_ir(&resolved_map)
        };
        graph.validate_invariants()?;
        let output_hold = mod_index.output_admission.and_then(|admission| admission.hold.into_inner());
        Ok((Self { files: resolved_map, graph }, output_hold))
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
        completeness_str, decode_rkyv, encode_rkyv, ExportedPartitionFile, FileCapabilityDto,
        FileIrSummaryDto, FingerprintDto, HydratedPartitionFile, IrCacheError, IrEdgeDto,
        IrNodeDto, ProbedTargetDto, SymbolKeyDto, UnresolvedReferenceDto,
    };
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

    fn encode_parsed(p: &ParsedPythonFileIr) -> Result<Vec<u8>, IrCacheError> {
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

    fn decode_parsed(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ParsedPythonFileIr, IrCacheError> {
        let d: ParsedPythonFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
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
            static_all_exports: d.static_all_exports.map(|v| v.into_iter().collect()),
            has_wildcard_import: d.has_wildcard_import,
        })
    }

    fn encode_resolved(r: &ResolvedFileIr) -> Result<Vec<u8>, IrCacheError> {
        let dto = ResolvedPythonFileDto {
            summary: (&r.summary).into(),
            nodes: r.nodes.iter().map(Into::into).collect(),
            edges: r.edges.iter().map(Into::into).collect(),
            unresolved_references: r.unresolved_references.iter().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter().cloned().collect(),
            unresolved_module_deps: r.unresolved_module_deps.iter().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
        };
        encode_rkyv(&dto)
    }

    fn decode_resolved(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ResolvedFileIr, IrCacheError> {
        let d: ResolvedPythonFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
        Ok(ResolvedFileIr {
            summary: d.summary.into(),
            nodes: d.nodes.into_iter().map(Into::into).collect(),
            edges: d.edges.into_iter().map(Into::into).collect(),
            unresolved_references: d.unresolved_references.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_module_deps: d.unresolved_module_deps.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
        })
    }

    impl PythonGraphBuilder {
        pub(crate) fn export_cache_entries(
            &self,
        ) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
            let mut out = Vec::with_capacity(self.files.len());
            for (rel_path, entry) in &self.files {
                let p = &entry.parsed;
                let r = &entry.resolved;
                out.push(ExportedPartitionFile {
                    rel_path: rel_path.clone(),
                    partition: "python",
                    content_blake3: p.content_blake3.clone(),
                    body_fp: p.body_fp.clone(),
                    file_resolution_fp: p.resolution_fp.clone(),
                    resolution_fp: r.summary.resolution_fp.clone(),
                    resolution_completeness: completeness_str(r.summary.resolution_completeness),
                    parse_status: p.extraction.parse_status.as_str().to_string(),
                    parse_error_count: p.extraction.parse_error_count,
                    has_wildcard_import: p.has_wildcard_import,
                    parsed_payload: encode_parsed(p)?,
                    resolved_payload: encode_resolved(r)?,
                    forward_file_deps: r.forward_file_deps.clone(),
                    unresolved_waiter_keys: r.unresolved_module_deps.clone(),
                });
            }
            Ok(out)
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
                let resolved =
                    decode_resolved(&h.resolved_payload, max_blob, max_total, decoded_acc)?;
                if parsed.rel_path != h.rel_path
                    || resolved.summary.rel_path != h.rel_path
                    || parsed.content_blake3 != h.content_blake3
                    || resolved.summary.content_blake3 != h.content_blake3
                    || parsed.body_fp != h.body_fp
                    || resolved.summary.body_fp != h.body_fp
                    || parsed.resolution_fp != h.file_resolution_fp
                    || resolved.summary.resolution_fp != h.resolution_fp
                    || completeness_str(resolved.summary.resolution_completeness)
                        != h.resolution_completeness
                    || parsed.extraction.parse_status.as_str() != h.parse_status
                    || parsed.extraction.parse_error_count != h.parse_error_count
                    || parsed.has_wildcard_import != h.has_wildcard_import
                    || resolved.forward_file_deps != h.expected_file_deps
                    || resolved.unresolved_module_deps != h.expected_waiter_keys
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

        let mut cyc_stack = BTreeSet::new();
        let cyc_res = compute_c3_mro(
            "cyc_a.py::CycA#class",
            &builder.files,
            &mod_index,
            &mut cyc_stack,
        ).unwrap();
        assert!(matches!(cyc_res, MroResolution::Cyclic { .. }));

        let mut inc_stack = BTreeSet::new();
        let inc_res = compute_c3_mro(
            "bad_obj.py::D#class",
            &builder.files,
            &mod_index,
            &mut inc_stack,
        ).unwrap();
        assert!(matches!(inc_res, MroResolution::Inconsistent { .. }));
    }
}
