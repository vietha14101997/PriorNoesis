use crate::ast_v2::has_parse_error_in_subtree_or_scope;
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrIdentityStability, IrInvariantError, IrNode,
    IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::python::{
    extract_python_file, BindingKind, NameResolution, ParseStatus, PythonFileExtraction,
    PythonSymbol,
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

fn python_pragma_payload(node: Node<'_>, source: &[u8]) -> Option<String> {
    let raw = node.utf8_text(source).ok()?.trim();
    let body = raw.strip_prefix('#')?.trim_start();
    if body.starts_with("type:") {
        Some(body.to_string())
    } else {
        None
    }
}

fn compute_module_body_fp(root: Node<'_>, source: &[u8]) -> String {
    fn walk(node: Node<'_>, field: Option<&str>, source: &[u8], h: &mut Hasher) {
        let kind = node.kind();
        if kind == "comment" {
            if let Some(pragma) = python_pragma_payload(node, source) {
                hash_frame(h, b"P", pragma.as_bytes());
            }
            return;
        }
        if matches!(kind, "NEWLINE" | "INDENT" | "DEDENT") {
            return;
        }
        h.update(b"(");
        if let Some(f) = field {
            hash_frame(h, b"F", f.as_bytes());
        }
        hash_frame(h, b"K", kind.as_bytes());
        if node.child_count() == 0 {
            let bytes = &source[node.start_byte()..node.end_byte()];
            hash_frame(h, b"L", bytes);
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

    let mut h = Hasher::new();
    hash_frame(&mut h, b"HDR", b"py_body_v1");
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
    is_conditional: bool,
}

#[derive(Debug, Clone)]
struct SelfAttrBinding {
    attr_name: String,
    type_hint: Option<RawNameExpr>,
    inferred_call: Option<RawCalleeExpr>,
    inferred_name: Option<String>,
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
    scope_by_span: Vec<(usize, u32, u32, String)>,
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

    fn find_scope_id(&self, name: &str, start_line: u32, end_line: u32) -> Option<usize> {
        self.scope_by_span
            .iter()
            .find(|(_, sl, el, n)| n == name && *sl <= start_line && *el >= end_line)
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
            .find_scope_id(&sym.name, sym.start_line, sym.end_line)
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
            .find_scope_id(&sym.name, sym.start_line, sym.end_line)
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
                        .entry(lhs_name)
                        .or_default()
                        .push(RawAliasDef {
                            target: target.clone(),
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
                        has_parse_error: has_err,
                    });
                }
            }

            // Non-call value alias inside any scope
            if scope_id != 0 && lhs.kind() == "identifier" && matches!(rhs.kind(), "identifier" | "attribute") {
                self.ref_sites.push(RawReferenceSite {
                    enclosing_symbol: enc_sym,
                    scope_id,
                    target: parse_name_expr(rhs, self.source),
                    raw_text: node_text(rhs, self.source),
                    line,
                    byte_offset: rhs.start_byte(),
                    kind: RawRefKind::ValueAlias,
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
    for imp in &extraction.imports {
        hash_frame(
            &mut h,
            b"IMP",
            format!(
                "{}:{:?}:{:?}",
                imp.relative_level, imp.module, imp.names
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

fn parse_python_file_ir(rel_path: &str, source_bytes: &[u8]) -> ParsedPythonFileIr {
    let norm_path = normalize_rel_path(rel_path);
    let module_name = module_name_from_rel_path(&norm_path);
    let content_blake3 = hex::encode(blake3::hash(source_bytes).as_bytes());
    let extraction = extract_python_file(&norm_path, source_bytes);

    let mut parser = Parser::new();
    let lang = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&lang)
        .expect("tree-sitter-python ABI must load");

    let body_fp;
    let mut call_sites = Vec::new();
    let mut ref_sites = Vec::new();
    let mut base_sites = Vec::new();
    let mut return_exprs = BTreeMap::new();
    let mut self_attr_bindings = BTreeMap::new();
    let mut module_aliases = BTreeMap::new();
    let mut static_all_exports = None;

    if let Some(tree) = parser.parse(source_bytes, None) {
        let root = tree.root_node();
        body_fp = compute_module_body_fp(root, source_bytes);
        let mut sym_map = BTreeMap::new();
        for sym in &extraction.symbols {
            sym_map.insert(sym.start_byte, sym);
        }
        let scope_spans: Vec<(usize, u32, u32, String)> = extraction
            .scopes
            .iter()
            .map(|sc| (sc.id, sc.start_line, sc.end_line, sc.name.clone()))
            .collect();
        let module_key = format!("{norm_path}::<module>#module");
        let mut collector = SiteCollector {
            source: source_bytes,
            symbol_by_start_byte: sym_map,
            scope_by_span: scope_spans,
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

    let has_wildcard_import = extraction
        .imports
        .iter()
        .any(|imp| imp.names.iter().any(|(n, _)| n == "*"));

    let resolution_fp = compute_file_resolution_fp(
        &norm_path,
        &extraction,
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
}

#[derive(Debug, Clone)]
struct FileIrCacheEntry {
    parsed: ParsedPythonFileIr,
    resolved: ResolvedFileIr,
}

#[derive(Debug, Clone)]
struct ModuleIndex {
    by_module: BTreeMap<String, String>,
}

impl ModuleIndex {
    fn from_files(files: &BTreeMap<String, FileIrCacheEntry>) -> Self {
        let mut by_module: BTreeMap<String, String> = BTreeMap::new();
        let mut src_fallbacks: BTreeMap<String, String> = BTreeMap::new();
        for path in files.keys() {
            let norm = normalize_rel_path(path);
            let mod_name = module_name_from_rel_path(&norm);
            if !mod_name.is_empty() {
                let replace = match by_module.get(&mod_name) {
                    None => true,
                    Some(existing) => existing.ends_with(".pyi") && norm.ends_with(".py"),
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
                        Some(existing) => existing.ends_with(".pyi") && norm.ends_with(".py"),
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
        Self { by_module }
    }

    fn resolve_module(&self, mod_name: &str) -> Option<&str> {
        self.by_module.get(mod_name).map(String::as_str)
    }
}

#[derive(Debug, Clone)]
enum ExportLookup {
    Symbol {
        canonical_key: String,
        kind: String,
        via_reexport: bool,
        via_wildcard: bool,
        via_overload_impl: bool,
        evidence_files: Vec<String>,
    },
    Module {
        rel_path: String,
        via_reexport: bool,
        via_wildcard: bool,
        evidence_files: Vec<String>,
    },
    OrdinalTarget {
        candidates: Vec<String>,
    },
    Ambiguous {
        candidates: Vec<String>,
    },
    Cycle,
    NotFound,
}

#[derive(Debug, Clone)]
enum LocalNameTarget {
    Symbol {
        canonical_key: String,
        kind: String,
        provenance_override: Option<EdgeProvenanceKind>,
        evidence_files: Vec<String>,
    },
    Module {
        rel_path: String,
        evidence_files: Vec<String>,
    },
    OrdinalTarget {
        candidates: Vec<String>,
    },
    Ambiguous {
        candidates: Vec<String>,
    },
    Unbound,
}

fn find_symbol_in_file<'a>(
    parsed: &'a ParsedPythonFileIr,
    canonical_key: &str,
) -> Option<(&'a ParsedPythonFileIr, &'a PythonSymbol)> {
    parsed
        .extraction
        .symbols
        .iter()
        .find(|s| s.key.to_canonical_string() == canonical_key)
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

fn resolve_module_export(
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    target_rel_path: &str,
    export_name: &str,
    depth: usize,
    visited: &mut BTreeSet<(String, String)>,
) -> ExportLookup {
    if depth > MAX_EXPORT_DEPTH || !visited.insert((target_rel_path.to_string(), export_name.to_string())) {
        return ExportLookup::Cycle;
    }
    let Some(entry) = files.get(target_rel_path) else {
        return ExportLookup::NotFound;
    };
    let parsed = &entry.parsed;

    // 1. Direct top-level symbol in `target_rel_path`
    let top_syms: Vec<&PythonSymbol> = parsed
        .extraction
        .symbols
        .iter()
        .filter(|s| s.container.is_none() && s.name == export_name)
        .collect();
    if !top_syms.is_empty() {
        if top_syms
            .iter()
            .any(|s| s.identity_stability == crate::python::IdentityStability::SnapshotOrdinalOnly)
        {
            return ExportLookup::OrdinalTarget {
                candidates: top_syms.iter().map(|s| s.key.to_canonical_string()).collect(),
            };
        }
        let non_overloads: Vec<&PythonSymbol> = top_syms
            .iter()
            .copied()
            .filter(|s| {
                !s.decorators
                    .iter()
                    .any(|d| d == "overload" || d.ends_with(".overload"))
            })
            .collect();
        if top_syms.len() == 1 {
            return ExportLookup::Symbol {
                canonical_key: top_syms[0].key.to_canonical_string(),
                kind: top_syms[0].kind.clone(),
                via_reexport: false,
                via_wildcard: false,
                via_overload_impl: false,
                evidence_files: vec![target_rel_path.to_string()],
            };
        }
        if non_overloads.len() == 1 {
            return ExportLookup::Symbol {
                canonical_key: non_overloads[0].key.to_canonical_string(),
                kind: non_overloads[0].kind.clone(),
                via_reexport: false,
                via_wildcard: false,
                via_overload_impl: true,
                evidence_files: vec![target_rel_path.to_string()],
            };
        }
        return ExportLookup::Ambiguous {
            candidates: top_syms.iter().map(|s| s.key.to_canonical_string()).collect(),
        };
    }

    // 2. Module-level alias `export_name = SomeExpr`
    if let Some(defs) = parsed.module_aliases.get(export_name) {
        if defs.len() > 1 || defs.iter().any(|d| d.is_conditional) {
            return ExportLookup::Ambiguous {
                candidates: vec![format!("{target_rel_path}::{export_name}")],
            };
        }
        if let Some(def) = defs.first() {
            match &def.target {
                RawNameExpr::Simple(target_name) => {
                    match resolve_module_export(
                        files,
                        mod_index,
                        target_rel_path,
                        target_name,
                        depth + 1,
                        visited,
                    ) {
                        ExportLookup::Symbol {
                            canonical_key,
                            kind,
                            via_wildcard,
                            via_overload_impl,
                            mut evidence_files,
                            ..
                        } => {
                            if !evidence_files.contains(&target_rel_path.to_string()) {
                                evidence_files.insert(0, target_rel_path.to_string());
                            }
                            return ExportLookup::Symbol {
                                canonical_key,
                                kind,
                                via_reexport: true,
                                via_wildcard,
                                via_overload_impl,
                                evidence_files,
                            };
                        }
                        other => return other,
                    }
                }
                RawNameExpr::Attribute {
                    receiver_chain,
                    attr,
                } => {
                    if let Some(first) = receiver_chain.first() {
                        if let ExportLookup::Module {
                            rel_path: sub_file,
                            mut evidence_files,
                            ..
                        } = resolve_module_export(
                            files,
                            mod_index,
                            target_rel_path,
                            first,
                            depth + 1,
                            visited,
                        ) {
                            let mut cur_file = sub_file;
                            for seg in receiver_chain.iter().skip(1) {
                                if let ExportLookup::Module { rel_path, .. } = resolve_module_export(
                                    files,
                                    mod_index,
                                    &cur_file,
                                    seg,
                                    depth + 1,
                                    visited,
                                ) {
                                    cur_file = rel_path;
                                } else {
                                    return ExportLookup::NotFound;
                                }
                            }
                            if let ExportLookup::Symbol {
                                canonical_key,
                                kind,
                                via_wildcard,
                                via_overload_impl,
                                evidence_files: sub_ev,
                                ..
                            } = resolve_module_export(
                                files,
                                mod_index,
                                &cur_file,
                                attr,
                                depth + 1,
                                visited,
                            ) {
                                for ef in sub_ev {
                                    if !evidence_files.contains(&ef) {
                                        evidence_files.push(ef);
                                    }
                                }
                                return ExportLookup::Symbol {
                                    canonical_key,
                                    kind,
                                    via_reexport: true,
                                    via_wildcard,
                                    via_overload_impl,
                                    evidence_files,
                                };
                            }
                        }
                    }
                }
                RawNameExpr::Dynamic(_) => return ExportLookup::NotFound,
            }
        }
    }

    // 3. Explicit imports inside `target_rel_path` that bind `export_name`
    for imp in parsed.extraction.imports.iter().rev() {
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let bound = alias
                    .as_deref()
                    .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                if bound == export_name {
                    if let Some(mfile) = mod_index.resolve_module(orig) {
                        return ExportLookup::Module {
                            rel_path: mfile.to_string(),
                            via_reexport: true,
                            via_wildcard: false,
                            evidence_files: vec![target_rel_path.to_string(), mfile.to_string()],
                        };
                    }
                }
            }
        } else if let Some(base_mod) =
            resolve_import_module(target_rel_path, imp.relative_level, imp.module.as_deref())
        {
            for (orig, alias) in &imp.names {
                if orig == "*" {
                    continue;
                }
                let bound = alias.as_deref().unwrap_or(orig.as_str());
                if bound == export_name {
                    let submod = format!("{base_mod}.{orig}");
                    if let Some(sub_file) = mod_index.resolve_module(&submod) {
                        return ExportLookup::Module {
                            rel_path: sub_file.to_string(),
                            via_reexport: true,
                            via_wildcard: false,
                            evidence_files: vec![
                                target_rel_path.to_string(),
                                sub_file.to_string(),
                            ],
                        };
                    }
                    if let Some(src_file) = mod_index.resolve_module(&base_mod) {
                        match resolve_module_export(
                            files,
                            mod_index,
                            src_file,
                            orig,
                            depth + 1,
                            visited,
                        ) {
                            ExportLookup::Symbol {
                                canonical_key,
                                kind,
                                via_wildcard,
                                via_overload_impl,
                                mut evidence_files,
                                ..
                            } => {
                                if !evidence_files.contains(&target_rel_path.to_string()) {
                                    evidence_files.insert(0, target_rel_path.to_string());
                                }
                                return ExportLookup::Symbol {
                                    canonical_key,
                                    kind,
                                    via_reexport: true,
                                    via_wildcard,
                                    via_overload_impl,
                                    evidence_files,
                                };
                            }
                            ExportLookup::Module {
                                rel_path,
                                via_wildcard,
                                mut evidence_files,
                                ..
                            } => {
                                if !evidence_files.contains(&target_rel_path.to_string()) {
                                    evidence_files.insert(0, target_rel_path.to_string());
                                }
                                return ExportLookup::Module {
                                    rel_path,
                                    via_reexport: true,
                                    via_wildcard,
                                    evidence_files,
                                };
                            }
                            other => return other,
                        }
                    }
                }
            }
        }
    }

    // 4. Wildcard imports inside `target_rel_path`
    for imp in parsed.extraction.imports.iter().rev() {
        if imp.names.iter().any(|(n, _)| n == "*") {
            if let Some(base_mod) =
                resolve_import_module(target_rel_path, imp.relative_level, imp.module.as_deref())
            {
                if let Some(src_file) = mod_index.resolve_module(&base_mod) {
                    if let Some(src_entry) = files.get(src_file) {
                        let allowed = match &src_entry.parsed.static_all_exports {
                            Some(all) => all.contains(export_name),
                            None => !export_name.starts_with('_'),
                        };
                        if allowed {
                            match resolve_module_export(
                                files,
                                mod_index,
                                src_file,
                                export_name,
                                depth + 1,
                                visited,
                            ) {
                                ExportLookup::Symbol {
                                    canonical_key,
                                    kind,
                                    via_overload_impl,
                                    mut evidence_files,
                                    ..
                                } => {
                                    if !evidence_files.contains(&target_rel_path.to_string()) {
                                        evidence_files.insert(0, target_rel_path.to_string());
                                    }
                                    return ExportLookup::Symbol {
                                        canonical_key,
                                        kind,
                                        via_reexport: true,
                                        via_wildcard: true,
                                        via_overload_impl,
                                        evidence_files,
                                    };
                                }
                                ExportLookup::OrdinalTarget { candidates } => {
                                    return ExportLookup::OrdinalTarget { candidates };
                                }
                                ExportLookup::Ambiguous { candidates } => {
                                    return ExportLookup::Ambiguous { candidates };
                                }
                                ExportLookup::Cycle => return ExportLookup::Cycle,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    ExportLookup::NotFound
}

fn collect_public_exports(
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    target_rel_path: &str,
) -> BTreeMap<String, ExportLookup> {
    let mut out = BTreeMap::new();
    let Some(entry) = files.get(target_rel_path) else {
        return out;
    };
    let parsed = &entry.parsed;

    let candidate_names: BTreeSet<String> = match &parsed.static_all_exports {
        Some(all) => all.clone(),
        None => {
            let mut names = BTreeSet::new();
            for sym in &parsed.extraction.symbols {
                if sym.container.is_none() && !sym.name.starts_with('_') {
                    names.insert(sym.name.clone());
                }
            }
            for alias in parsed.module_aliases.keys() {
                if !alias.starts_with('_') {
                    names.insert(alias.clone());
                }
            }
            for imp in &parsed.extraction.imports {
                for (orig, alias) in &imp.names {
                    if orig != "*" {
                        let b = alias.as_deref().unwrap_or(orig.as_str());
                        if !b.starts_with('_') {
                            names.insert(b.to_string());
                        }
                    }
                }
            }
            names
        }
    };

    for name in candidate_names {
        let mut visited = BTreeSet::new();
        let res = resolve_module_export(files, mod_index, target_rel_path, &name, 0, &mut visited);
        if !matches!(res, ExportLookup::NotFound) {
            out.insert(name, res);
        }
    }
    out
}

#[derive(Debug, Clone)]
struct FileBindingEnv {
    imports: BTreeMap<String, LocalNameTarget>,
}

#[allow(clippy::too_many_arguments)]
fn resolve_import_env(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    module_node_key: &str,
    edges: &mut BTreeSet<IrEdge>,
    unresolved: &mut BTreeSet<UnresolvedReference>,
    forward_file_deps: &mut BTreeSet<String>,
    unresolved_module_deps: &mut BTreeSet<String>,
) -> FileBindingEnv {
    let mut imports: BTreeMap<String, LocalNameTarget> = BTreeMap::new();
    let mut wildcard_sources: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for imp in &parsed.extraction.imports {
        if imp.module.is_none() && imp.relative_level == 0 {
            for (orig, alias) in &imp.names {
                let bound = alias
                    .as_deref()
                    .unwrap_or_else(|| orig.split('.').next().unwrap_or(orig));
                if let Some(target_file) = mod_index.resolve_module(orig) {
                    if target_file != parsed.rel_path {
                        forward_file_deps.insert(target_file.to_string());
                    }
                    let dst_mod = format!("{target_file}::<module>#module");
                    edges.insert(IrEdge::new(
                        module_node_key,
                        dst_mod,
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::ExplicitImportModule,
                        &parsed.rel_path,
                        imp.line,
                        vec![orig.clone()],
                    ));
                    imports.insert(
                        bound.to_string(),
                        LocalNameTarget::Module {
                            rel_path: target_file.to_string(),
                            evidence_files: vec![target_file.to_string()],
                        },
                    );
                } else {
                    unresolved_module_deps.insert(orig.clone());
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.to_string()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: orig.clone(),
                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                    });
                }
            }
            continue;
        }

        let Some(base_mod) =
            resolve_import_module(&parsed.rel_path, imp.relative_level, imp.module.as_deref())
        else {
            for (orig, _) in &imp.names {
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(module_node_key.to_string()),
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
                module_node_key,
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
                    let exports = collect_public_exports(files, mod_index, base_file);
                    for (exp_name, lookup) in exports {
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
                                    module_node_key,
                                    canonical_key.clone(),
                                    RelationKind::ImportsFrom,
                                    EdgeProvenanceKind::WildcardImportResolution,
                                    &parsed.rel_path,
                                    imp.line,
                                    evidence_files.clone(),
                                ));
                                let cands = wildcard_sources.entry(exp_name.clone()).or_default();
                                cands.insert(canonical_key.clone());
                                if cands.len() > 1 {
                                    imports.insert(
                                        exp_name,
                                        LocalNameTarget::Ambiguous {
                                            candidates: cands.iter().cloned().collect(),
                                        },
                                    );
                                } else {
                                    if !evidence_files.contains(&base_file.to_string()) {
                                        evidence_files.insert(0, base_file.to_string());
                                    }
                                    imports.insert(
                                        exp_name,
                                        LocalNameTarget::Symbol {
                                            canonical_key,
                                            kind,
                                            provenance_override: Some(
                                                EdgeProvenanceKind::WildcardImportResolution,
                                            ),
                                            evidence_files,
                                        },
                                    );
                                }
                            }
                            ExportLookup::OrdinalTarget { candidates } => {
                                imports.insert(
                                    exp_name,
                                    LocalNameTarget::OrdinalTarget { candidates },
                                );
                            }
                            ExportLookup::Ambiguous { candidates } => {
                                imports.insert(
                                    exp_name,
                                    LocalNameTarget::Ambiguous { candidates },
                                );
                            }
                            _ => {}
                        }
                    }
                } else {
                    unresolved_module_deps.insert(base_mod.clone());
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.to_string()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: format!("{base_mod}.*"),
                        reason: UnresolvedRefReason::WildcardSourceUnavailable,
                    });
                }
                continue;
            }

            let bound = alias.as_deref().unwrap_or(orig.as_str()).to_string();
            let submod = format!("{base_mod}.{orig}");
            if let Some(sub_file) = mod_index.resolve_module(&submod) {
                if sub_file != parsed.rel_path {
                    forward_file_deps.insert(sub_file.to_string());
                }
                edges.insert(IrEdge::new(
                    module_node_key,
                    format!("{sub_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    sym_prov,
                    &parsed.rel_path,
                    imp.line,
                    vec![submod],
                ));
                imports.insert(
                    bound,
                    LocalNameTarget::Module {
                        rel_path: sub_file.to_string(),
                        evidence_files: vec![sub_file.to_string()],
                    },
                );
                continue;
            }

            let Some(base_file) = base_file_opt else {
                unresolved_module_deps.insert(base_mod.clone());
                unresolved_module_deps.insert(submod.clone());
                unresolved.insert(UnresolvedReference {
                    file: parsed.rel_path.clone(),
                    enclosing_symbol: Some(module_node_key.to_string()),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: submod,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
                continue;
            };

            let mut visited = BTreeSet::new();
            match resolve_module_export(files, mod_index, base_file, orig, 0, &mut visited) {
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
                        module_node_key,
                        canonical_key.clone(),
                        RelationKind::ImportsFrom,
                        edge_prov,
                        &parsed.rel_path,
                        imp.line,
                        evidence_files.clone(),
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
                    imports.insert(
                        bound,
                        LocalNameTarget::Symbol {
                            canonical_key,
                            kind,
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
                        module_node_key,
                        format!("{rel_path}::<module>#module"),
                        RelationKind::ImportsFrom,
                        edge_prov,
                        &parsed.rel_path,
                        imp.line,
                        evidence_files.clone(),
                    ));
                    imports.insert(
                        bound,
                        LocalNameTarget::Module {
                            rel_path,
                            evidence_files,
                        },
                    );
                }
                ExportLookup::OrdinalTarget { candidates } => {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.to_string()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: candidates.clone(),
                        },
                    });
                    imports.insert(bound, LocalNameTarget::OrdinalTarget { candidates });
                }
                ExportLookup::Ambiguous { candidates } => {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.to_string()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates: candidates.clone(),
                        },
                    });
                    imports.insert(bound, LocalNameTarget::Ambiguous { candidates });
                }
                ExportLookup::Cycle => {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.to_string()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::ReExportCycle,
                    });
                }
                ExportLookup::NotFound => {
                    unresolved_module_deps.insert(submod.clone());
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(module_node_key.to_string()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: submod,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    });
                }
            }
        }
    }

    FileBindingEnv { imports }
}

fn resolve_local_or_imported_name(
    parsed: &ParsedPythonFileIr,
    env: &FileBindingEnv,
    scope_id: usize,
    name: &str,
    byte_offset: usize,
) -> LocalNameTarget {
    match parsed
        .extraction
        .resolve_local_name_at_byte(scope_id, name, byte_offset)
    {
        NameResolution::Resolved(binding) => {
            if binding.kind == BindingKind::Import {
                return env
                    .imports
                    .get(name)
                    .cloned()
                    .unwrap_or(LocalNameTarget::Unbound);
            }
            if let Some(ref sk) = binding.symbol_key {
                if let Some((_, sym)) = find_symbol_in_file(parsed, sk) {
                    if sym.identity_stability
                        == crate::python::IdentityStability::SnapshotOrdinalOnly
                    {
                        return LocalNameTarget::OrdinalTarget {
                            candidates: vec![sk.clone()],
                        };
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
                    return LocalNameTarget::Symbol {
                        canonical_key: sk.clone(),
                        kind: sym.kind.clone(),
                        provenance_override: has_overloads
                            .then_some(EdgeProvenanceKind::OverloadImplementationDispatch),
                        evidence_files: vec![parsed.rel_path.clone()],
                    };
                }
            }
            // Local variable / parameter / alias — handled by type/call inference
            LocalNameTarget::Unbound
        }
        NameResolution::Ambiguous(bindings) => {
            let any_import = bindings.iter().any(|b| b.kind == BindingKind::Import);
            let candidates: Vec<String> = bindings
                .iter()
                .filter_map(|b| b.symbol_key.clone())
                .collect();
            if any_import && candidates.is_empty() {
                if let Some(t) = env.imports.get(name) {
                    return t.clone();
                }
            }
            if candidates
                .iter()
                .any(|c| jev_symbol::SymbolKey::from_canonical_string(c).is_some_and(|k| k.has_ordinal_discriminator()))
            {
                return LocalNameTarget::OrdinalTarget { candidates };
            }
            LocalNameTarget::Ambiguous {
                candidates: if candidates.is_empty() {
                    vec![name.to_string()]
                } else {
                    candidates
                },
            }
        }
        NameResolution::Unresolved(_) => {
            // Check module-level @overload + concrete implementation if scope resolution didn't link a single key
            if let Some(t) = env.imports.get(name) {
                return t.clone();
            }
            LocalNameTarget::Unbound
        }
    }
}

fn resolve_name_expr_to_target(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &FileBindingEnv,
    scope_id: usize,
    expr: &RawNameExpr,
    byte_offset: usize,
) -> LocalNameTarget {
    match expr {
        RawNameExpr::Simple(name) => {
            let res = resolve_local_or_imported_name(parsed, env, scope_id, name, byte_offset);
            if !matches!(res, LocalNameTarget::Unbound) {
                return res;
            }
            // Also check overload-coalesced top-level symbol in current file
            let top: Vec<&PythonSymbol> = parsed
                .extraction
                .symbols
                .iter()
                .filter(|s| s.container.is_none() && s.name == *name)
                .collect();
            if !top.is_empty() {
                if top.iter().any(|s| {
                    s.identity_stability == crate::python::IdentityStability::SnapshotOrdinalOnly
                }) {
                    return LocalNameTarget::OrdinalTarget {
                        candidates: top.iter().map(|s| s.key.to_canonical_string()).collect(),
                    };
                }
                let impls: Vec<&PythonSymbol> = top
                    .iter()
                    .copied()
                    .filter(|s| {
                        !s.decorators
                            .iter()
                            .any(|d| d == "overload" || d.ends_with(".overload"))
                    })
                    .collect();
                if impls.len() == 1 && top.len() > 1 {
                    return LocalNameTarget::Symbol {
                        canonical_key: impls[0].key.to_canonical_string(),
                        kind: impls[0].kind.clone(),
                        provenance_override: Some(
                            EdgeProvenanceKind::OverloadImplementationDispatch,
                        ),
                        evidence_files: vec![parsed.rel_path.clone()],
                    };
                }
            }
            LocalNameTarget::Unbound
        }
        RawNameExpr::Attribute {
            receiver_chain,
            attr,
        } => {
            let Some(head) = receiver_chain.first() else {
                return LocalNameTarget::Unbound;
            };
            let mut cur =
                resolve_local_or_imported_name(parsed, env, scope_id, head, byte_offset);
            for seg in receiver_chain.iter().skip(1) {
                match cur {
                    LocalNameTarget::Module { rel_path, .. } => {
                        let mut visited = BTreeSet::new();
                        cur = match resolve_module_export(
                            files, mod_index, &rel_path, seg, 0, &mut visited,
                        ) {
                            ExportLookup::Module {
                                rel_path,
                                evidence_files,
                                ..
                            } => LocalNameTarget::Module {
                                rel_path,
                                evidence_files,
                            },
                            ExportLookup::Symbol {
                                canonical_key,
                                kind,
                                via_reexport,
                                via_wildcard,
                                via_overload_impl,
                                evidence_files,
                            } => LocalNameTarget::Symbol {
                                canonical_key,
                                kind,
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
                            },
                            ExportLookup::OrdinalTarget { candidates } => {
                                LocalNameTarget::OrdinalTarget { candidates }
                            }
                            ExportLookup::Ambiguous { candidates } => {
                                LocalNameTarget::Ambiguous { candidates }
                            }
                            _ => LocalNameTarget::Unbound,
                        };
                    }
                    _ => return LocalNameTarget::Unbound,
                }
            }
            match cur {
                LocalNameTarget::Module {
                    rel_path,
                    mut evidence_files,
                } => {
                    let mut visited = BTreeSet::new();
                    match resolve_module_export(files, mod_index, &rel_path, attr, 0, &mut visited)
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
                                    evidence_files.push(ef);
                                }
                            }
                            LocalNameTarget::Symbol {
                                canonical_key,
                                kind,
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
                                    evidence_files.push(ef);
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
                        ExportLookup::Ambiguous { candidates } => {
                            LocalNameTarget::Ambiguous { candidates }
                        }
                        _ => LocalNameTarget::Unbound,
                    }
                }
                _ => LocalNameTarget::Unbound,
            }
        }
        RawNameExpr::Dynamic(_) => LocalNameTarget::Unbound,
    }
}

fn resolve_direct_bases_for_class(
    class_key: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
) -> Vec<(String, String)> {
    let Some((file_part, _)) = class_key.split_once("::") else {
        return Vec::new();
    };
    let Some(entry) = files.get(file_part) else {
        return Vec::new();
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
    );

    let mut out = Vec::new();
    for base in parsed.base_sites.iter().filter(|b| b.class_key == class_key) {
        if let LocalNameTarget::Symbol {
            canonical_key,
            kind,
            ..
        } = resolve_name_expr_to_target(
            parsed,
            files,
            mod_index,
            &env,
            base.enclosing_scope_id,
            &base.base_expr,
            base.byte_offset,
        ) {
            if kind == "class" {
                let bfile = canonical_key
                    .split_once("::")
                    .map(|(f, _)| f.to_string())
                    .unwrap_or_default();
                out.push((canonical_key, bfile));
            }
        }
    }
    out
}

enum MethodLookup {
    Found {
        method_key: String,
        inherited: bool,
        evidence_files: Vec<String>,
    },
    OrdinalTarget {
        candidates: Vec<String>,
    },
    Ambiguous {
        candidates: Vec<String>,
    },
    NotFound,
}

fn lookup_class_method(
    class_key: &str,
    method_name: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
) -> MethodLookup {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(class_key.to_string());
    queue.push_back((class_key.to_string(), false, Vec::<String>::new()));

    while let Some((cur_cls, is_inherited, mut ev_files)) = queue.pop_front() {
        if let Some((cls_parsed, cls_sym)) = find_symbol_in_workspace(files, &cur_cls) {
            if !ev_files.contains(&cls_parsed.rel_path) {
                ev_files.push(cls_parsed.rel_path.clone());
            }
            let expected_container = match &cls_sym.container {
                Some(c) => format!("{c}.{}", cls_sym.name),
                None => cls_sym.name.clone(),
            };
            let methods: Vec<&PythonSymbol> = cls_parsed
                .extraction
                .symbols
                .iter()
                .filter(|s| {
                    s.kind == "method"
                        && s.container.as_deref() == Some(expected_container.as_str())
                        && s.name == method_name
                })
                .collect();
            if !methods.is_empty() {
                if methods.iter().any(|s| {
                    s.identity_stability == crate::python::IdentityStability::SnapshotOrdinalOnly
                }) {
                    return MethodLookup::OrdinalTarget {
                        candidates: methods.iter().map(|s| s.key.to_canonical_string()).collect(),
                    };
                }
                let impls: Vec<&PythonSymbol> = methods
                    .iter()
                    .copied()
                    .filter(|s| {
                        !s.decorators
                            .iter()
                            .any(|d| d == "overload" || d.ends_with(".overload"))
                    })
                    .collect();
                if methods.len() == 1 {
                    return MethodLookup::Found {
                        method_key: methods[0].key.to_canonical_string(),
                        inherited: is_inherited,
                        evidence_files: ev_files,
                    };
                }
                if impls.len() == 1 {
                    return MethodLookup::Found {
                        method_key: impls[0].key.to_canonical_string(),
                        inherited: is_inherited,
                        evidence_files: ev_files,
                    };
                }
                return MethodLookup::Ambiguous {
                    candidates: methods.iter().map(|s| s.key.to_canonical_string()).collect(),
                };
            }

            for (base_key, _) in resolve_direct_bases_for_class(&cur_cls, files, mod_index) {
                if visited.insert(base_key.clone()) {
                    queue.push_back((base_key, true, ev_files.clone()));
                }
            }
        }
    }

    MethodLookup::NotFound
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
    env: &FileBindingEnv,
    scope_id: usize,
    byte_offset: usize,
) -> InferredClass {
    let trimmed = ann_str.trim();
    if is_builtin_python_name(trimmed) {
        return InferredClass::Builtin;
    }
    let expr = if let Some((head, _)) = trimmed.split_once('[') {
        let h = head.trim();
        if is_builtin_python_name(h) {
            return InferredClass::Builtin;
        }
        RawNameExpr::Simple(h.to_string())
    } else if trimmed.contains('.') {
        let parts: Vec<String> = trimmed.split('.').map(|s| s.trim().to_string()).collect();
        if parts.len() >= 2 {
            RawNameExpr::Attribute {
                receiver_chain: parts[..parts.len() - 1].to_vec(),
                attr: parts.last().unwrap().clone(),
            }
        } else {
            RawNameExpr::Simple(trimmed.to_string())
        }
    } else {
        RawNameExpr::Simple(trimmed.to_string())
    };
    match resolve_name_expr_to_target(parsed, files, mod_index, env, scope_id, &expr, byte_offset) {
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
        _ => InferredClass::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn infer_callee_return_class(
    callee_target_key: &str,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> InferredClass {
    if depth > MAX_INFER_DEPTH || !visited.insert(callee_target_key.to_string()) {
        return InferredClass::Unknown;
    }
    let Some((target_parsed, target_sym)) = find_symbol_in_workspace(files, callee_target_key)
    else {
        return InferredClass::Unknown;
    };
    if target_sym.kind == "class" {
        return InferredClass::Class {
            class_key: callee_target_key.to_string(),
            provenance: EdgeProvenanceKind::ConstructorBindingMethodDispatch,
            evidence_files: vec![target_parsed.rel_path.clone()],
        };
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
    );
    let fn_scope_id = target_parsed
        .extraction
        .scopes
        .iter()
        .find(|sc| {
            sc.name == target_sym.name
                && sc.start_line <= target_sym.start_line
                && sc.end_line >= target_sym.end_line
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
        ) {
            if !evidence_files.contains(&target_parsed.rel_path) {
                evidence_files.insert(0, target_parsed.rel_path.clone());
            }
            return InferredClass::Class {
                class_key,
                provenance: EdgeProvenanceKind::ReturnTypeMethodDispatch,
                evidence_files,
            };
        }
    }

    // 2. Unannotated return expressions in function body (e.g. `return ImplA()` or `h = ImplA(); return h`)
    let mut classes = BTreeSet::new();
    let mut ev_files = vec![target_parsed.rel_path.clone()];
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
                    ) {
                        classes.insert(class_key);
                        for ef in evidence_files {
                            if !ev_files.contains(&ef) {
                                ev_files.push(ef);
                            }
                        }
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
                    ) {
                        classes.insert(class_key);
                        for ef in evidence_files {
                            if !ev_files.contains(&ef) {
                                ev_files.push(ef);
                            }
                        }
                    }
                }
                RawReturnExpr::NoneLiteral | RawReturnExpr::Other => {}
            }
        }
    }
    if classes.len() == 1 {
        return InferredClass::Class {
            class_key: classes.into_iter().next().unwrap(),
            provenance: EdgeProvenanceKind::InferredReturnCalleeMethodDispatch,
            evidence_files: ev_files,
        };
    }
    if classes.len() > 1 {
        return InferredClass::Ambiguous(classes.into_iter().collect());
    }
    InferredClass::Unknown
}

#[allow(clippy::too_many_arguments)]
fn infer_call_expr_return_class(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &FileBindingEnv,
    scope_id: usize,
    callee: &RawCalleeExpr,
    byte_offset: usize,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Option<InferredClass> {
    match callee {
        RawCalleeExpr::Simple(name) => {
            if is_builtin_python_name(name) {
                return Some(InferredClass::Builtin);
            }
            let expr = RawNameExpr::Simple(name.clone());
            match resolve_name_expr_to_target(
                parsed, files, mod_index, env, scope_id, &expr, byte_offset,
            ) {
                LocalNameTarget::Symbol { canonical_key, .. } => Some(
                    infer_callee_return_class(&canonical_key, files, mod_index, depth + 1, visited),
                ),
                LocalNameTarget::Ambiguous { candidates } => {
                    Some(InferredClass::Ambiguous(candidates))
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
            ) {
                return Some(infer_callee_return_class(
                    &canonical_key,
                    files,
                    mod_index,
                    depth + 1,
                    visited,
                ));
            }
            None
        }
        RawCalleeExpr::SuperAttribute { .. } | RawCalleeExpr::Dynamic(_) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn infer_local_var_class(
    parsed: &ParsedPythonFileIr,
    files: &BTreeMap<String, FileIrCacheEntry>,
    mod_index: &ModuleIndex,
    env: &FileBindingEnv,
    scope_id: usize,
    var_name: &str,
    byte_offset: usize,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> InferredClass {
    if depth > MAX_INFER_DEPTH {
        return InferredClass::Unknown;
    }
    match parsed
        .extraction
        .resolve_local_name_at_byte(scope_id, var_name, byte_offset)
    {
        NameResolution::Resolved(b) => {
            if let Some(ref th) = b.type_hint {
                return infer_annotation_class(
                    th,
                    parsed,
                    files,
                    mod_index,
                    env,
                    scope_id,
                    b.defined_byte,
                );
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
                ) {
                    return res;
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
    }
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
    );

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

        if let RawNameExpr::Simple(ref s) = base.base_expr {
            if is_builtin_python_name(s) {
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
                    ) {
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
        }

        match resolve_name_expr_to_target(
            parsed,
            files,
            mod_index,
            &env,
            base.enclosing_scope_id,
            &base.base_expr,
            base.byte_offset,
        ) {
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
            LocalNameTarget::Module { .. } | LocalNameTarget::Unbound => {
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
            ) {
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
        if let RawNameExpr::Simple(ref s) = rsite.target {
            if is_builtin_python_name(s) {
                continue;
            }
        }
        if let LocalNameTarget::Symbol {
            canonical_key,
            provenance_override,
            evidence_files,
            ..
        } = resolve_name_expr_to_target(
            parsed,
            files,
            mod_index,
            &env,
            rsite.scope_id,
            &rsite.target,
            rsite.byte_offset,
        ) {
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
                if is_builtin_python_name(name) {
                    continue;
                }
                let expr = RawNameExpr::Simple(name.clone());
                match resolve_name_expr_to_target(
                    parsed,
                    files,
                    mod_index,
                    &env,
                    csite.scope_id,
                    &expr,
                    csite.byte_offset,
                ) {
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
                            Some(p) => p,
                            None if env.imports.contains_key(name) => {
                                EdgeProvenanceKind::ImportedDirectCall
                            }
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
                    LocalNameTarget::Module { .. } | LocalNameTarget::Unbound => {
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
                                    && r.line == b.defined_line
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
                                ) {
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
                let mut found = None;
                let mut amb = None;
                let mut ord = None;
                for (base_key, _) in resolve_direct_bases_for_class(&cls_key, files, mod_index) {
                    match lookup_class_method(&base_key, attr, files, mod_index) {
                        MethodLookup::Found {
                            method_key,
                            evidence_files,
                            ..
                        } => {
                            found = Some((method_key, evidence_files));
                            break;
                        }
                        MethodLookup::OrdinalTarget { candidates } => {
                            ord = Some(candidates);
                            break;
                        }
                        MethodLookup::Ambiguous { candidates } => {
                            amb = Some(candidates);
                            break;
                        }
                        MethodLookup::NotFound => {}
                    }
                }
                if let Some((method_key, evidence_files)) = found {
                    for ef in &evidence_files {
                        if ef != &parsed.rel_path {
                            forward_file_deps.insert(ef.clone());
                        }
                    }
                    edges.insert(IrEdge::new(
                        &csite.enclosing_symbol,
                        method_key,
                        RelationKind::Calls,
                        EdgeProvenanceKind::SuperMethodDispatch,
                        &parsed.rel_path,
                        csite.line,
                        evidence_files,
                    ));
                } else if let Some(candidates) = ord {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                        line: csite.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: csite.raw_text.clone(),
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates },
                    });
                } else if let Some(candidates) = amb {
                    unresolved.insert(UnresolvedReference {
                        file: parsed.rel_path.clone(),
                        enclosing_symbol: Some(csite.enclosing_symbol.clone()),
                        line: csite.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: csite.raw_text.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                    });
                } else {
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
                ) {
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
                            match lookup_class_method(&cls_key, attr, files, mod_index) {
                                MethodLookup::Found {
                                    method_key,
                                    inherited,
                                    evidence_files,
                                } => {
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
                                MethodLookup::OrdinalTarget { candidates } => {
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
                                MethodLookup::Ambiguous { candidates } => {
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
                                MethodLookup::NotFound => {}
                            }
                        } else if receiver_chain.len() == 2 {
                            let sattr = &receiver_chain[1];
                            if let Some(bindings) = parsed.self_attr_bindings.get(&cls_key) {
                                if let Some(sb) = bindings.iter().rfind(|b| &b.attr_name == sattr) {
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
                                            csite.scope_id,
                                            th,
                                            csite.byte_offset,
                                        ) {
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
                                            csite.scope_id,
                                            ic,
                                            csite.byte_offset,
                                            0,
                                            &mut visited,
                                        ) {
                                            inferred = ic_res;
                                        }
                                    } else if let Some(ref iname) = sb.inferred_name {
                                        inferred = infer_local_var_class(
                                            parsed,
                                            files,
                                            mod_index,
                                            &env,
                                            csite.scope_id,
                                            iname,
                                            csite.byte_offset,
                                            0,
                                            &mut visited,
                                        );
                                    }
                                    if let InferredClass::Class {
                                        class_key,
                                        provenance,
                                        mut evidence_files,
                                    } = inferred
                                    {
                                        if let MethodLookup::Found {
                                            method_key,
                                            evidence_files: m_ev,
                                            ..
                                        } = lookup_class_method(&class_key, attr, files, mod_index)
                                        {
                                            for ef in m_ev {
                                                if !evidence_files.contains(&ef) {
                                                    evidence_files.push(ef);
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
                    ) {
                        InferredClass::Builtin => continue,
                        InferredClass::Class {
                            class_key,
                            provenance,
                            mut evidence_files,
                        } => match lookup_class_method(&class_key, attr, files, mod_index) {
                            MethodLookup::Found {
                                method_key,
                                inherited,
                                evidence_files: m_ev,
                            } => {
                                for ef in m_ev {
                                    if !evidence_files.contains(&ef) {
                                        evidence_files.push(ef);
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
                            MethodLookup::OrdinalTarget { candidates } => {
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
                            MethodLookup::Ambiguous { candidates } => {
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
                            MethodLookup::NotFound => {}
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

    ResolvedFileIr {
        summary,
        nodes,
        edges,
        unresolved_references: unresolved,
        forward_file_deps,
        unresolved_module_deps,
    }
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

fn assemble_graph_ir(files: &BTreeMap<String, FileIrCacheEntry>) -> GraphIr {
    let mut ir = GraphIr::default();
    let mut deps = ReverseDependencyIndex::default();

    for (rel_path, entry) in files {
        ir.files
            .insert(rel_path.clone(), entry.resolved.summary.clone());
        for node in &entry.resolved.nodes {
            ir.nodes.insert(node.canonical_key.clone(), node.clone());
        }
        ir.edges.extend(entry.resolved.edges.iter().cloned());
        ir.unresolved_references
            .extend(entry.resolved.unresolved_references.iter().cloned());

        if !entry.resolved.forward_file_deps.is_empty() {
            deps.forward_deps
                .insert(rel_path.clone(), entry.resolved.forward_file_deps.clone());
        }
        for missing_mod in &entry.resolved.unresolved_module_deps {
            deps.unresolved_module_waiters
                .entry(missing_mod.clone())
                .or_default()
                .insert(rel_path.clone());
        }
    }

    deps.rebuild_from_forward();
    ir.dependencies = deps;
    ir
}

fn verify_p1_ir_01_postcondition(
    old_deps: &ReverseDependencyIndex,
    approx_body_changed_files: &BTreeSet<String>,
    current_files: &BTreeMap<String, FileIrCacheEntry>,
    report: &IncrementalUpdateReport,
) -> Result<(), IrInvariantError> {
    for changed in approx_body_changed_files {
        for dep in old_deps.transitive_dependents(changed) {
            if current_files.contains_key(&dep) && !report.reresolved_files.contains(&dep) {
                return Err(IrInvariantError::ConservativeInvalidationViolated {
                    changed_file: changed.clone(),
                    missed_dependent: dep,
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct PythonGraphBuilder {
    files: BTreeMap<String, FileIrCacheEntry>,
    graph: GraphIr,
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
        let mut parsed_map = BTreeMap::new();
        for (raw_path, bytes) in sources {
            let norm = normalize_rel_path(raw_path);
            let parsed = parse_python_file_ir(&norm, bytes);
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
        Ok(Self {
            files: resolved_map,
            graph,
        })
    }

    pub fn build_full_from_dir(root: &Path) -> Result<Self, IrInvariantError> {
        let sources = collect_python_sources(root);
        Self::build_full_from_map(&sources)
    }

    pub fn apply_changes(
        &mut self,
        updated: &BTreeMap<String, Vec<u8>>,
        deleted: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        let old_deps = self.graph.dependencies.clone();
        let mut report = IncrementalUpdateReport::default();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut dirty_resolve: BTreeSet<String> = BTreeSet::new();
        let mut approx_body_changed: BTreeSet<String> = BTreeSet::new();
        let mut rev_invalidate_seeds: BTreeSet<String> = BTreeSet::new();
        let mut added_module_keys: BTreeSet<String> = BTreeSet::new();

        for raw_del in deleted {
            let norm = normalize_rel_path(raw_del);
            if self.files.remove(&norm).is_some() {
                report.removed_files.insert(norm.clone());
                rev_invalidate_seeds.insert(norm);
            }
        }

        for (raw_path, bytes) in updated {
            let norm = normalize_rel_path(raw_path);
            let new_hash = hex::encode(blake3::hash(bytes).as_bytes());
            if let Some(existing) = self.files.get(&norm) {
                if existing.parsed.content_blake3 == new_hash {
                    continue;
                }
                let new_parsed = parse_python_file_ir(&norm, bytes);
                report.reparsed_files.insert(norm.clone());
                dirty_resolve.insert(norm.clone());

                let mut reasons = evaluate_reverse_invalidation(&existing.resolved.summary, &new_parsed);
                if reasons.contains(&InvalidationReason::ConservativeApproximateMetadata) {
                    report.conservative_fallback_triggered = true;
                    approx_body_changed.insert(norm.clone());
                }
                if !reasons.is_empty() {
                    rev_invalidate_seeds.insert(norm.clone());
                }
                reasons.insert(InvalidationReason::FileContentChanged);
                invalidation_map.entry(norm.clone()).or_default().extend(reasons);

                let placeholder = existing.resolved.clone();
                self.files.insert(
                    norm,
                    FileIrCacheEntry {
                        parsed: new_parsed,
                        resolved: placeholder,
                    },
                );
            } else {
                let new_parsed = parse_python_file_ir(&norm, bytes);
                report.reparsed_files.insert(norm.clone());
                dirty_resolve.insert(norm.clone());
                added_module_keys.extend(module_keys_for_file(&norm));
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
                };
                self.files.insert(
                    norm,
                    FileIrCacheEntry {
                        parsed: new_parsed,
                        resolved: placeholder,
                    },
                );
            }
        }

        // Transitive reverse-dependency invalidation
        for seed in &rev_invalidate_seeds {
            for dep in old_deps.transitive_dependents(seed) {
                if self.files.contains_key(&dep) {
                    dirty_resolve.insert(dep.clone());
                    invalidation_map
                        .entry(dep)
                        .or_default()
                        .insert(InvalidationReason::TransitiveReverseDependent);
                }
            }
        }

        // Wake up files waiting on newly added modules
        for waiter in old_deps.waiters_for_modules(&added_module_keys) {
            if self.files.contains_key(&waiter) {
                dirty_resolve.insert(waiter.clone());
                invalidation_map
                    .entry(waiter)
                    .or_default()
                    .insert(InvalidationReason::MissingModuleAppeared);
            }
        }

        let mod_index = ModuleIndex::from_files(&self.files);
        let snapshot = self.files.clone();
        for path in self.files.keys().cloned().collect::<Vec<_>>() {
            if dirty_resolve.contains(&path) {
                if let Some(entry) = self.files.get_mut(&path) {
                    entry.resolved = resolve_file(&entry.parsed, &snapshot, &mod_index);
                }
                report.reresolved_files.insert(path);
            } else {
                report.unchanged_reused_files.insert(path);
            }
        }

        report.invalidations = invalidation_map
            .into_iter()
            .map(|(file, reasons)| FileInvalidationRecord { file, reasons })
            .collect();

        verify_p1_ir_01_postcondition(&old_deps, &approx_body_changed, &self.files, &report)?;
        self.graph = assemble_graph_ir(&self.files);
        self.graph.validate_invariants()?;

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
