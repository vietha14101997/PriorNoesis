use crate::ast_v2::{
    ast_v2_metadata_compatible, compute_python_ast_v2, has_parse_error_in_subtree_or_scope,
    is_python_docstring_stmt, AST_V2_NORMALIZER_VER, PYTHON_GRAMMAR_EPOCH,
};
use crate::FileCapability;
use jev_symbol::{
    AnchorState, Fingerprint, ResolveError, ResolvedSymbol, SymbolKey, SymbolResolver,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use tree_sitter::{Node, Parser};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBinding {
    pub name: String,
    pub kind: BindingKind,
    pub type_hint: Option<String>,
    pub inferred_call: Option<String>,
    pub defined_line: u32,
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
    pub bindings: Vec<LocalBinding>,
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
    pub return_annotation: Option<String>,
    pub base_classes: Vec<String>,
    pub docstring: Option<String>,
    pub start_line: u32,
    pub end_line: u32,
    pub start_byte: usize,
    pub end_byte: usize,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
    pub resolution_fp: String,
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

impl PythonFileExtraction {
    /// True Python LEGB scope lookup: checks `scope_id`, then walks parent scopes
    /// skipping any intermediate `ScopeKind::Class` scope (methods do not close over class bodies).
    pub fn resolve_local_name(&self, scope_id: usize, name: &str) -> Option<&LocalBinding> {
        let start = self.scopes.get(scope_id)?;
        if let Some(hit) = start.bindings.iter().rev().find(|b| b.name == name) {
            return Some(hit);
        }
        let mut cur_parent = start.parent;
        while let Some(pid) = cur_parent {
            let scope = self.scopes.get(pid)?;
            if scope.kind != ScopeKind::Class {
                if let Some(hit) = scope.bindings.iter().rev().find(|b| b.name == name) {
                    return Some(hit);
                }
            }
            cur_parent = scope.parent;
        }
        None
    }
}

fn node_text(node: Node<'_>, source: &[u8]) -> String {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .to_string()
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
    for prefix in ["r", "u", "b", "f", "fr", "rf", "br", "rb", "R", "U", "B", "F"] {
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
        if is_python_docstring_stmt(child) {
            let raw = node_text(child.named_child(0)?, source);
            let cleaned = strip_string_quotes(&raw);
            return (!cleaned.is_empty()).then_some(cleaned);
        }
        break;
    }
    None
}

fn extract_parameters(params_node: Node<'_>, source: &[u8]) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut cursor = params_node.walk();
    for child in params_node.named_children(&mut cursor) {
        match child.kind() {
            "identifier" => {
                out.push((node_text(child, source), None));
            }
            "typed_parameter" => {
                let mut pname = String::new();
                let mut ptype = child
                    .child_by_field_name("type")
                    .map(|t| node_text(t, source).trim().to_string());
                let mut c2 = child.walk();
                for sub in child.named_children(&mut c2) {
                    if sub.kind() == "identifier" && pname.is_empty() {
                        pname = node_text(sub, source);
                    } else if sub.kind() == "type" && ptype.is_none() {
                        ptype = Some(node_text(sub, source).trim().to_string());
                    }
                }
                if !pname.is_empty() {
                    out.push((pname, ptype));
                }
            }
            "default_parameter" | "typed_default_parameter" => {
                let pname = child
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source))
                    .unwrap_or_default();
                let ptype = child
                    .child_by_field_name("type")
                    .map(|t| node_text(t, source).trim().to_string());
                if !pname.is_empty() {
                    out.push((pname, ptype));
                }
            }
            "list_splat_pattern" | "dictionary_splat_pattern" => {
                let raw = node_text(child, source);
                let clean = raw.trim_start_matches('*').trim().to_string();
                if !clean.is_empty() {
                    out.push((clean, None));
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_return_callee_hints(block_node: Node<'_>, source: &[u8]) -> Vec<String> {
    fn walk_stmt(node: Node<'_>, source: &[u8], out: &mut Vec<String>) {
        // Do not descend into nested function/class definitions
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

fn compute_resolution_fp(
    kind: &str,
    qualified_name: &str,
    decorators: &[String],
    parameters: &[String],
    return_annotation: Option<&str>,
    base_classes: &[String],
    return_hints: &[String],
) -> String {
    let mut h = blake3::Hasher::new();
    for part in [kind, qualified_name, return_annotation.unwrap_or("")] {
        h.update(&(part.len() as u32).to_le_bytes());
        h.update(part.as_bytes());
    }
    for slice in [decorators, parameters, base_classes, return_hints] {
        h.update(&(slice.len() as u32).to_le_bytes());
        for item in slice {
            h.update(&(item.len() as u32).to_le_bytes());
            h.update(item.as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

struct Extractor<'a> {
    rel_path: &'a str,
    source: &'a [u8],
    symbols: Vec<PythonSymbol>,
    imports: Vec<PythonImport>,
    scopes: Vec<PythonScope>,
    container_stack: Vec<(String, ScopeKind)>,
    scope_stack: Vec<usize>,
}

impl<'a> Extractor<'a> {
    fn current_scope_id(&self) -> usize {
        *self.scope_stack.last().unwrap_or(&0)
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

    fn push_binding(&mut self, binding: LocalBinding) {
        let sid = self.current_scope_id();
        if let Some(scope) = self.scopes.get_mut(sid) {
            scope.bindings.push(binding);
        }
    }

    fn walk_block_or_module(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "decorated_definition" => self.visit_decorated(child),
                "class_definition" => self.visit_class(child, child, Vec::new()),
                "function_definition" => self.visit_function(child, child, Vec::new()),
                "import_statement" => self.visit_import(child),
                "import_from_statement" => self.visit_import_from(child),
                "expression_statement" => self.visit_expr_stmt(child),
                "if_statement" | "for_statement" | "while_statement" | "try_statement"
                | "with_statement" | "match_statement" | "elif_clause" | "else_clause"
                | "except_clause" | "finally_clause" | "case_clause" | "block" => {
                    self.walk_block_or_module(child);
                }
                _ => {}
            }
        }
    }

    fn visit_decorated(&mut self, dec_node: Node<'_>) {
        let mut decorators = Vec::new();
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
                self.visit_class(def_node, dec_node, decorators);
            } else {
                self.visit_function(def_node, dec_node, decorators);
            }
        }
    }

    fn visit_class(&mut self, cls_node: Node<'_>, span_node: Node<'_>, decorators: Vec<String>) {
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
            &decorators,
            &[],
            None,
            &base_classes,
            &[],
        );

        let start_line = (span_node.start_position().row + 1) as u32;
        let end_line = (span_node.end_position().row + 1) as u32;

        self.push_binding(LocalBinding {
            name: name.clone(),
            kind: BindingKind::Class,
            type_hint: None,
            inferred_call: None,
            defined_line: start_line,
            symbol_key: Some(key.to_canonical_string()),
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
            return_annotation: None,
            base_classes,
            docstring,
            start_line,
            end_line,
            start_byte: span_node.start_byte(),
            end_byte: span_node.end_byte(),
            has_parse_error,
            fingerprint,
            resolution_fp,
        });

        let new_scope_id = self.scopes.len();
        self.scopes.push(PythonScope {
            id: new_scope_id,
            parent: Some(self.current_scope_id()),
            kind: ScopeKind::Class,
            name: name.clone(),
            start_line,
            end_line,
            bindings: Vec::new(),
        });
        self.container_stack.push((name, ScopeKind::Class));
        self.scope_stack.push(new_scope_id);

        if let Some(b) = body_node {
            self.walk_block_or_module(b);
        }

        self.scope_stack.pop();
        self.container_stack.pop();
    }

    fn visit_function(&mut self, fn_node: Node<'_>, span_node: Node<'_>, decorators: Vec<String>) {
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

        let param_pairs = fn_node
            .child_by_field_name("parameters")
            .map(|p| extract_parameters(p, self.source))
            .unwrap_or_default();
        let parameters: Vec<String> = param_pairs.iter().map(|(n, _)| n.clone()).collect();
        let return_annotation = fn_node
            .child_by_field_name("return_type")
            .map(|r| node_text(r, self.source).trim().to_string())
            .filter(|s| !s.is_empty());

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
            &decorators,
            &parameters,
            return_annotation.as_deref(),
            &[],
            &return_hints,
        );

        let start_line = (span_node.start_position().row + 1) as u32;
        let end_line = (span_node.end_position().row + 1) as u32;

        self.push_binding(LocalBinding {
            name: name.clone(),
            kind: BindingKind::Function,
            type_hint: return_annotation.clone(),
            inferred_call: None,
            defined_line: start_line,
            symbol_key: Some(key.to_canonical_string()),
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
            return_annotation,
            base_classes: Vec::new(),
            docstring,
            start_line,
            end_line,
            start_byte: span_node.start_byte(),
            end_byte: span_node.end_byte(),
            has_parse_error,
            fingerprint,
            resolution_fp,
        });

        let new_scope_id = self.scopes.len();
        let mut bindings = Vec::new();
        for (pname, ptype) in param_pairs {
            bindings.push(LocalBinding {
                name: pname,
                kind: BindingKind::Parameter,
                type_hint: ptype,
                inferred_call: None,
                defined_line: start_line,
                symbol_key: None,
            });
        }
        self.scopes.push(PythonScope {
            id: new_scope_id,
            parent: Some(self.current_scope_id()),
            kind: ScopeKind::Function,
            name: name.clone(),
            start_line,
            end_line,
            bindings,
        });
        self.container_stack.push((name, ScopeKind::Function));
        self.scope_stack.push(new_scope_id);

        if let Some(b) = body_node {
            self.walk_block_or_module(b);
        }

        self.scope_stack.pop();
        self.container_stack.pop();
    }

    fn visit_import(&mut self, node: Node<'_>) {
        let line = (node.start_position().row + 1) as u32;
        let mut names = Vec::new();
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            match ch.kind() {
                "dotted_name" => {
                    let mod_name = node_text(ch, self.source);
                    let bound = mod_name.split('.').next().unwrap_or(&mod_name).to_string();
                    names.push((mod_name.clone(), None));
                    self.push_binding(LocalBinding {
                        name: bound,
                        kind: BindingKind::Import,
                        type_hint: None,
                        inferred_call: None,
                        defined_line: line,
                        symbol_key: None,
                    });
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
                        self.push_binding(LocalBinding {
                            name: bound,
                            kind: BindingKind::Import,
                            type_hint: None,
                            inferred_call: None,
                            defined_line: line,
                            symbol_key: None,
                        });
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
                    self.push_binding(LocalBinding {
                        name: item,
                        kind: BindingKind::Import,
                        type_hint: None,
                        inferred_call: None,
                        defined_line: line,
                        symbol_key: None,
                    });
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
                        self.push_binding(LocalBinding {
                            name: bound,
                            kind: BindingKind::Import,
                            type_hint: None,
                            inferred_call: None,
                            defined_line: line,
                            symbol_key: None,
                        });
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

    fn visit_expr_stmt(&mut self, expr_stmt: Node<'_>) {
        let mut cursor = expr_stmt.walk();
        for ch in expr_stmt.named_children(&mut cursor) {
            if ch.kind() == "assignment" {
                let line = (ch.start_position().row + 1) as u32;
                let left = ch.child_by_field_name("left");
                let right = ch.child_by_field_name("right");
                let type_hint = ch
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
                        if !name.is_empty() {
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
                                symbol_key: None,
                            });
                        }
                    }
                }
            }
        }
    }
}

fn disambiguate_duplicate_symbols(symbols: &mut [PythonSymbol]) {
    let mut counts: HashMap<(Option<String>, String, String), usize> = HashMap::new();
    for sym in symbols.iter() {
        let k = (sym.container.clone(), sym.name.clone(), sym.kind.clone());
        *counts.entry(k).or_insert(0) += 1;
    }

    let mut seen_sigs: HashMap<String, usize> = HashMap::new();
    for sym in symbols.iter_mut() {
        let k = (sym.container.clone(), sym.name.clone(), sym.kind.clone());
        if counts.get(&k).copied().unwrap_or(0) > 1 {
            let mut h = blake3::Hasher::new();
            for d in &sym.decorators {
                h.update(d.as_bytes());
                h.update(b"|");
            }
            for p in &sym.parameters {
                h.update(p.as_bytes());
                h.update(b",");
            }
            h.update(b"->");
            h.update(sym.return_annotation.as_deref().unwrap_or("").as_bytes());
            let base_sig = hex::encode(&h.finalize().as_bytes()[..4]);
            let dup_idx = {
                let entry = seen_sigs.entry(format!("{}:{}:{}", sym.qualified_name, sym.kind, base_sig)).or_insert(0);
                let cur = *entry;
                *entry += 1;
                cur
            };
            sym.key.sig_hash = Some(if dup_idx == 0 {
                base_sig
            } else {
                format!("{base_sig}_{dup_idx}")
            });
        }
    }
}

pub fn extract_python_file(rel_path: &str, source_bytes: &[u8]) -> PythonFileExtraction {
    let mut parser = Parser::new();
    let lang = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&lang)
        .expect("tree-sitter-python ABI must load");

    let tree = parser.parse(source_bytes, None);
    let Some(tree) = tree else {
        return PythonFileExtraction {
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
        };
    };

    let root = tree.root_node();
    let parse_error_count = count_parse_errors(root);
    let total_lines = String::from_utf8_lossy(source_bytes).lines().count().max(1) as u32;

    let mut extractor = Extractor {
        rel_path,
        source: source_bytes,
        symbols: Vec::new(),
        imports: Vec::new(),
        scopes: vec![PythonScope {
            id: 0,
            parent: None,
            kind: ScopeKind::Module,
            name: "<module>".to_string(),
            start_line: 1,
            end_line: total_lines,
            bindings: Vec::new(),
        }],
        container_stack: Vec::new(),
        scope_stack: vec![0],
    };

    extractor.walk_block_or_module(root);
    disambiguate_duplicate_symbols(&mut extractor.symbols);

    let parse_status = if parse_error_count == 0 {
        ParseStatus::Ok
    } else if extractor.symbols.is_empty() && extractor.imports.is_empty() {
        ParseStatus::Failed
    } else {
        ParseStatus::PartialError
    };

    let has_any_error = has_parse_error_in_subtree_or_scope(root);
    let _ = has_any_error;

    PythonFileExtraction {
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
    }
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
        if matches.len() > 1 {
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
        if matches.len() > 1 {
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
