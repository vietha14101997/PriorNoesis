use crate::partition_driver::{count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::ResourceBudgetError;
use crate::ast_v2::{
    assign_sig_hashes_admitted, compute_ts_js_ast_v2, hash_canonical_ts_js_tokens,
    is_allowlisted_ts_js_pragma, AstV2Error, SigCandidate, TsJsAstContext,
    JAVASCRIPT_GRAMMAR_EPOCH, TYPESCRIPT_GRAMMAR_EPOCH,
};
use crate::ir::IrIdentityStability;
use crate::FileCapability;
use blake3::Hasher;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tree_sitter::{Language, Node, Parser, Tree};

static TS_JS_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static TS_JS_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsJsParseStats {
    pub parser_inits: u64,
    pub parse_calls: u64,
}

pub fn reset_ts_js_parse_stats() {
    TS_JS_PARSER_INITS.store(0, Ordering::SeqCst);
    TS_JS_PARSE_CALLS.store(0, Ordering::SeqCst);
}

pub fn ts_js_parse_stats() -> TsJsParseStats {
    TsJsParseStats {
        parser_inits: TS_JS_PARSER_INITS.load(Ordering::SeqCst),
        parse_calls: TS_JS_PARSE_CALLS.load(Ordering::SeqCst),
    }
}

#[derive(Default)]
pub struct TsJsParserCache {
    ts: Option<Parser>,
    tsx: Option<Parser>,
    js: Option<Parser>,
}

impl TsJsParserCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parser_for(&mut self, dialect: TsJsDialect) -> Result<&mut Parser, TsJsParseStatus> {
        let slot = match dialect {
            TsJsDialect::TypeScript => &mut self.ts,
            TsJsDialect::Tsx => &mut self.tsx,
            TsJsDialect::JavaScript => &mut self.js,
        };
        if slot.is_none() {
            let lang_obj = dialect
                .tree_sitter_language()
                .ok_or(TsJsParseStatus::UnsupportedLanguage)?;
            TS_JS_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
            let mut parser = Parser::new();
            if parser.set_language(&lang_obj).is_err() {
                return Err(TsJsParseStatus::Failed);
            }
            *slot = Some(parser);
        }
        Ok(slot.as_mut().expect("parser initialized"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsJsParseStatus {
    Ok,
    PartialError,
    Failed,
    UnsupportedLanguage,
}

impl TsJsParseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed | Self::UnsupportedLanguage => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsJsDialect {
    TypeScript,
    Tsx,
    JavaScript,
}

impl TsJsDialect {
    pub fn from_rel_path(rel_path: &str) -> Option<Self> {
        let low = rel_path.trim().to_ascii_lowercase();
        if low.ends_with(".tsx") {
            Some(Self::Tsx)
        } else if low.ends_with(".d.ts")
            || low.ends_with(".d.mts")
            || low.ends_with(".d.cts")
            || low.ends_with(".ts")
            || low.ends_with(".mts")
            || low.ends_with(".cts")
        {
            Some(Self::TypeScript)
        } else if low.ends_with(".js")
            || low.ends_with(".jsx")
            || low.ends_with(".mjs")
            || low.ends_with(".cjs")
        {
            Some(Self::JavaScript)
        } else {
            None
        }
    }

    pub const fn language_name(self) -> &'static str {
        match self {
            Self::TypeScript | Self::Tsx => "typescript",
            Self::JavaScript => "javascript",
        }
    }

    pub const fn grammar_epoch(self) -> u32 {
        match self {
            Self::TypeScript | Self::Tsx => TYPESCRIPT_GRAMMAR_EPOCH,
            Self::JavaScript => JAVASCRIPT_GRAMMAR_EPOCH,
        }
    }

    pub const fn call_graph_cap(self) -> &'static str {
        match self {
            Self::TypeScript | Self::Tsx => "typescript_ast_v2_cross_file",
            Self::JavaScript => "javascript_ast_v2_cross_file",
        }
    }

    pub fn tree_sitter_language(self) -> Option<Language> {
        match self {
            #[cfg(feature = "lang-typescript")]
            Self::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
            #[cfg(not(feature = "lang-typescript"))]
            Self::TypeScript => None,
            #[cfg(feature = "lang-typescript")]
            Self::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
            #[cfg(not(feature = "lang-typescript"))]
            Self::Tsx => None,
            #[cfg(feature = "lang-javascript")]
            Self::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
            #[cfg(not(feature = "lang-javascript"))]
            Self::JavaScript => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsJsSymbol {
    pub key: SymbolKey,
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
    pub is_exported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrepresentableTsJsSymbol {
    pub raw_name: String,
    pub container: Option<String>,
    pub kind: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsJsFileExtraction {
    pub rel_path: String,
    pub module_name: String,
    pub language: &'static str,
    pub parse_status: TsJsParseStatus,
    pub parse_error_count: u32,
    pub symbols: Vec<TsJsSymbol>,
    pub unrepresentable_symbols: Vec<UnrepresentableTsJsSymbol>,
    pub capability: FileCapability,
}

pub fn normalize_ts_js_rel_path(rel_path: &str) -> String {
    rel_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

pub fn module_name_from_ts_js_path(rel_path: &str) -> String {
    let norm = normalize_ts_js_rel_path(rel_path);
    let p = Path::new(&norm);
    let stem = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("module");
    let stripped = stem
        .strip_suffix(".d.ts")
        .or_else(|| stem.strip_suffix(".d.mts"))
        .or_else(|| stem.strip_suffix(".d.cts"))
        .or_else(|| stem.rsplit_once('.').map(|(a, _)| a))
        .unwrap_or(stem);
    stripped.to_string()
}

fn count_tree_errors(node: Node<'_>) -> u32 {
    let mut count = if node.is_error() || node.is_missing() {
        1
    } else {
        0
    };
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            count += count_tree_errors(cursor.node());
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    count
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn collect_directives(block_or_program: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = block_or_program.walk();
    for ch in block_or_program.children(&mut cursor) {
        if ch.kind() == "comment" {
            continue;
        }
        if ch.kind() != "expression_statement" {
            break;
        }
        let mut inner_c = ch.walk();
        let expr = ch
            .named_children(&mut inner_c)
            .find(|n| n.kind() != "comment");
        let Some(str_node) = expr else {
            break;
        };
        if str_node.kind() != "string" {
            break;
        }
        let raw = node_text(str_node, source).trim();
        let unquoted = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or("");
        if matches!(unquoted, "use strict" | "use client" | "use server") {
            out.push(unquoted.to_string());
        } else {
            break;
        }
    }
    out
}

fn collect_pragmas_from_comments(comments: &[Node<'_>], source: &[u8]) -> Vec<String> {
    comments
        .iter()
        .filter_map(|c| is_allowlisted_ts_js_pragma(node_text(*c, source)))
        .collect()
}

fn extract_jsdoc_from_comments(comments: &[Node<'_>], source: &[u8]) -> Option<String> {
    let last = comments.last()?;
    let raw = node_text(*last, source).trim();
    if !raw.starts_with("/**") {
        return None;
    }
    let body = raw
        .strip_prefix("/**")
        .and_then(|s| s.strip_suffix("*/"))
        .unwrap_or(raw);
    let cleaned_lines: Vec<String> = body
        .lines()
        .map(|l| l.trim().trim_start_matches('*').trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if cleaned_lines.is_empty() {
        None
    } else {
        Some(cleaned_lines.join("\n"))
    }
}

fn full_sig_for_ts_js(
    kind: &str,
    node: Node<'_>,
    source: &[u8],
    is_static: bool,
    is_async: bool,
) -> String {
    let mut h = Hasher::new();
    h.update(kind.as_bytes());
    h.update(&[is_static as u8, is_async as u8]);
    if let Some(tp) = node.child_by_field_name("type_parameters") {
        hash_canonical_ts_js_tokens(tp, source, &mut h);
    }
    if let Some(params) = node.child_by_field_name("parameters") {
        hash_canonical_ts_js_tokens(params, source, &mut h);
    }
    if let Some(ret) = node.child_by_field_name("return_type") {
        hash_canonical_ts_js_tokens(ret, source, &mut h);
    }
    if let Some(ty) = node.child_by_field_name("type") {
        hash_canonical_ts_js_tokens(ty, source, &mut h);
    }
    hex::encode(h.finalize().as_bytes())
}

struct PendingDecl {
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
    has_parse_error: bool,
    fingerprint: Option<Fingerprint>,
    docstring: Option<String>,
    is_exported: bool,
    full_sig: String,
}

pub(crate) const TS_JS_PENDING_DECL_UPPER_BYTES: usize = std::mem::size_of::<PendingDecl>()
    + std::mem::size_of::<SigCandidate>()
    + std::mem::size_of::<(Option<String>, bool)>();

#[allow(clippy::too_many_arguments)]
fn push_symbol_with_context<'a, 'b>(
    out: &mut Vec<PendingDecl>,
    unrep: &mut Vec<UnrepresentableTsJsSymbol>,
    dialect: TsJsDialect,
    source: &[u8],
    container: Option<&str>,
    name: String,
    kind: &str,
    walk_root: Node<'a>,
    name_span: (usize, usize),
    header_start_byte: usize,
    stmt_end_byte: usize,
    ctx: &TsJsAstContext<'b>,
    docstring: Option<String>,
    is_exported: bool,
    sig_node: Node<'a>,
) {
    let qualified_name = match container {
        Some(c) if !c.is_empty() => format!("{c}.{name}"),
        _ => name.clone(),
    };
    let test_ck = if let Some(c) = container {
        format!("x.ts::{c}.{name}#{kind}")
    } else {
        format!("x.ts::{name}#{kind}")
    };
    if SymbolKey::from_canonical_string(&test_ck).is_none() {
        unrep.push(UnrepresentableTsJsSymbol {
            raw_name: name,
            container: container.map(ToString::to_string),
            kind: kind.to_string(),
            line: walk_root.start_position().row as u32 + 1,
        });
        return;
    }

    let fp_res = compute_ts_js_ast_v2(
        dialect.language_name(),
        dialect.grammar_epoch(),
        walk_root,
        source,
        ctx,
    );
    let (fingerprint, has_parse_error) = match fp_res {
        Ok(fp) => (Some(fp), false),
        Err(AstV2Error::ParseError(_)) | Err(AstV2Error::UnsupportedLanguage(_)) => (None, true),
    };

    let mut is_static = false;
    let mut is_async = false;
    let mut cur = sig_node.walk();
    for ch in sig_node.children(&mut cur) {
        match ch.kind() {
            "static" => is_static = true,
            "async" => is_async = true,
            _ => {}
        }
    }
    let full_sig = full_sig_for_ts_js(kind, sig_node, source, is_static, is_async);

    out.push(PendingDecl {
        name,
        container: container.map(ToString::to_string),
        qualified_name,
        kind: kind.to_string(),
        start_line: walk_root.start_position().row as u32 + 1,
        end_line: walk_root.end_position().row as u32 + 1,
        header_start_byte,
        decl_start_byte: walk_root.start_byte(),
        decl_end_byte: walk_root.end_byte(),
        stmt_end_byte,
        name_start_byte: name_span.0,
        name_end_byte: name_span.1,
        has_parse_error,
        fingerprint,
        docstring,
        is_exported,
        full_sig,
    });
}

fn collect_class_members<'a>(
    body_node: Node<'a>,
    dialect: TsJsDialect,
    source: &[u8],
    container: &str,
    directives: &[String],
    out: &mut Vec<PendingDecl>,
    unrep: &mut Vec<UnrepresentableTsJsSymbol>,
) {
    let mut cursor = body_node.walk();
    let mut pending_comments: Vec<Node<'a>> = Vec::new();
    let mut pending_decorators: Vec<Node<'a>> = Vec::new();

    for ch in body_node.children(&mut cursor) {
        match ch.kind() {
            "comment" => {
                pending_comments.push(ch);
                continue;
            }
            "decorator" => {
                pending_decorators.push(ch);
                continue;
            }
            "method_definition" | "method_signature" | "abstract_method_signature" => {
                let Some(name_node) = ch.child_by_field_name("name") else {
                    pending_comments.clear();
                    pending_decorators.clear();
                    continue;
                };
                let raw_name = node_text(name_node, source).trim();
                let (name, is_unrep) = if name_node.kind() == "computed_property_name"
                    || name_node.kind() == "string"
                {
                    (raw_name.to_string(), true)
                } else {
                    (raw_name.to_string(), false)
                };

                let mut kind = if ch.kind() == "method_definition" {
                    if name == "constructor" {
                        "constructor"
                    } else {
                        let mut c2 = ch.walk();
                        let mut k = "method";
                        for mch in ch.children(&mut c2) {
                            if mch.kind() == "get" {
                                k = "getter";
                                break;
                            } else if mch.kind() == "set" {
                                k = "setter";
                                break;
                            }
                        }
                        k
                    }
                } else if ch.child_by_field_name("body").is_none()
                    && ch.parent().and_then(|p| p.parent()).is_some_and(|gp| {
                        matches!(gp.kind(), "class_declaration" | "abstract_class_declaration" | "class")
                    })
                {
                    "overload_decl"
                } else {
                    "method"
                };
                if ch.kind() == "abstract_method_signature" {
                    kind = "method";
                }

                if is_unrep {
                    unrep.push(UnrepresentableTsJsSymbol {
                        raw_name: name,
                        container: Some(container.to_string()),
                        kind: kind.to_string(),
                        line: ch.start_position().row as u32 + 1,
                    });
                    pending_comments.clear();
                    pending_decorators.clear();
                    continue;
                }

                let mut decs = pending_decorators.clone();
                let mut mc = ch.walk();
                for mch in ch.children(&mut mc) {
                    if mch.kind() == "decorator" {
                        decs.push(mch);
                    }
                }
                let header_start = decs
                    .first()
                    .map_or(ch.start_byte(), |d| d.start_byte().min(ch.start_byte()));
                let docstring = extract_jsdoc_from_comments(&pending_comments, source);
                let pragmas = collect_pragmas_from_comments(&pending_comments, source);
                let ctx = TsJsAstContext {
                    directives,
                    export_kind: "none",
                    decl_kind: "none",
                    decorators: &decs,
                    pragmas: &pragmas,
                };
                push_symbol_with_context(
                    out,
                    unrep,
                    dialect,
                    source,
                    Some(container),
                    name,
                    kind,
                    ch,
                    (name_node.start_byte(), name_node.end_byte()),
                    header_start,
                    ch.end_byte(),
                    &ctx,
                    docstring,
                    false,
                    ch,
                );
            }
            _ => {}
        }
        pending_comments.clear();
        pending_decorators.clear();
    }
}

fn collect_statement_list<'a>(
    container_node: Node<'a>,
    dialect: TsJsDialect,
    source: &[u8],
    container: Option<&str>,
    parent_directives: &[String],
    out: &mut Vec<PendingDecl>,
    unrep: &mut Vec<UnrepresentableTsJsSymbol>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<(), ResourceBudgetError> {
    let mut directives = parent_directives.to_vec();
    directives.extend(collect_directives(container_node, source));

    let mut cursor = container_node.walk();
    let mut pending_comments: Vec<Node<'a>> = Vec::new();
    let mut pending_decorators: Vec<Node<'a>> = Vec::new();

    for ch in container_node.children(&mut cursor) {
        if ch.kind() == "comment" {
            pending_comments.push(ch);
            continue;
        }
        if ch.kind() == "decorator" {
            pending_decorators.push(ch);
            continue;
        }

        let docstring = extract_jsdoc_from_comments(&pending_comments, source);
        let pragmas = collect_pragmas_from_comments(&pending_comments, source);
        let mut export_kind = "none";
        let mut is_exported = false;
        let mut stmt_node = ch;
        let mut decs = pending_decorators.clone();
        let mut header_start = decs
            .first()
            .map_or(ch.start_byte(), |d| d.start_byte().min(ch.start_byte()));
        let stmt_end = ch.end_byte();

        if ch.kind() == "export_statement" {
            is_exported = true;
            let mut ec = ch.walk();
            let mut has_default = false;
            let mut has_declare = false;
            let mut decl_child: Option<Node<'a>> = None;
            for ech in ch.children(&mut ec) {
                match ech.kind() {
                    "default" => has_default = true,
                    "declare" => has_declare = true,
                    "decorator" => decs.push(ech),
                    "class_declaration"
                    | "abstract_class_declaration"
                    | "class"
                    | "interface_declaration"
                    | "type_alias_declaration"
                    | "enum_declaration"
                    | "function_declaration"
                    | "generator_function_declaration"
                    | "function_signature"
                    | "function_expression"
                    | "lexical_declaration"
                    | "variable_declaration"
                    | "internal_module"
                    | "module"
                    | "ambient_declaration" => {
                        decl_child = Some(ech);
                    }
                    _ => {}
                }
            }
            export_kind = if has_default {
                "export_default"
            } else if has_declare {
                "export_declare"
            } else {
                "export"
            };
            header_start = header_start.min(ch.start_byte());
            if let Some(dc) = decl_child {
                stmt_node = dc;
            } else {
                pending_comments.clear();
                pending_decorators.clear();
                continue;
            }
        }

        if stmt_node.kind() == "ambient_declaration" {
            let inner_opt = {
                let mut ac = stmt_node.walk();
                let found = stmt_node
                    .named_children(&mut ac)
                    .find(|n| n.kind() != "comment");
                found
            };
            if let Some(inner) = inner_opt {
                if export_kind == "export" {
                    export_kind = "export_declare";
                }
                stmt_node = inner;
            }
        }

        match stmt_node.kind() {
            "class_declaration" | "abstract_class_declaration" | "class" => {
                let mut cc = stmt_node.walk();
                for cch in stmt_node.children(&mut cc) {
                    if cch.kind() == "decorator" {
                        decs.push(cch);
                    }
                }
                let (name, name_span) = match stmt_node.child_by_field_name("name") {
                    Some(nn) => (
                        node_text(nn, source).trim().to_string(),
                        (nn.start_byte(), nn.end_byte()),
                    ),
                    None if export_kind == "export_default" => (
                        "<default>".to_string(),
                        (stmt_node.start_byte(), stmt_node.start_byte()),
                    ),
                    None => {
                        pending_comments.clear();
                        pending_decorators.clear();
                        continue;
                    }
                };
                let ctx = TsJsAstContext {
                    directives: &directives,
                    export_kind,
                    decl_kind: "none",
                    decorators: &decs,
                    pragmas: &pragmas,
                };
                push_symbol_with_context(
                    out,
                    unrep,
                    dialect,
                    source,
                    container,
                    name.clone(),
                    "class",
                    stmt_node,
                    name_span,
                    header_start,
                    stmt_end,
                    &ctx,
                    docstring,
                    is_exported,
                    stmt_node,
                );
                let next_c = match container {
                    Some(c) => format!("{c}.{name}"),
                    None => name,
                };
                if let Some(body) = stmt_node.child_by_field_name("body") {
                    collect_class_members(body, dialect, source, &next_c, &directives, out, unrep);
                }
            }
            "interface_declaration" => {
                if let Some(nn) = stmt_node.child_by_field_name("name") {
                    let name = node_text(nn, source).trim().to_string();
                    let ctx = TsJsAstContext {
                        directives: &directives,
                        export_kind,
                        decl_kind: "none",
                        decorators: &decs,
                        pragmas: &pragmas,
                    };
                    push_symbol_with_context(
                        out,
                        unrep,
                        dialect,
                        source,
                        container,
                        name.clone(),
                        "interface",
                        stmt_node,
                        (nn.start_byte(), nn.end_byte()),
                        header_start,
                        stmt_end,
                        &ctx,
                        docstring,
                        is_exported,
                        stmt_node,
                    );
                    let next_c = match container {
                        Some(c) => format!("{c}.{name}"),
                        None => name,
                    };
                    if let Some(body) = stmt_node.child_by_field_name("body") {
                        collect_class_members(
                            body,
                            dialect,
                            source,
                            &next_c,
                            &directives,
                            out,
                            unrep,
                        );
                    }
                }
            }
            "type_alias_declaration" | "enum_declaration" => {
                let kind = if stmt_node.kind() == "type_alias_declaration" {
                    "type"
                } else {
                    "enum"
                };
                if let Some(nn) = stmt_node.child_by_field_name("name") {
                    let name = node_text(nn, source).trim().to_string();
                    let ctx = TsJsAstContext {
                        directives: &directives,
                        export_kind,
                        decl_kind: "none",
                        decorators: &decs,
                        pragmas: &pragmas,
                    };
                    push_symbol_with_context(
                        out,
                        unrep,
                        dialect,
                        source,
                        container,
                        name,
                        kind,
                        stmt_node,
                        (nn.start_byte(), nn.end_byte()),
                        header_start,
                        stmt_end,
                        &ctx,
                        docstring,
                        is_exported,
                        stmt_node,
                    );
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "function_signature" => {
                let kind = if stmt_node.kind() == "function_signature" {
                    "overload_decl"
                } else {
                    "function"
                };
                let (name, name_span) = match stmt_node.child_by_field_name("name") {
                    Some(nn) => (
                        node_text(nn, source).trim().to_string(),
                        (nn.start_byte(), nn.end_byte()),
                    ),
                    None if export_kind == "export_default" => (
                        "<default>".to_string(),
                        (stmt_node.start_byte(), stmt_node.start_byte()),
                    ),
                    None => {
                        pending_comments.clear();
                        pending_decorators.clear();
                        continue;
                    }
                };
                let mut fn_directives = directives.clone();
                if let Some(body) = stmt_node.child_by_field_name("body") {
                    fn_directives.extend(collect_directives(body, source));
                }
                let ctx = TsJsAstContext {
                    directives: &fn_directives,
                    export_kind,
                    decl_kind: "none",
                    decorators: &decs,
                    pragmas: &pragmas,
                };
                push_symbol_with_context(
                    out,
                    unrep,
                    dialect,
                    source,
                    container,
                    name,
                    kind,
                    stmt_node,
                    name_span,
                    header_start,
                    stmt_end,
                    &ctx,
                    docstring,
                    is_exported,
                    stmt_node,
                );
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut decl_kind = "var";
                let mut vc = stmt_node.walk();
                for vch in stmt_node.children(&mut vc) {
                    if matches!(vch.kind(), "const" | "let" | "var") {
                        decl_kind = vch.kind();
                        break;
                    }
                }
                let mut vc2 = stmt_node.walk();
                for vch in stmt_node.named_children(&mut vc2) {
                    if vch.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(nn) = vch.child_by_field_name("name") else {
                        continue;
                    };
                    if nn.kind() != "identifier" {
                        continue;
                    }
                    let name = node_text(nn, source).trim().to_string();
                    let val = vch.child_by_field_name("value");
                    let (kind, walk_node, sig_node) = match val {
                        Some(v)
                            if matches!(
                                v.kind(),
                                "arrow_function" | "function_expression" | "generator_function"
                            ) =>
                        {
                            ("function", v, v)
                        }
                        Some(v) if v.kind() == "class" => ("class", v, v),
                        _ => ("variable", vch, vch),
                    };
                    let mut fn_directives = directives.clone();
                    if let Some(body) = walk_node.child_by_field_name("body") {
                        if body.kind() == "statement_block" {
                            fn_directives.extend(collect_directives(body, source));
                        }
                    }
                    let ctx = TsJsAstContext {
                        directives: &fn_directives,
                        export_kind,
                        decl_kind,
                        decorators: &decs,
                        pragmas: &pragmas,
                    };
                    if let (Some(scratch), Some(doc)) = (scratch.as_deref_mut(), docstring.as_ref()) {
                        scratch.admit_extraction_payload("ts_js-extraction-shared-doc-comment", &[(1, doc.len())])?;
                    }
                    push_symbol_with_context(
                        out,
                        unrep,
                        dialect,
                        source,
                        container,
                        name.clone(),
                        kind,
                        walk_node,
                        (nn.start_byte(), nn.end_byte()),
                        header_start,
                        stmt_end,
                        &ctx,
                        docstring.clone(),
                        is_exported,
                        sig_node,
                    );
                    if kind == "class" {
                        let next_c = match container {
                            Some(c) => format!("{c}.{name}"),
                            None => name,
                        };
                        if let Some(body) = walk_node.child_by_field_name("body") {
                            collect_class_members(
                                body,
                                dialect,
                                source,
                                &next_c,
                                &directives,
                                out,
                                unrep,
                            );
                        }
                    }
                }
            }
            "internal_module" | "module" => {
                if let Some(nn) = stmt_node.child_by_field_name("name") {
                    let name = node_text(nn, source).trim().to_string();
                    let ctx = TsJsAstContext {
                        directives: &directives,
                        export_kind,
                        decl_kind: "none",
                        decorators: &decs,
                        pragmas: &pragmas,
                    };
                    push_symbol_with_context(
                        out,
                        unrep,
                        dialect,
                        source,
                        container,
                        name.clone(),
                        "namespace",
                        stmt_node,
                        (nn.start_byte(), nn.end_byte()),
                        header_start,
                        stmt_end,
                        &ctx,
                        docstring,
                        is_exported,
                        stmt_node,
                    );
                    let next_c = match container {
                        Some(c) => format!("{c}.{name}"),
                        None => name,
                    };
                    if let Some(body) = stmt_node.child_by_field_name("body") {
                        collect_statement_list(
                            body,
                            dialect,
                            source,
                            Some(&next_c),
                            &directives,
                            out,
                            unrep,
                            scratch.as_deref_mut(),
                        )?;
                    }
                }
            }
            _ => {}
        }
        pending_comments.clear();
        pending_decorators.clear();
    }
    Ok(())
}

fn failed_ts_js_extraction(
    norm_path: String,
    module_name: String,
    language: &'static str,
    status: TsJsParseStatus,
) -> TsJsFileExtraction {
    TsJsFileExtraction {
        rel_path: norm_path,
        module_name,
        language,
        parse_status: status,
        parse_error_count: if status == TsJsParseStatus::Failed { 1 } else { 0 },
        symbols: Vec::new(),
        unrepresentable_symbols: Vec::new(),
        capability: FileCapability {
            language: language.to_string(),
            analysis_tier: 1,
            parse_status: "failed".to_string(),
            symbol_resolution: "unavailable".to_string(),
            call_graph: "unavailable".to_string(),
            unresolved_references: 0,
        },
    }
}

pub fn extract_ts_js_file_from_tree(
    rel_path: &str,
    source_bytes: &[u8],
    dialect: TsJsDialect,
    tree: Option<&Tree>,
) -> TsJsFileExtraction {
    extract_ts_js_file_in_batch(rel_path, source_bytes, dialect, tree, None)
        .expect("unmetered ts_js extraction")
}

fn extract_ts_js_file_in_batch(
    rel_path: &str,
    source_bytes: &[u8],
    dialect: TsJsDialect,
    tree: Option<&Tree>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<TsJsFileExtraction, ResourceBudgetError> {
    let norm_path = normalize_ts_js_rel_path(rel_path);
    let module_name = module_name_from_ts_js_path(&norm_path);
    let Some(tree) = tree else {
        return Ok(failed_ts_js_extraction(
            norm_path,
            module_name,
            dialect.language_name(),
            TsJsParseStatus::Failed,
        ));
    };

    let root = tree.root_node();
    let parse_error_count = count_tree_errors(root);
    // Each discovered declaration contributes at most one pending row.
    let declarations = scratch.as_ref().filter(|scratch| scratch.uses_exact_extraction_layouts())
        .map(|_| count_extraction_sites(root, |kind| matches!(kind,
            "class_declaration" | "abstract_class_declaration" | "class" | "interface_declaration"
                | "type_alias_declaration" | "enum_declaration" | "function_declaration"
                | "generator_function_declaration" | "function_expression" | "function_signature"
                | "variable_declarator" | "internal_module" | "module" | "method_definition"
                | "method_signature" | "abstract_method_signature"
        ), "ts_js-extraction-census")).transpose()?.unwrap_or(0);
    let mut pending = reserve_extraction_rows(scratch.as_deref_mut(), declarations, "ts_js-extraction-pending")?;
    let mut unrep = reserve_extraction_rows(scratch.as_deref_mut(), declarations, "ts_js-extraction-unrepresentable")?;
    collect_statement_list(root, dialect, source_bytes, None, &[], &mut pending, &mut unrep, scratch.as_deref_mut())?;

    let parse_status = if parse_error_count == 0 {
        TsJsParseStatus::Ok
    } else if !pending.is_empty() {
        TsJsParseStatus::PartialError
    } else {
        TsJsParseStatus::Failed
    };

    let mut sig_inputs = reserve_extraction_rows(scratch.as_deref_mut(), pending.len(), "ts_js-extraction-signatures")?;
    sig_inputs.extend(pending
        .iter()
        .map(|p| SigCandidate {
            group_key: (p.container.clone(), p.name.clone(), p.kind.clone()),
            always_hash: p.kind == "overload_decl",
            full_sig: p.full_sig.clone(),
        }));
    let assigned = assign_sig_hashes_admitted(&sig_inputs, scratch.as_deref_mut())?;

    let mut symbols = reserve_extraction_rows(scratch, pending.len(), "ts_js-extraction-symbols")?;
    for (p, (sig_hash, is_ord)) in pending.into_iter().zip(assigned) {
        let key = SymbolKey {
            rel_path: norm_path.clone(),
            container: p.container.clone(),
            name: p.name.clone(),
            kind: p.kind.clone(),
            sig_hash,
        };
        let identity_stability = if is_ord {
            IrIdentityStability::SnapshotOrdinalOnly
        } else {
            IrIdentityStability::DurableCanonical
        };
        symbols.push(TsJsSymbol {
            key,
            name: p.name,
            container: p.container,
            qualified_name: p.qualified_name,
            kind: p.kind,
            start_line: p.start_line,
            end_line: p.end_line,
            header_start_byte: p.header_start_byte,
            decl_start_byte: p.decl_start_byte,
            decl_end_byte: p.decl_end_byte,
            stmt_end_byte: p.stmt_end_byte,
            name_start_byte: p.name_start_byte,
            name_end_byte: p.name_end_byte,
            identity_stability,
            has_parse_error: p.has_parse_error,
            fingerprint: p.fingerprint,
            docstring: p.docstring,
            is_exported: p.is_exported,
        });
    }

    Ok(TsJsFileExtraction {
        rel_path: norm_path,
        module_name,
        language: dialect.language_name(),
        parse_status,
        parse_error_count,
        symbols,
        unrepresentable_symbols: unrep,
        capability: FileCapability {
            language: dialect.language_name().to_string(),
            analysis_tier: 1,
            parse_status: parse_status.as_str().to_string(),
            symbol_resolution: if parse_status == TsJsParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "ast_v2_local".to_string()
            },
            call_graph: if parse_status == TsJsParseStatus::Failed {
                "unavailable".to_string()
            } else {
                dialect.call_graph_cap().to_string()
            },
            unresolved_references: 0,
        },
    })
}

pub fn extract_ts_js_file_with_cache(
    rel_path: &str,
    source_bytes: &[u8],
    cache: &mut TsJsParserCache,
) -> (TsJsFileExtraction, Option<Tree>) {
    extract_ts_js_file_with_syntax(rel_path, source_bytes, cache, None, |_, _| Ok(()))
        .expect("unmetered ts_js extraction")
}

pub(crate) fn extract_ts_js_file_with_syntax(
    rel_path: &str,
    source_bytes: &[u8],
    cache: &mut TsJsParserCache,
    mut scratch: Option<&mut RustBatchScratch>,
    admit_syntax: impl FnOnce(&Tree, &mut RustBatchScratch) -> Result<(), ResourceBudgetError>,
) -> Result<(TsJsFileExtraction, Option<Tree>), ResourceBudgetError> {
    let norm_path = normalize_ts_js_rel_path(rel_path);
    let module_name = module_name_from_ts_js_path(&norm_path);
    let Some(dialect) = TsJsDialect::from_rel_path(&norm_path) else {
        return Ok((
            failed_ts_js_extraction(
                norm_path,
                module_name,
                "unknown",
                TsJsParseStatus::UnsupportedLanguage,
            ),
            None,
        ));
    };

    let parser = match cache.parser_for(dialect) {
        Ok(p) => p,
        Err(status) => {
            return Ok((
                failed_ts_js_extraction(norm_path, module_name, dialect.language_name(), status),
                None,
            ));
        }
    };

    TS_JS_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
    let tree = parser.parse(source_bytes, None);
    if let (Some(tree), Some(scratch)) = (&tree, scratch.as_deref_mut()) {
        admit_syntax(tree, scratch)?;
    }
    parser.reset();
    let extraction = extract_ts_js_file_in_batch(&norm_path, source_bytes, dialect, tree.as_ref(), scratch)?;
    Ok((extraction, tree))
}

pub fn extract_ts_js_file_with_tree(
    rel_path: &str,
    source_bytes: &[u8],
) -> (TsJsFileExtraction, Option<Tree>) {
    let mut cache = TsJsParserCache::new();
    extract_ts_js_file_with_cache(rel_path, source_bytes, &mut cache)
}

pub fn extract_ts_js_file(rel_path: &str, source_bytes: &[u8]) -> TsJsFileExtraction {
    extract_ts_js_file_with_tree(rel_path, source_bytes).0
}
