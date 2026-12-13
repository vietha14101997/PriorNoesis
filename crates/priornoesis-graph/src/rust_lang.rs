use crate::partition_driver::{count_extraction_sites, reserve_extraction_rows, RustBatchScratch};
use crate::resource::ResourceBudgetError;
use crate::ast_v2::{
    assign_sig_hashes_admitted, compute_rust_ast_v2_reusing, hash_canonical_rust_tokens, AstV2Error,
    SigCandidate, BOUNDED_HASH_BUF_CAP,
};
use crate::ir::IrIdentityStability;
use crate::FileCapability;
use blake3::Hasher;
use priornoesis_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tree_sitter::{Node, Parser, Tree};

static RUST_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static RUST_FILE_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);
static RUST_MACRO_PARSER_INITS: AtomicU64 = AtomicU64::new(0);
static RUST_MACRO_PARSE_CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustParseStats {
    pub parser_inits: u64,
    pub file_parse_calls: u64,
    pub macro_parser_inits: u64,
    pub macro_parse_calls: u64,
}

pub fn reset_rust_parse_stats() {
    RUST_PARSER_INITS.store(0, Ordering::SeqCst);
    RUST_FILE_PARSE_CALLS.store(0, Ordering::SeqCst);
    RUST_MACRO_PARSER_INITS.store(0, Ordering::SeqCst);
    RUST_MACRO_PARSE_CALLS.store(0, Ordering::SeqCst);
}

pub fn rust_parse_stats() -> RustParseStats {
    RustParseStats {
        parser_inits: RUST_PARSER_INITS.load(Ordering::SeqCst),
        file_parse_calls: RUST_FILE_PARSE_CALLS.load(Ordering::SeqCst),
        macro_parser_inits: RUST_MACRO_PARSER_INITS.load(Ordering::SeqCst),
        macro_parse_calls: RUST_MACRO_PARSE_CALLS.load(Ordering::SeqCst),
    }
}

pub(crate) fn record_rust_macro_parse() {
    RUST_MACRO_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
}

pub fn new_rust_parser() -> Option<Parser> {
    RUST_PARSER_INITS.fetch_add(1, Ordering::Relaxed);
    let mut parser = Parser::new();
    let lang_obj = tree_sitter_rust::LANGUAGE.into();
    parser.set_language(&lang_obj).ok()?;
    Some(parser)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustParseStatus {
    Ok,
    PartialError,
    Failed,
}

impl RustParseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialError => "partial_error",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CfgStatus {
    Unconditional,
    CfgTest,
    CfgUnknown(Vec<String>),
}

impl CfgStatus {
    pub fn merge(&self, child: &Self) -> Self {
        match (self, child) {
            (Self::CfgUnknown(a), Self::CfgUnknown(b)) => {
                let mut merged = a.clone();
                for x in b {
                    if !merged.contains(x) {
                        merged.push(x.clone());
                    }
                }
                merged.sort();
                Self::CfgUnknown(merged)
            }
            (Self::CfgUnknown(a), _) | (_, Self::CfgUnknown(a)) => Self::CfgUnknown(a.clone()),
            (Self::CfgTest, _) | (_, Self::CfgTest) => Self::CfgTest,
            (Self::Unconditional, Self::Unconditional) => Self::Unconditional,
        }
    }

    pub fn canonical_label(&self) -> String {
        match self {
            Self::Unconditional => "unconditional".to_string(),
            Self::CfgTest => "cfg(test)".to_string(),
            Self::CfgUnknown(preds) => format!("cfg_unknown({})", preds.join(",")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustSymbol {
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
    pub name_start_byte: usize,
    pub name_end_byte: usize,
    pub identity_stability: IrIdentityStability,
    pub has_parse_error: bool,
    pub fingerprint: Option<Fingerprint>,
    pub docstring: Option<String>,
    pub cfg_status: CfgStatus,
    pub impl_trait: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustFileExtraction {
    pub rel_path: String,
    pub module_name: String,
    pub parse_status: RustParseStatus,
    pub parse_error_count: u32,
    pub symbols: Vec<RustSymbol>,
    pub capability: FileCapability,
}

pub fn normalize_rust_rel_path(rel_path: &str) -> String {
    rel_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

pub fn module_name_from_rust_path(rel_path: &str) -> String {
    let norm = normalize_rust_rel_path(rel_path);
    let p = Path::new(&norm);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("module");
    if stem == "mod" {
        p.parent()
            .and_then(|pp| pp.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("mod")
            .to_string()
    } else {
        stem.to_string()
    }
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

pub fn classify_cfg_attrs(attrs: &[Node<'_>], source: &[u8]) -> CfgStatus {
    let mut status = CfgStatus::Unconditional;
    for attr in attrs {
        let txt = node_text(*attr, source);
        let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.starts_with("#[cfg(") || compact.starts_with("#![cfg(") {
            let inner = compact
                .trim_start_matches("#!")
                .trim_start_matches('#')
                .trim_start_matches('[')
                .trim_end_matches(']');
            if inner == "cfg(test)" {
                status = status.merge(&CfgStatus::CfgTest);
            } else {
                status = status.merge(&CfgStatus::CfgUnknown(vec![inner.to_string()]));
            }
        } else if compact.starts_with("#[cfg_attr(") || compact.starts_with("#![cfg_attr(") {
            let inner = compact
                .trim_start_matches("#!")
                .trim_start_matches('#')
                .trim_start_matches('[')
                .trim_end_matches(']');
            status = status.merge(&CfgStatus::CfgUnknown(vec![inner.to_string()]));
        }
    }
    status
}

fn extract_rust_doc_comments(comments: &[Node<'_>], source: &[u8]) -> Option<String> {
    let mut lines = Vec::new();
    for c in comments {
        let raw = node_text(*c, source).trim();
        if let Some(rest) = raw.strip_prefix("///") {
            if !rest.starts_with('/') {
                lines.push(rest.trim().to_string());
            }
        } else if let Some(rest) = raw.strip_prefix("//!") {
            lines.push(rest.trim().to_string());
        } else if raw.starts_with("/**") || raw.starts_with("/*!") {
            let inner = raw
                .trim_start_matches("/**")
                .trim_start_matches("/*!")
                .trim_end_matches("*/");
            for l in inner.lines() {
                let t = l.trim().trim_start_matches('*').trim();
                if !t.is_empty() {
                    lines.push(t.to_string());
                }
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

pub(crate) fn extract_nominal_impl_target(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty()
        || s.starts_with('&')
        || s.starts_with('*')
        || s.starts_with('[')
        || s.starts_with('(')
        || s.starts_with("dyn ")
        || s.starts_with("fn")
        || s == "!"
        || s == "_"
    {
        return None;
    }
    let before_lt = s.split('<').next().unwrap_or(s).trim();
    let last_seg = before_lt.rsplit("::").next().unwrap_or(before_lt).trim();
    if last_seg.is_empty()
        || !last_seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        None
    } else {
        Some(last_seg.to_string())
    }
}

fn full_sig_for_rust(
    kind: &str,
    node: Node<'_>,
    source: &[u8],
    cfg_status: &CfgStatus,
    impl_item: Option<Node<'_>>,
) -> String {
    let mut h = Hasher::new();
    h.update(kind.as_bytes());
    h.update(cfg_status.canonical_label().as_bytes());
    if let Some(im) = impl_item {
        let mut cursor = im.walk();
        for ch in im.children(&mut cursor) {
            if ch.kind() != "declaration_list" {
                hash_canonical_rust_tokens(ch, source, &mut h);
            }
        }
    }
    if let Some(tp) = node.child_by_field_name("type_parameters") {
        hash_canonical_rust_tokens(tp, source, &mut h);
    }
    if let Some(params) = node.child_by_field_name("parameters") {
        hash_canonical_rust_tokens(params, source, &mut h);
    }
    if let Some(ret) = node.child_by_field_name("return_type") {
        hash_canonical_rust_tokens(ret, source, &mut h);
    }
    if let Some(ty) = node.child_by_field_name("type") {
        hash_canonical_rust_tokens(ty, source, &mut h);
    }
    hex::encode(h.finalize().as_bytes())
}

struct PendingRustDecl {
    name: String,
    container: Option<String>,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: usize,
    decl_start_byte: usize,
    decl_end_byte: usize,
    name_start_byte: usize,
    name_end_byte: usize,
    has_parse_error: bool,
    fingerprint: Option<Fingerprint>,
    docstring: Option<String>,
    cfg_status: CfgStatus,
    impl_trait: Option<String>,
    full_sig: String,
}

#[allow(clippy::too_many_arguments)]
fn push_rust_decl<'a>(
    out: &mut Vec<PendingRustDecl>,
    source: &[u8],
    container: Option<&str>,
    name: String,
    kind: &str,
    walk_root: Node<'a>,
    name_node: Node<'a>,
    header_start_byte: usize,
    attrs: &[Node<'a>],
    impl_item: Option<Node<'a>>,
    trait_item: Option<Node<'a>>,
    docstring: Option<String>,
    cfg_status: CfgStatus,
    impl_trait: Option<String>,
    ast_cursor: &mut tree_sitter::TreeCursor<'a>,
    hash_buf: &mut Vec<u8>,
) {
    let qualified_name = match container {
        Some(c) if !c.is_empty() => format!("{c}.{name}"),
        _ => name.clone(),
    };
    let test_ck = if let Some(c) = container {
        format!("x.rs::{c}.{name}#{kind}")
    } else {
        format!("x.rs::{name}#{kind}")
    };
    if SymbolKey::from_canonical_string(&test_ck).is_none() {
        return;
    }

    let (fingerprint, has_parse_error) = match compute_rust_ast_v2_reusing(
        walk_root, source, attrs, impl_item, trait_item, ast_cursor, hash_buf,
    ) {
        Ok(fp) => (Some(fp), false),
        Err(AstV2Error::ParseError(_)) | Err(AstV2Error::UnsupportedLanguage(_)) => (None, true),
    };
    let full_sig = full_sig_for_rust(kind, walk_root, source, &cfg_status, impl_item);

    out.push(PendingRustDecl {
        name,
        container: container.map(ToString::to_string),
        qualified_name,
        kind: kind.to_string(),
        start_line: walk_root.start_position().row as u32 + 1,
        end_line: walk_root.end_position().row as u32 + 1,
        header_start_byte,
        decl_start_byte: walk_root.start_byte(),
        decl_end_byte: walk_root.end_byte(),
        name_start_byte: name_node.start_byte(),
        name_end_byte: name_node.end_byte(),
        has_parse_error,
        fingerprint,
        docstring,
        cfg_status,
        impl_trait,
        full_sig,
    });
}

fn collect_rust_items<'a>(
    parent_node: Node<'a>,
    source: &[u8],
    container: Option<&str>,
    parent_cfg: &CfgStatus,
    out: &mut Vec<PendingRustDecl>,
    ast_cursor: &mut tree_sitter::TreeCursor<'a>,
    hash_buf: &mut Vec<u8>,
) {
    let mut cursor = parent_node.walk();
    let mut scope_cfg = parent_cfg.clone();
    let mut pending_comments: Vec<Node<'a>> = Vec::new();
    let mut pending_attrs: Vec<Node<'a>> = Vec::new();

    for ch in parent_node.children(&mut cursor) {
        if matches!(ch.kind(), "line_comment" | "block_comment") {
            pending_comments.push(ch);
            continue;
        }
        if ch.kind() == "inner_attribute_item" {
            scope_cfg = scope_cfg.merge(&classify_cfg_attrs(&[ch], source));
            continue;
        }
        if ch.kind() == "attribute_item" {
            pending_attrs.push(ch);
            continue;
        }

        let item_cfg = scope_cfg.merge(&classify_cfg_attrs(&pending_attrs, source));
        let docstring = extract_rust_doc_comments(&pending_comments, source);
        let header_start = pending_attrs
            .first()
            .map_or(ch.start_byte(), |a| a.start_byte().min(ch.start_byte()));

        match ch.kind() {
            "struct_item" | "enum_item" | "union_item" | "type_item" | "const_item"
            | "static_item" | "function_item" | "macro_definition" => {
                let kind = match ch.kind() {
                    "struct_item" | "union_item" => "struct",
                    "enum_item" => "enum",
                    "type_item" => "type",
                    "const_item" => "const",
                    "static_item" => "static",
                    "function_item" => "function",
                    "macro_definition" => "macro",
                    _ => unreachable!(),
                };
                if let Some(nn) = ch.child_by_field_name("name") {
                    let name = node_text(nn, source).trim().to_string();
                    push_rust_decl(
                        out,
                        source,
                        container,
                        name,
                        kind,
                        ch,
                        nn,
                        header_start,
                        &pending_attrs,
                        None,
                        None,
                        docstring,
                        item_cfg,
                        None,
                        ast_cursor,
                        hash_buf,
                    );
                }
            }
            "trait_item" => {
                if let Some(nn) = ch.child_by_field_name("name") {
                    let name = node_text(nn, source).trim().to_string();
                    push_rust_decl(
                        out,
                        source,
                        container,
                        name.clone(),
                        "trait",
                        ch,
                        nn,
                        header_start,
                        &pending_attrs,
                        None,
                        None,
                        docstring,
                        item_cfg.clone(),
                        None,
                        ast_cursor,
                        hash_buf,
                    );
                    let next_c = match container {
                        Some(c) => format!("{c}.{name}"),
                        None => name,
                    };
                    if let Some(body) = ch.child_by_field_name("body") {
                        let mut bc = body.walk();
                        let mut m_comments: Vec<Node<'a>> = Vec::new();
                        let mut m_attrs: Vec<Node<'a>> = Vec::new();
                        for mch in body.children(&mut bc) {
                            if matches!(mch.kind(), "line_comment" | "block_comment") {
                                m_comments.push(mch);
                                continue;
                            }
                            if mch.kind() == "attribute_item" {
                                m_attrs.push(mch);
                                continue;
                            }
                            if matches!(mch.kind(), "function_signature_item" | "function_item") {
                                if let Some(mn) = mch.child_by_field_name("name") {
                                    let mname = node_text(mn, source).trim().to_string();
                                    let m_cfg =
                                        item_cfg.merge(&classify_cfg_attrs(&m_attrs, source));
                                    let m_doc = extract_rust_doc_comments(&m_comments, source);
                                    let m_hdr = m_attrs
                                        .first()
                                        .map_or(mch.start_byte(), |a| a.start_byte());
                                    push_rust_decl(
                                        out,
                                        source,
                                        Some(&next_c),
                                        mname,
                                        "trait_method",
                                        mch,
                                        mn,
                                        m_hdr,
                                        &m_attrs,
                                        None,
                                        Some(ch),
                                        m_doc,
                                        m_cfg,
                                        None,
                                        ast_cursor,
                                        hash_buf,
                                    );
                                }
                            }
                            m_comments.clear();
                            m_attrs.clear();
                        }
                    }
                }
            }
            "impl_item" => {
                let impl_trait = ch
                    .child_by_field_name("trait")
                    .map(|t| node_text(t, source).trim().to_string());
                let ty_name = ch
                    .child_by_field_name("type")
                    .and_then(|t| extract_nominal_impl_target(node_text(t, source)));
                if let (Some(base_ty), Some(body)) = (ty_name, ch.child_by_field_name("body")) {
                    let next_c = match container {
                        Some(c) => format!("{c}.{base_ty}"),
                        None => base_ty,
                    };
                    let mut bc = body.walk();
                    let mut m_comments: Vec<Node<'a>> = Vec::new();
                    let mut m_attrs: Vec<Node<'a>> = Vec::new();
                    for mch in body.children(&mut bc) {
                        if matches!(mch.kind(), "line_comment" | "block_comment") {
                            m_comments.push(mch);
                            continue;
                        }
                        if mch.kind() == "attribute_item" {
                            m_attrs.push(mch);
                            continue;
                        }
                        if mch.kind() == "function_item" {
                            if let Some(mn) = mch.child_by_field_name("name") {
                                let mname = node_text(mn, source).trim().to_string();
                                let m_cfg = item_cfg.merge(&classify_cfg_attrs(&m_attrs, source));
                                let m_doc = extract_rust_doc_comments(&m_comments, source);
                                let m_hdr = m_attrs
                                    .first()
                                    .map_or(mch.start_byte(), |a| a.start_byte());
                                let mut combined_attrs = pending_attrs.clone();
                                combined_attrs.extend(m_attrs.iter().copied());
                                push_rust_decl(
                                    out,
                                    source,
                                    Some(&next_c),
                                    mname,
                                    "method",
                                    mch,
                                    mn,
                                    m_hdr,
                                    &combined_attrs,
                                    Some(ch),
                                    None,
                                    m_doc,
                                    m_cfg,
                                    impl_trait.clone(),
                                    ast_cursor,
                                    hash_buf,
                                );
                            }
                        }
                        m_comments.clear();
                        m_attrs.clear();
                    }
                }
            }
            "mod_item" => {
                if let (Some(nn), Some(body)) = (
                    ch.child_by_field_name("name"),
                    ch.child_by_field_name("body"),
                ) {
                    let name = node_text(nn, source).trim().to_string();
                    push_rust_decl(
                        out,
                        source,
                        container,
                        name.clone(),
                        "mod",
                        ch,
                        nn,
                        header_start,
                        &pending_attrs,
                        None,
                        None,
                        docstring,
                        item_cfg.clone(),
                        None,
                        ast_cursor,
                        hash_buf,
                    );
                    let next_c = match container {
                        Some(c) => format!("{c}.{name}"),
                        None => name,
                    };
                    collect_rust_items(
                        body,
                        source,
                        Some(&next_c),
                        &item_cfg,
                        out,
                        ast_cursor,
                        hash_buf,
                    );
                }
            }
            _ => {}
        }

        pending_comments.clear();
        pending_attrs.clear();
    }
}

fn failed_rust_extraction(norm_path: String, module_name: String) -> RustFileExtraction {
    RustFileExtraction {
        rel_path: norm_path,
        module_name,
        parse_status: RustParseStatus::Failed,
        parse_error_count: 1,
        symbols: Vec::new(),
        capability: FileCapability {
            language: "rust".to_string(),
            analysis_tier: 1,
            parse_status: "failed".to_string(),
            symbol_resolution: "unavailable".to_string(),
            call_graph: "unavailable".to_string(),
            unresolved_references: 0,
        },
    }
}

pub fn extract_rust_file_from_tree(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
) -> RustFileExtraction {
    extract_rust_file_in_batch(rel_path, source_bytes, tree, None)
        .expect("unmetered rust extraction")
}

fn extract_rust_file_in_batch(
    rel_path: &str,
    source_bytes: &[u8],
    tree: Option<&Tree>,
    mut scratch: Option<&mut RustBatchScratch>,
) -> Result<RustFileExtraction, ResourceBudgetError> {
    let norm_path = normalize_rust_rel_path(rel_path);
    let module_name = module_name_from_rust_path(&norm_path);
    let Some(tree) = tree else {
        return Ok(failed_rust_extraction(norm_path, module_name));
    };

    let root = tree.root_node();
    let parse_error_count = count_tree_errors(root);
    // Each discovered declaration contributes at most one pending row.
    let declarations = scratch.as_ref().filter(|scratch| scratch.uses_exact_extraction_layouts())
        .map(|_| count_extraction_sites(root, |kind| matches!(kind,
            "struct_item" | "enum_item" | "union_item" | "type_item"
                | "const_item" | "static_item" | "function_item" | "function_signature_item"
                | "macro_definition" | "trait_item" | "mod_item"
        ), "rust-extraction-census")).transpose()?.unwrap_or(0);
    let mut pending = reserve_extraction_rows(scratch.as_deref_mut(), declarations, "rust-extraction-pending")?;
    let mut ast_cursor = root.walk();
    let mut hash_buf = reserve_extraction_rows(scratch.as_deref_mut(), BOUNDED_HASH_BUF_CAP, "rust-extraction-hash")?;
    collect_rust_items(
        root,
        source_bytes,
        None,
        &CfgStatus::Unconditional,
        &mut pending,
        &mut ast_cursor,
        &mut hash_buf,
    );

    let parse_status = if parse_error_count == 0 {
        RustParseStatus::Ok
    } else if !pending.is_empty() {
        RustParseStatus::PartialError
    } else {
        RustParseStatus::Failed
    };

    let mut sig_inputs = reserve_extraction_rows(scratch.as_deref_mut(), pending.len(), "rust-extraction-signatures")?;
    sig_inputs.extend(pending
        .iter()
        .map(|p| SigCandidate {
            group_key: (p.container.clone(), p.name.clone(), p.kind.clone()),
            always_hash: false,
            full_sig: p.full_sig.clone(),
        }));
    let assigned = assign_sig_hashes_admitted(&sig_inputs, scratch.as_deref_mut())?;

    let mut symbols = reserve_extraction_rows(scratch, pending.len(), "rust-extraction-symbols")?;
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
        symbols.push(RustSymbol {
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
            name_start_byte: p.name_start_byte,
            name_end_byte: p.name_end_byte,
            identity_stability,
            has_parse_error: p.has_parse_error,
            fingerprint: p.fingerprint,
            docstring: p.docstring,
            cfg_status: p.cfg_status,
            impl_trait: p.impl_trait,
        });
    }

    Ok(RustFileExtraction {
        rel_path: norm_path,
        module_name,
        parse_status,
        parse_error_count,
        symbols,
        capability: FileCapability {
            language: "rust".to_string(),
            analysis_tier: 1,
            parse_status: parse_status.as_str().to_string(),
            symbol_resolution: if parse_status == RustParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "ast_v2_local".to_string()
            },
            call_graph: if parse_status == RustParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "rust_ast_v2_cross_file".to_string()
            },
            unresolved_references: 0,
        },
    })
}

pub fn extract_rust_file_with_parser(
    rel_path: &str,
    source_bytes: &[u8],
    parser: &mut Parser,
) -> (RustFileExtraction, Option<Tree>) {
    extract_rust_file_with_syntax(rel_path, source_bytes, parser, None, |_, _| Ok(()))
        .expect("unmetered rust extraction")
}

pub(crate) fn extract_rust_file_with_syntax(
    rel_path: &str, source_bytes: &[u8], parser: &mut Parser,
    mut scratch: Option<&mut RustBatchScratch>,
    admit_syntax: impl FnOnce(&Tree, &mut RustBatchScratch) -> Result<(), ResourceBudgetError>,
) -> Result<(RustFileExtraction, Option<Tree>), ResourceBudgetError> {
    RUST_FILE_PARSE_CALLS.fetch_add(1, Ordering::Relaxed);
    let tree = parser.parse(source_bytes, None);
    if let (Some(tree), Some(scratch)) = (&tree, scratch.as_deref_mut()) {
        admit_syntax(tree, scratch)?;
    }
    let extraction = extract_rust_file_in_batch(rel_path, source_bytes, tree.as_ref(), scratch)?;
    Ok((extraction, tree))
}

pub fn extract_rust_file_with_tree(
    rel_path: &str,
    source_bytes: &[u8],
) -> (RustFileExtraction, Option<Tree>) {
    let norm_path = normalize_rust_rel_path(rel_path);
    let module_name = module_name_from_rust_path(&norm_path);
    let Some(mut parser) = new_rust_parser() else {
        return (failed_rust_extraction(norm_path, module_name), None);
    };
    extract_rust_file_with_parser(&norm_path, source_bytes, &mut parser)
}

pub fn extract_rust_file(rel_path: &str, source_bytes: &[u8]) -> RustFileExtraction {
    extract_rust_file_with_tree(rel_path, source_bytes).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws4_a1_rust_lang_extraction_preserves_malformed_nested_and_oversized() {
        let big = "a".repeat(24_576);
        let src = format!(
            "pub mod outer {{\n\
                 pub trait Tr {{ fn tm(&self); }}\n\
                 pub struct S;\n\
                 impl Tr for S {{\n\
                     #[inline]\n\
                     fn tm(&self) {{ let _ = r#\"{big}\"#; }}\n\
                 }}\n\
                 pub fn ok_fn() -> i32 {{ 1 }}\n\
             }}\n\
             pub fn bad_fn() {{ let x = ; }}\n\
             pub fn top_ok() -> i32 {{ 2 }}\n"
        );
        let ext = extract_rust_file("src/lib.rs", src.as_bytes());
        assert_eq!(ext.parse_status, RustParseStatus::PartialError);
        assert!(ext.parse_error_count >= 1);

        let top_ok = ext.symbols.iter().find(|s| s.name == "top_ok").unwrap();
        assert!(!top_ok.has_parse_error);
        assert!(top_ok.fingerprint.is_some());

        let ok_fn = ext.symbols.iter().find(|s| s.name == "ok_fn").unwrap();
        assert!(!ok_fn.has_parse_error);
        assert!(ok_fn.fingerprint.is_some());

        let bad_fn = ext.symbols.iter().find(|s| s.name == "bad_fn").unwrap();
        assert!(bad_fn.has_parse_error);
        assert!(bad_fn.fingerprint.is_none());

        let tm = ext
            .symbols
            .iter()
            .find(|s| s.name == "tm" && s.kind == "method")
            .unwrap();
        assert!(!tm.has_parse_error);
        assert!(tm.fingerprint.is_some());
    }
}
