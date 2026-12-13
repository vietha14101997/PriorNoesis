use blake3::Hasher;
use priornoesis_symbol::Fingerprint;
use thiserror::Error;
use tree_sitter::Node;

pub const AST_V2_NORMALIZER_VER: u16 = 1;
pub const PYTHON_GRAMMAR_EPOCH: u32 = 1;
pub const TYPESCRIPT_GRAMMAR_EPOCH: u32 = 1;
pub const JAVASCRIPT_GRAMMAR_EPOCH: u32 = 1;
pub const RUST_GRAMMAR_EPOCH: u32 = 1;
pub const GO_GRAMMAR_EPOCH: u32 = 1;
pub const JAVA_GRAMMAR_EPOCH: u32 = 1;
pub const CSHARP_GRAMMAR_EPOCH: u32 = 1;
pub const C_GRAMMAR_EPOCH: u32 = 1;
pub const CPP_GRAMMAR_EPOCH: u32 = 1;
pub const BASH_GRAMMAR_EPOCH: u32 = 1;
pub const KOTLIN_GRAMMAR_EPOCH: u32 = 1;
pub const SWIFT_GRAMMAR_EPOCH: u32 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AstV2Error {
    #[error("parse_error: {0}")]
    ParseError(String),
    #[error("unsupported language for AST-v2: {0}")]
    UnsupportedLanguage(String),
}

#[allow(dead_code)]
pub(crate) fn write_frame(hasher: &mut Hasher, tag: &[u8], payload: &[u8]) {
    hasher.update(tag);
    hasher.update(&(payload.len() as u32).to_le_bytes());
    hasher.update(payload);
}

#[derive(Debug, Clone)]
pub(crate) struct SigCandidate {
    pub group_key: (Option<String>, String, String),
    pub always_hash: bool,
    pub full_sig: String,
}

#[allow(dead_code)]
pub(crate) fn assign_sig_hashes(items: &[SigCandidate]) -> Vec<(Option<String>, bool)> {
    assign_sig_hashes_with_hasher(items, |sig| {
        let digest = blake3::hash(sig.as_bytes());
        hex::encode(&digest.as_bytes()[..16])
    })
}

pub(crate) fn assign_sig_hashes_with_hasher<F>(
    items: &[SigCandidate],
    hash_fn_128_hex: F,
) -> Vec<(Option<String>, bool)>
where
    F: Fn(&str) -> String,
{
    use std::collections::{BTreeMap, BTreeSet};

    let mut group_indices: BTreeMap<&(Option<String>, String, String), Vec<usize>> =
        BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        group_indices.entry(&item.group_key).or_default().push(idx);
    }

    let mut out = vec![(None, false); items.len()];
    for indices in group_indices.values() {
        if indices.len() == 1 && !items[indices[0]].always_hash {
            out[indices[0]] = (None, false);
            continue;
        }

        let mut full_hashes: Vec<String> = Vec::with_capacity(indices.len());
        let mut prefix64_to_sigs: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for &idx in indices {
            let h128 = hash_fn_128_hex(&items[idx].full_sig);
            let p64 = h128[..16.min(h128.len())].to_string();
            prefix64_to_sigs
                .entry(p64)
                .or_default()
                .insert(items[idx].full_sig.as_str());
            full_hashes.push(h128);
        }

        let mut sig_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for &idx in indices {
            *sig_counts.entry(items[idx].full_sig.as_str()).or_insert(0) += 1;
        }
        let mut sig_seen: BTreeMap<&str, usize> = BTreeMap::new();

        for (pos, &idx) in indices.iter().enumerate() {
            let sig = items[idx].full_sig.as_str();
            let h128 = &full_hashes[pos];
            let p64 = &h128[..16.min(h128.len())];
            let needs_128 = prefix64_to_sigs
                .get(p64)
                .is_some_and(|distinct| distinct.len() > 1);
            let base = if needs_128 { h128.as_str() } else { p64 };
            let total_dup = sig_counts.get(sig).copied().unwrap_or(1);
            if total_dup > 1 {
                let ord = sig_seen.entry(sig).or_insert(0);
                *ord += 1;
                out[idx] = (Some(format!("{base}_{ord}")), true);
            } else {
                out[idx] = (Some(base.to_string()), false);
            }
        }
    }
    out
}

#[cfg(any(
    feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-java", feature = "lang-go", feature = "lang-c",
    feature = "lang-cpp", feature = "lang-csharp",
))]
pub(crate) fn assign_sig_hashes_admitted(
    items: &[SigCandidate], scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<Vec<(Option<String>, bool)>, crate::resource::ResourceBudgetError> {
    let Some(scratch) = scratch else {
        return Ok(assign_sig_hashes(items));
    };
    assign_packed_sig_hashes(items, scratch, |signature| {
        let digest = blake3::hash(signature.as_bytes());
        digest.as_bytes()[..16].try_into().expect("128-bit BLAKE3 prefix")
    })
}

#[cfg(any(
    feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript",
    feature = "lang-swift", feature = "lang-java", feature = "lang-go", feature = "lang-c",
    feature = "lang-cpp", feature = "lang-csharp",
))]
fn assign_packed_sig_hashes(
    items: &[SigCandidate],
    scratch: &mut crate::partition_driver::RustBatchScratch,
    digest: impl Fn(&str) -> [u8; 16],
) -> Result<Vec<(Option<String>, bool)>, crate::resource::ResourceBudgetError> {
    use std::io::Write;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let exact = scratch.uses_exact_extraction_layouts();
    let mut out = if exact {
        scratch.preallocate_extraction(items.len(), "signature-assignment-output")?
    } else {
        Vec::with_capacity(items.len())
    };
    out.resize_with(items.len(), || (None, false));
    let mut order = scratch.extraction_order(items.len(), "signature-assignment-order")?;
    for index in 0..items.len() {
        order.try_push((index, [0u8; 16]))?;
    }
    order.sort_unstable_by(|left, right| items[left.0].group_key.cmp(&items[right.0].group_key));

    for group in order.as_mut_slice().chunk_by_mut(|left, right| items[left.0].group_key == items[right.0].group_key) {
        if group.len() == 1 && !items[group[0].0].always_hash {
            continue;
        }
        for (index, hash) in group.iter_mut() {
            *hash = digest(&items[*index].full_sig);
        }
        group.sort_unstable_by(|left, right| {
            (&left.1[..8], &items[left.0].full_sig, left.0)
                .cmp(&(&right.1[..8], &items[right.0].full_sig, right.0))
        });
        for prefix in group.chunk_by(|left, right| left.1[..8] == right.1[..8]) {
            // Signature spelling and input ordinal are sorted within each
            // prefix. Distinct spellings with the same prefix use all 128 bits.
            let last = prefix.last().expect("nonempty signature prefix group");
            let use_full_hash = items[prefix[0].0].full_sig != items[last.0].full_sig;
            let hash_len = if use_full_hash { 16 } else { 8 };
            for matching in prefix.chunk_by(|left, right| items[left.0].full_sig == items[right.0].full_sig) {
                let has_ordinal = matching.len() > 1;
                for (ordinal, (index, hash)) in matching.iter().enumerate() {
                    let mut suffix = [0u8; 40];
                    let suffix_len = if has_ordinal {
                        let mut out = std::io::Cursor::new(suffix.as_mut_slice());
                        write!(out, "_{}", ordinal + 1).expect("usize suffix fits in 40 bytes");
                        out.position() as usize
                    } else {
                        0
                    };
                    let text_cap = 2 * hash_len + suffix_len;
                    let mut text = if exact {
                        scratch.preallocate_extraction(text_cap, "signature-assignment-text")?
                    } else {
                        Vec::with_capacity(text_cap)
                    };
                    for &byte in &hash[..hash_len] {
                        text.push(HEX[(byte >> 4) as usize]);
                        text.push(HEX[(byte & 0xf) as usize]);
                    }
                    text.extend_from_slice(&suffix[..suffix_len]);
                    out[*index] = (Some(String::from_utf8(text).expect("hexadecimal signature hash")), has_ordinal);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(feature = "lang-python")]
fn is_python_enclosing_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class_definition"
            | "function_definition"
            | "decorated_definition"
            | "if_statement"
            | "elif_clause"
            | "else_clause"
            | "try_statement"
            | "except_clause"
            | "finally_clause"
            | "with_statement"
            | "for_statement"
            | "while_statement"
            | "match_statement"
            | "case_clause"
    )
}

/// Parse-error invariant (ADR-004): returns `true` if `target` subtree OR any enclosing
/// non-module scope contains an `ERROR` or `MISSING` node (never poisons unrelated siblings).
#[cfg(feature = "lang-python")]
pub fn has_parse_error_in_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }

    let t_start = target.start_byte();
    let t_end = target.end_byte();

    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        let kind = cur.kind();
        if is_python_enclosing_scope_kind(kind) && cur.has_error() {
            return true;
        }
        if kind == "module" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        cur_opt = cur.parent();
    }
    false
}

/// Allowlist Python pragmas that affect runtime/type behavior (`# type: ...`).
/// Ordinary comments return `None` and are stripped for comment invariance.
#[cfg(feature = "lang-python")]
pub fn is_allowlisted_python_pragma(comment_text: &str) -> Option<String> {
    let stripped = comment_text.trim().trim_start_matches('#').trim();
    let low = stripped.to_ascii_lowercase();
    if low.starts_with("type:") {
        let normalized = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
        Some(normalized)
    } else {
        None
    }
}

#[cfg(feature = "lang-python")]
fn has_interpolation_descendant(node: Node<'_>) -> bool {
    if node.kind() == "interpolation" {
        return true;
    }
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            if has_interpolation_descendant(cursor.node()) {
                return true;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    false
}

#[cfg(feature = "lang-python")]
fn is_plain_python_string_node(node: Node<'_>, source: &[u8]) -> bool {
    match node.kind() {
        "string" => {
            if has_interpolation_descendant(node) {
                return false;
            }
            let Some(raw) = source.get(node.start_byte()..node.end_byte()) else {
                return false;
            };
            let Some(quote_idx) = raw.iter().position(|b| *b == b'"' || *b == b'\'') else {
                return false;
            };
            let prefix = &raw[..quote_idx];
            matches!(prefix, b"" | b"r" | b"R" | b"u" | b"U")
        }
        "concatenated_string" => {
            let mut cursor = node.walk();
            let mut count = 0usize;
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "comment" {
                    continue;
                }
                count += 1;
                if !is_plain_python_string_node(ch, source) {
                    return false;
                }
            }
            count > 0
        }
        _ => false,
    }
}

/// Extract the underlying plain Python `str` literal node if `node` is a valid docstring
/// statement (no `f`/`b`/`t` prefixes, no interpolation, and conservative parenthesized handling).
#[cfg(feature = "lang-python")]
pub(crate) fn extract_python_docstring_literal_node<'a>(
    node: Node<'a>,
    source: &[u8],
) -> Option<Node<'a>> {
    if node.kind() != "expression_statement" {
        return None;
    }
    let mut cursor = node.walk();
    let exprs: Vec<Node<'a>> = node
        .named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .collect();
    if exprs.len() != 1 {
        return None;
    }
    let expr = exprs[0];
    match expr.kind() {
        "string" | "concatenated_string" => {
            is_plain_python_string_node(expr, source).then_some(expr)
        }
        "parenthesized_expression" => {
            let mut c_all = expr.walk();
            if expr.children(&mut c_all).any(|c| c.kind() == ",") {
                return None;
            }
            let mut c_named = expr.walk();
            let inners: Vec<Node<'a>> = expr
                .named_children(&mut c_named)
                .filter(|c| c.kind() != "comment")
                .collect();
            if inners.len() != 1 {
                return None;
            }
            let inner = inners[0];
            (matches!(inner.kind(), "string" | "concatenated_string")
                && is_plain_python_string_node(inner, source))
            .then_some(inner)
        }
        _ => None,
    }
}

/// Detect Python docstring statement (`expression_statement` whose sole expression is a plain `str`
/// literal without `f`/`b`/`t` prefixes or interpolation).
#[cfg(feature = "lang-python")]
pub fn is_python_docstring_stmt(node: Node<'_>, source: &[u8]) -> bool {
    extract_python_docstring_literal_node(node, source).is_some()
}

#[cfg(feature = "lang-python")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AstTokenClass {
    FormattingTrivia,
    AtomicLiteralPayload,
    InterleavedLiteralContainer,
    SyntacticNode,
}

#[cfg(feature = "lang-python")]
pub(crate) fn classify_python_ast_node(node: Node<'_>) -> AstTokenClass {
    match node.kind() {
        "line_continuation" | "newline" | "indent" | "dedent" => AstTokenClass::FormattingTrivia,
        "string_content" => AstTokenClass::AtomicLiteralPayload,
        "format_specifier" => AstTokenClass::InterleavedLiteralContainer,
        _ => AstTokenClass::SyntacticNode,
    }
}

/// Hash AST tokens for signature/type/decorator canonicalization, ignoring formatting whitespace
/// and comments while preserving significant whitespace inside string literals and format specifiers.
#[cfg(feature = "lang-python")]
pub(crate) fn hash_canonical_ast_tokens(node: Node<'_>, source: &[u8], hasher: &mut Hasher) {
    if node.kind() == "comment" {
        return;
    }
    match classify_python_ast_node(node) {
        AstTokenClass::FormattingTrivia => {}
        AstTokenClass::AtomicLiteralPayload => {
            write_frame(hasher, b"T", node.kind().as_bytes());
            write_frame(hasher, b"V", &source[node.start_byte()..node.end_byte()]);
        }
        AstTokenClass::InterleavedLiteralContainer => {
            write_frame(hasher, b"N(", node.kind().as_bytes());
            let mut cursor_byte = node.start_byte();
            let mut cursor = node.walk();
            if cursor.goto_first_child() {
                loop {
                    let child = cursor.node();
                    if child.start_byte() > cursor_byte {
                        write_frame(hasher, b"V", &source[cursor_byte..child.start_byte()]);
                    }
                    hash_canonical_ast_tokens(child, source, hasher);
                    cursor_byte = child.end_byte().max(cursor_byte);
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
            if node.end_byte() > cursor_byte {
                write_frame(hasher, b"V", &source[cursor_byte..node.end_byte()]);
            }
            hasher.update(b")N");
        }
        AstTokenClass::SyntacticNode => {
            if node.child_count() == 0 {
                let tok = &source[node.start_byte()..node.end_byte()];
                write_frame(hasher, b"T", node.kind().as_bytes());
                write_frame(hasher, b"V", tok);
                return;
            }
            write_frame(hasher, b"N(", node.kind().as_bytes());
            let mut cursor = node.walk();
            if cursor.goto_first_child() {
                loop {
                    hash_canonical_ast_tokens(cursor.node(), source, hasher);
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
            hasher.update(b")N");
        }
    }
}

#[cfg(feature = "lang-python")]
fn serialize_node(
    node: Node<'_>,
    field_name: Option<&str>,
    source: &[u8],
    hasher: &mut Hasher,
    in_def_block: bool,
) {
    if node.kind() == "comment" {
        if let Ok(txt) = std::str::from_utf8(&source[node.start_byte()..node.end_byte()]) {
            if let Some(pragma) = is_allowlisted_python_pragma(txt) {
                write_frame(hasher, b"P", pragma.as_bytes());
            }
        }
        return;
    }

    match classify_python_ast_node(node) {
        AstTokenClass::FormattingTrivia => return,
        AstTokenClass::AtomicLiteralPayload => {
            write_frame(hasher, b"N(", node.kind().as_bytes());
            write_frame(hasher, b"F", field_name.unwrap_or("").as_bytes());
            write_frame(hasher, b"L", &source[node.start_byte()..node.end_byte()]);
            hasher.update(b")N");
            return;
        }
        AstTokenClass::InterleavedLiteralContainer => {
            write_frame(hasher, b"N(", node.kind().as_bytes());
            write_frame(hasher, b"F", field_name.unwrap_or("").as_bytes());
            let mut cursor_byte = node.start_byte();
            let mut cursor = node.walk();
            if cursor.goto_first_child() {
                loop {
                    let fname = cursor.field_name();
                    let child = cursor.node();
                    if child.start_byte() > cursor_byte {
                        write_frame(hasher, b"L", &source[cursor_byte..child.start_byte()]);
                    }
                    serialize_node(child, fname, source, hasher, false);
                    cursor_byte = child.end_byte().max(cursor_byte);
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
            if node.end_byte() > cursor_byte {
                write_frame(hasher, b"L", &source[cursor_byte..node.end_byte()]);
            }
            hasher.update(b")N");
            return;
        }
        AstTokenClass::SyntacticNode => {}
    }

    write_frame(hasher, b"N(", node.kind().as_bytes());
    write_frame(hasher, b"F", field_name.unwrap_or("").as_bytes());

    if node.child_count() == 0 {
        let tok = &source[node.start_byte()..node.end_byte()];
        write_frame(hasher, b"L", tok);
        hasher.update(b")N");
        return;
    }

    let is_def_body_block = in_def_block && node.kind() == "block";
    let child_in_def = matches!(node.kind(), "function_definition" | "class_definition");

    let mut cursor = node.walk();
    if is_def_body_block {
        let mut children_vec: Vec<(Option<&'static str>, Node<'_>)> = Vec::new();
        if cursor.goto_first_child() {
            loop {
                children_vec.push((cursor.field_name(), cursor.node()));
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        let mut skipped_docstring = false;
        let mut emitted_non_doc_stmt = false;
        for (fname, child) in children_vec {
            if !skipped_docstring
                && child.kind() != "comment"
                && !matches!(classify_python_ast_node(child), AstTokenClass::FormattingTrivia)
            {
                if is_python_docstring_stmt(child, source) {
                    skipped_docstring = true;
                    continue;
                }
                skipped_docstring = true;
            }
            if child.kind() != "comment"
                && !matches!(classify_python_ast_node(child), AstTokenClass::FormattingTrivia)
            {
                emitted_non_doc_stmt = true;
            }
            serialize_node(child, fname, source, hasher, false);
        }
        if !emitted_non_doc_stmt {
            write_frame(hasher, b"D", b"DOC_ONLY");
        }
    } else if cursor.goto_first_child() {
        loop {
            let fname = cursor.field_name();
            let child = cursor.node();
            serialize_node(child, fname, source, hasher, child_in_def);
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }

    hasher.update(b")N");
}

/// Compute canonical 128-bit `ast-v2` fingerprint for a Python class or function node.
#[cfg(feature = "lang-python")]
pub fn compute_python_ast_v2(
    target_node: Node<'_>,
    source: &[u8],
) -> Result<Fingerprint, AstV2Error> {
    let walk_root = match target_node.parent() {
        Some(p) if p.kind() == "decorated_definition" => p,
        _ => target_node,
    };

    if has_parse_error_in_subtree_or_scope(walk_root) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }

    let mut hasher = Hasher::new();
    write_frame(&mut hasher, b"HDR", b"python:v1");
    serialize_node(walk_root, None, source, &mut hasher, false);

    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);

    Ok(Fingerprint::AstV2 {
        lang: "python".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: PYTHON_GRAMMAR_EPOCH,
        blake3_128,
    })
}

/// Verify `ast-v2:<lang>:<normalizer_ver>:<grammar_epoch>:<32hex>` matches expected metadata.
pub fn ast_v2_metadata_compatible(
    saved: &str,
    expected_lang: &str,
    expected_norm: u16,
    expected_epoch: u32,
) -> bool {
    let trimmed = saved.trim();
    let mut parts = trimmed.split(':');
    let Some("ast-v2") = parts.next() else {
        return false;
    };
    let Some(lang) = parts.next() else {
        return false;
    };
    let Some(norm_s) = parts.next() else {
        return false;
    };
    let Some(epoch_s) = parts.next() else {
        return false;
    };
    let Some(hex_s) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    lang == expected_lang
        && norm_s.parse::<u16>().ok() == Some(expected_norm)
        && epoch_s.parse::<u32>().ok() == Some(expected_epoch)
        && hex_s.len() == 32
        && hex_s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum TsJsDirective {
    UseStrict = 0,
    UseClient = 1,
    UseServer = 2,
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
impl TsJsDirective {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UseStrict => "use strict",
            Self::UseClient => "use client",
            Self::UseServer => "use server",
        }
    }
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
#[derive(Debug, Default)]
pub struct TsJsAstContext<'a> {
    pub directives: &'a [String],
    pub export_kind: &'a str,
    pub decl_kind: &'a str,
    pub decorators: &'a [Node<'a>],
    pub pragmas: &'a [String],
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
fn allowlisted_ts_js_pragma_inner(comment_text: &str) -> Option<&str> {
    let trimmed = comment_text.trim();
    let inner = if let Some(rest) = trimmed.strip_prefix("//") {
        rest.trim()
    } else {
        let rest = trimmed.strip_prefix("/*").and_then(|s| s.strip_suffix("*/"))?;
        rest.trim().trim_start_matches('*').trim()
    };
    let bytes = inner.as_bytes();
    let matches_prefix = [
        b"@ts-ignore".as_slice(),
        b"@ts-expect-error".as_slice(),
        b"@ts-nocheck".as_slice(),
        b"@ts-check".as_slice(),
    ]
    .into_iter()
    .any(|pfx| bytes.len() >= pfx.len() && bytes[..pfx.len()].eq_ignore_ascii_case(pfx));
    matches_prefix.then_some(inner)
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub fn is_allowlisted_ts_js_pragma(comment_text: &str) -> Option<String> {
    let inner = allowlisted_ts_js_pragma_inner(comment_text)?;
    let normalized = inner.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(normalized)
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub(crate) fn write_allowlisted_ts_js_pragma_frame(comment_text: &str, hasher: &mut Hasher) {
    let Some(inner) = allowlisted_ts_js_pragma_inner(comment_text) else {
        return;
    };
    let mut norm_len = 0usize;
    let mut count = 0usize;
    for word in inner.split_whitespace() {
        norm_len += word.len();
        if count > 0 {
            norm_len += 1;
        }
        count += 1;
    }
    hasher.update(b"P");
    hasher.update(&(norm_len as u32).to_le_bytes());
    for (idx, word) in inner.split_whitespace().enumerate() {
        if idx > 0 {
            hasher.update(b" ");
        }
        hasher.update(word.as_bytes());
    }
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
fn is_ts_js_enclosing_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "abstract_class_declaration"
            | "class"
            | "interface_declaration"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "generator_function"
            | "export_statement"
            | "lexical_declaration"
            | "variable_declaration"
            | "internal_module"
            | "module"
            | "ambient_declaration"
            | "if_statement"
            | "else_clause"
            | "try_statement"
            | "catch_clause"
            | "finally_clause"
            | "for_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "case_clause"
    )
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub fn has_ts_js_parse_error_in_subtree_or_scope(
    target: Node<'_>,
    extra_context_nodes: &[Node<'_>],
) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    for ctx in extra_context_nodes {
        if ctx.has_error() || ctx.is_error() || ctx.is_missing() {
            return true;
        }
    }

    let t_start = target.start_byte();
    let t_end = target.end_byte();

    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        let kind = cur.kind();
        if is_ts_js_enclosing_scope_kind(kind) && cur.has_error() {
            return true;
        }
        if kind == "program" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
fn serialize_ts_js_node(
    node: Node<'_>,
    field_name: Option<&str>,
    source: &[u8],
    hasher: &mut Hasher,
) {
    if node.kind() == "comment" {
        if let Ok(txt) = std::str::from_utf8(&source[node.start_byte()..node.end_byte()]) {
            write_allowlisted_ts_js_pragma_frame(txt, hasher);
        }
        return;
    }

    write_frame(hasher, b"N(", node.kind().as_bytes());
    write_frame(hasher, b"F", field_name.unwrap_or("").as_bytes());

    if node.child_count() == 0
        || matches!(
            node.kind(),
            "jsx_text" | "string_fragment" | "template_chars" | "regex_pattern"
        )
    {
        let tok = &source[node.start_byte()..node.end_byte()];
        write_frame(hasher, b"L", tok);
        hasher.update(b")N");
        return;
    }

    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let fname = cursor.field_name();
            let child = cursor.node();
            serialize_ts_js_node(child, fname, source, hasher);
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }

    hasher.update(b")N");
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub(crate) fn hash_canonical_ts_js_tokens(node: Node<'_>, source: &[u8], hasher: &mut Hasher) {
    serialize_ts_js_node(node, None, source, hasher);
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
pub fn compute_ts_js_ast_v2(
    lang: &str,
    epoch: u32,
    walk_root: Node<'_>,
    source: &[u8],
    ctx: &TsJsAstContext<'_>,
) -> Result<Fingerprint, AstV2Error> {
    compute_ts_js_ast_v2_inner(
        lang,
        epoch,
        walk_root,
        source,
        ctx.decorators,
        |hasher| {
            write_frame(hasher, b"CTX_DIRECTIVES", &(ctx.directives.len() as u32).to_le_bytes());
            for d in ctx.directives {
                write_frame(hasher, b"DIR", d.as_bytes());
            }
        },
        ctx.export_kind,
        ctx.decl_kind,
        |hasher| {
            for pragma in ctx.pragmas {
                write_frame(hasher, b"P", pragma.as_bytes());
            }
        },
    )
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_ts_js_ast_v2_compact(
    lang: &str,
    epoch: u32,
    walk_root: Node<'_>,
    source: &[u8],
    directives: &[TsJsDirective],
    export_kind: &str,
    decl_kind: &str,
    decorators: &[Node<'_>],
    comment_nodes: &[Node<'_>],
) -> Result<Fingerprint, AstV2Error> {
    compute_ts_js_ast_v2_inner(
        lang,
        epoch,
        walk_root,
        source,
        decorators,
        |hasher| {
            write_frame(hasher, b"CTX_DIRECTIVES", &(directives.len() as u32).to_le_bytes());
            for &d in directives {
                write_frame(hasher, b"DIR", d.as_str().as_bytes());
            }
        },
        export_kind,
        decl_kind,
        |hasher| {
            for c in comment_nodes {
                if let Ok(txt) = std::str::from_utf8(&source[c.start_byte()..c.end_byte()]) {
                    write_allowlisted_ts_js_pragma_frame(txt, hasher);
                }
            }
        },
    )
}

#[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
#[allow(clippy::too_many_arguments)]
fn compute_ts_js_ast_v2_inner(
    lang: &str,
    epoch: u32,
    walk_root: Node<'_>,
    source: &[u8],
    decorators: &[Node<'_>],
    hash_directives: impl FnOnce(&mut Hasher),
    export_kind: &str,
    decl_kind: &str,
    hash_pragmas: impl FnOnce(&mut Hasher),
) -> Result<Fingerprint, AstV2Error> {
    use std::io::Write;
    if has_ts_js_parse_error_in_subtree_or_scope(walk_root, decorators) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }

    let mut hasher = Hasher::new();
    let mut hdr_buf = [0u8; 64];
    let mut hdr_cur = std::io::Cursor::new(hdr_buf.as_mut_slice());
    if write!(hdr_cur, "{lang}:v{AST_V2_NORMALIZER_VER}:e{epoch}").is_ok() {
        let len = hdr_cur.position() as usize;
        write_frame(&mut hasher, b"HDR", &hdr_buf[..len]);
    } else {
        let hdr = format!("{lang}:v{AST_V2_NORMALIZER_VER}:e{epoch}");
        write_frame(&mut hasher, b"HDR", hdr.as_bytes());
    }

    hash_directives(&mut hasher);
    write_frame(&mut hasher, b"CTX_EXPORT", export_kind.as_bytes());
    write_frame(&mut hasher, b"CTX_DECL", decl_kind.as_bytes());
    write_frame(
        &mut hasher,
        b"CTX_DECORATORS",
        &(decorators.len() as u32).to_le_bytes(),
    );
    for dec in decorators {
        serialize_ts_js_node(*dec, Some("decorator"), source, &mut hasher);
    }
    hash_pragmas(&mut hasher);

    serialize_ts_js_node(walk_root, None, source, &mut hasher);

    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);

    Ok(Fingerprint::AstV2 {
        lang: lang.to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: epoch,
        blake3_128,
    })
}

#[cfg(any(
    feature = "lang-python",
    feature = "lang-typescript",
    feature = "lang-javascript",
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub(crate) const BOUNDED_HASH_BUF_CAP: usize = 16 * 1024;

#[cfg(any(
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
pub(crate) struct BoundedBufHasher<'a> {
    hasher: &'a mut Hasher,
    buf: &'a mut Vec<u8>,
}

#[cfg(any(
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
impl<'a> BoundedBufHasher<'a> {
    pub(crate) fn new(hasher: &'a mut Hasher, buf: &'a mut Vec<u8>) -> Self {
        buf.clear();
        if buf.capacity() < BOUNDED_HASH_BUF_CAP {
            buf.reserve_exact(BOUNDED_HASH_BUF_CAP - buf.len());
        }
        Self { hasher, buf }
    }

    #[inline]
    pub(crate) fn write_bytes(&mut self, data: &[u8]) {
        if self.buf.len() + data.len() <= BOUNDED_HASH_BUF_CAP {
            self.buf.extend_from_slice(data);
        } else {
            if !self.buf.is_empty() {
                self.hasher.update(self.buf);
                self.buf.clear();
            }
            if data.len() <= BOUNDED_HASH_BUF_CAP {
                self.buf.extend_from_slice(data);
            } else {
                self.hasher.update(data);
            }
        }
    }

    #[inline]
    pub(crate) fn write_ast_frame(&mut self, tag: &[u8], payload: &[u8]) {
        self.write_bytes(tag);
        self.write_bytes(&(payload.len() as u32).to_le_bytes());
        self.write_bytes(payload);
    }

    #[cfg(feature = "lang-rust")]
    #[inline]
    pub(crate) fn write_body_frame(&mut self, tag: &[u8], data: &[u8]) {
        self.write_bytes(&(tag.len() as u32).to_le_bytes());
        self.write_bytes(tag);
        self.write_bytes(&(data.len() as u32).to_le_bytes());
        self.write_bytes(data);
    }

    #[inline]
    pub(crate) fn finish(&mut self) {
        if !self.buf.is_empty() {
            self.hasher.update(self.buf);
            self.buf.clear();
        }
    }
}

#[cfg(feature = "lang-rust")]
#[derive(Debug, Default)]
pub struct RustAstContext<'a> {
    pub attrs: &'a [Node<'a>],
    pub impl_item: Option<Node<'a>>,
    pub trait_item: Option<Node<'a>>,
}

#[cfg(feature = "lang-rust")]
fn is_rust_enclosing_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "impl_item"
            | "trait_item"
            | "struct_item"
            | "enum_item"
            | "union_item"
            | "mod_item"
            | "function_item"
            | "foreign_mod_item"
            | "macro_definition"
            | "block"
            | "if_expression"
            | "match_expression"
            | "loop_expression"
            | "for_expression"
            | "while_expression"
    )
}

#[cfg(feature = "lang-rust")]
pub fn has_rust_parse_error_in_subtree_or_scope(
    target: Node<'_>,
    extra_context_nodes: &[Node<'_>],
) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    for ctx in extra_context_nodes {
        if ctx.has_error() || ctx.is_error() || ctx.is_missing() {
            return true;
        }
    }

    let t_start = target.start_byte();
    let t_end = target.end_byte();

    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        let kind = cur.kind();
        if is_rust_enclosing_scope_kind(kind) && cur.has_error() {
            return true;
        }
        if kind == "source_file" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(any(
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
trait AstFrameSink {
    #[allow(dead_code)]
    fn write_ast_frame(&mut self, tag: &[u8], payload: &[u8]);
    fn write_raw(&mut self, bytes: &[u8]);
}

#[cfg(any(
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp"
))]
impl AstFrameSink for Hasher {
    #[inline]
    fn write_ast_frame(&mut self, tag: &[u8], payload: &[u8]) {
        write_frame(self, tag, payload);
    }

    #[inline]
    fn write_raw(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

#[cfg(any(
    feature = "lang-rust",
    feature = "lang-go",
    feature = "lang-java",
    feature = "lang-csharp",
    feature = "lang-c",
    feature = "lang-cpp",
    feature = "lang-bash",
    feature = "lang-kotlin",
    feature = "lang-swift"
))]
impl<'a> AstFrameSink for BoundedBufHasher<'a> {
    #[inline]
    fn write_ast_frame(&mut self, tag: &[u8], payload: &[u8]) {
        BoundedBufHasher::write_ast_frame(self, tag, payload);
    }

    #[inline]
    fn write_raw(&mut self, bytes: &[u8]) {
        BoundedBufHasher::write_bytes(self, bytes);
    }
}

#[cfg(feature = "lang-rust")]
fn serialize_rust_node_cursor<'a, S: AstFrameSink>(
    root: Node<'a>,
    root_field_name: Option<&str>,
    source: &[u8],
    sink: &mut S,
    skip_declaration_list: bool,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth: usize = 0;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let skip = matches!(kind, "line_comment" | "block_comment")
            || (skip_declaration_list && kind == "declaration_list");
        let descended = if !skip {
            let fname = if depth == 0 {
                root_field_name
            } else {
                cursor.field_name()
            };
            sink.write_ast_frame(b"N(", kind.as_bytes());
            sink.write_ast_frame(b"F", fname.unwrap_or("").as_bytes());
            if node.child_count() == 0
                || matches!(
                    kind,
                    "raw_string_literal"
                        | "string_literal"
                        | "byte_string_literal"
                        | "raw_byte_string_literal"
                )
            {
                let tok = &source[node.start_byte()..node.end_byte()];
                sink.write_ast_frame(b"L", tok);
                sink.write_raw(b")N");
                false
            } else if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        } else {
            false
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-rust")]
pub(crate) fn hash_canonical_rust_tokens(node: Node<'_>, source: &[u8], hasher: &mut Hasher) {
    let mut cursor = node.walk();
    serialize_rust_node_cursor(node, None, source, hasher, false, &mut cursor);
}

#[cfg(feature = "lang-rust")]
pub(crate) fn compute_rust_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    attrs: &[Node<'a>],
    impl_item: Option<Node<'a>>,
    trait_item: Option<Node<'a>>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    let mut extra = attrs.to_vec();
    if let Some(im) = impl_item {
        extra.push(im);
    }
    if let Some(tr) = trait_item {
        extra.push(tr);
    }
    if has_rust_parse_error_in_subtree_or_scope(walk_root, &extra) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }

    let mut hasher = Hasher::new();
    let hdr = format!("rust:v{AST_V2_NORMALIZER_VER}:e{RUST_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        bhash.write_ast_frame(b"CTX_ATTRS", &(attrs.len() as u32).to_le_bytes());
        for attr in attrs {
            serialize_rust_node_cursor(*attr, Some("attribute"), source, &mut bhash, false, cursor);
        }
        if let Some(im) = impl_item {
            bhash.write_ast_frame(b"CTX_IMPL", b"1");
            serialize_rust_node_cursor(im, Some("impl_header"), source, &mut bhash, true, cursor);
        } else {
            bhash.write_ast_frame(b"CTX_IMPL", b"0");
        }
        if let Some(tr) = trait_item {
            bhash.write_ast_frame(b"CTX_TRAIT", b"1");
            serialize_rust_node_cursor(tr, Some("trait_header"), source, &mut bhash, true, cursor);
        } else {
            bhash.write_ast_frame(b"CTX_TRAIT", b"0");
        }
        serialize_rust_node_cursor(walk_root, None, source, &mut bhash, false, cursor);
        bhash.finish();
    }

    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);

    Ok(Fingerprint::AstV2 {
        lang: "rust".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: RUST_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-rust")]
pub fn compute_rust_ast_v2(
    walk_root: Node<'_>,
    source: &[u8],
    ctx: &RustAstContext<'_>,
) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_rust_ast_v2_reusing(
        walk_root,
        source,
        ctx.attrs,
        ctx.impl_item,
        ctx.trait_item,
        &mut cursor,
        &mut buf,
    )
}

#[cfg(feature = "lang-go")]
#[derive(Debug, Default)]
pub struct GoAstContext<'a> {
    pub directives: &'a [String],
    pub extra_context_nodes: &'a [Node<'a>],
}

/// Allowlist Go compiler/tool directives attached to declarations (`//go:...` with no space).
/// Ordinary comments, doc comments, spaced `// go:...`, and file-level `//go:build` / `// +build`
/// return `None`. Preserves exact trimmed payload bytes without collapsing internal whitespace.
#[cfg(feature = "lang-go")]
pub fn is_allowlisted_go_directive(comment_text: &str) -> Option<String> {
    allowlisted_go_directive(comment_text).map(str::to_owned)
}

#[cfg(feature = "lang-go")]
pub(crate) fn allowlisted_go_directive(comment_text: &str) -> Option<&str> {
    let trimmed = comment_text.trim();
    if !trimmed.starts_with("//go:") {
        return None;
    }
    let kw = trimmed.split_whitespace().next()?;
    if matches!(
        kw,
        "//go:embed"
            | "//go:linkname"
            | "//go:noinline"
            | "//go:nosplit"
            | "//go:noescape"
            | "//go:norace"
            | "//go:notinheap"
            | "//go:uintptrescapes"
            | "//go:wasmimport"
            | "//go:wasmexport"
            | "//go:cgo_export_static"
            | "//go:cgo_export_dynamic"
            | "//go:cgo_import_static"
            | "//go:cgo_import_dynamic"
            | "//go:cgo_ldflag"
            | "//go:cgo_unsafe_args"
            | "//go:generate"
    ) {
        Some(trimmed)
    } else {
        None
    }
}

#[cfg(feature = "lang-go")]
fn is_go_enclosing_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "method_declaration"
            | "block"
            | "struct_type"
            | "interface_type"
    )
}

#[cfg(feature = "lang-go")]
pub fn has_go_parse_error_in_subtree_or_scope(
    target: Node<'_>,
    extra_context_nodes: &[Node<'_>],
) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    for ctx in extra_context_nodes {
        if ctx.has_error() || ctx.is_error() || ctx.is_missing() {
            return true;
        }
    }

    let t_start = target.start_byte();
    let t_end = target.end_byte();

    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        let kind = cur.kind();
        if is_go_enclosing_scope_kind(kind) && cur.has_error() {
            return true;
        }
        if kind == "source_file" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-go")]
fn serialize_go_node_cursor<'a, S: AstFrameSink>(
    root: Node<'a>,
    source: &[u8],
    sink: &mut S,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth: usize = 0;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let descended = if kind == "comment" {
            if let Ok(txt) = std::str::from_utf8(&source[node.start_byte()..node.end_byte()]) {
                if let Some(dir) = is_allowlisted_go_directive(txt) {
                    sink.write_ast_frame(b"P", dir.as_bytes());
                }
            }
            false
        } else {
            let fname = if depth == 0 { None } else { cursor.field_name() };
            sink.write_ast_frame(b"N(", kind.as_bytes());
            sink.write_ast_frame(b"F", fname.unwrap_or("").as_bytes());
            if node.child_count() == 0
                || matches!(
                    kind,
                    "interpreted_string_literal" | "raw_string_literal" | "rune_literal"
                )
            {
                let tok = &source[node.start_byte()..node.end_byte()];
                sink.write_ast_frame(b"L", tok);
                sink.write_raw(b")N");
                false
            } else if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-go")]
pub(crate) fn compute_go_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    ctx: &GoAstContext<'_>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    if has_go_parse_error_in_subtree_or_scope(walk_root, ctx.extra_context_nodes) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }

    let mut hasher = Hasher::new();
    let hdr = format!("go:v{AST_V2_NORMALIZER_VER}:e{GO_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        bhash.write_ast_frame(
            b"CTX_DIRECTIVES",
            &(ctx.directives.len() as u32).to_le_bytes(),
        );
        for d in ctx.directives {
            bhash.write_ast_frame(b"DIR", d.as_bytes());
        }
        serialize_go_node_cursor(walk_root, source, &mut bhash, cursor);
        bhash.finish();
    }

    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);

    Ok(Fingerprint::AstV2 {
        lang: "go".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: GO_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-java")]
#[derive(Debug, Default)]
pub struct JavaAstContext<'a> {
    pub modifiers: Option<Node<'a>>,
    pub field_type: Option<Node<'a>>,
    pub record_parameters: Option<Node<'a>>,
    pub extra_context_nodes: &'a [Node<'a>],
}

#[cfg(feature = "lang-java")]
fn is_java_container_body_kind(kind: &str) -> bool {
    matches!(
        kind,
        "program"
            | "class_body"
            | "interface_body"
            | "enum_body"
            | "enum_body_declarations"
            | "annotation_type_body"
    )
}

#[cfg(feature = "lang-java")]
fn is_java_type_decl_kind(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

#[cfg(feature = "lang-java")]
fn is_java_enclosing_stmt_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "static_initializer"
            | "block"
            | "if_statement"
            | "try_statement"
            | "try_with_resources_statement"
            | "catch_clause"
            | "finally_clause"
            | "for_statement"
            | "enhanced_for_statement"
            | "while_statement"
            | "do_statement"
            | "switch_expression"
            | "switch_block"
    )
}

#[cfg(feature = "lang-java")]
pub fn has_java_parse_error_in_subtree_or_scope(
    target: Node<'_>,
    extra_context_nodes: &[Node<'_>],
) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    for ctx in extra_context_nodes {
        if ctx.has_error() || ctx.is_error() || ctx.is_missing() {
            return true;
        }
    }

    let t_start = target.start_byte();
    let t_end = target.end_byte();

    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        let kind = cur.kind();
        if kind == "program" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        } else if is_java_container_body_kind(kind) {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if child.is_error() || child.is_missing() {
                    return true;
                }
            }
        } else if is_java_type_decl_kind(kind) {
            let body_id = cur.child_by_field_name("body").map(|b| b.id());
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if Some(child.id()) != body_id
                    && (child.has_error() || child.is_error() || child.is_missing())
                {
                    return true;
                }
            }
        } else if is_java_enclosing_stmt_scope_kind(kind) && cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-java")]
fn has_java_string_interpolation(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let ch = cursor.node();
            if ch.kind() == "string_interpolation" {
                return true;
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.node().id() == node.id() {
                    return false;
                }
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return false;
                }
            }
        }
    }
    false
}

#[cfg(feature = "lang-java")]
fn serialize_java_node_cursor<'a, S: AstFrameSink>(
    root: Node<'a>,
    root_field_name: Option<&str>,
    source: &[u8],
    sink: &mut S,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth: usize = 0;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let descended = if matches!(kind, "line_comment" | "block_comment") {
            false
        } else {
            let fname = if depth == 0 {
                root_field_name
            } else {
                cursor.field_name()
            };
            sink.write_ast_frame(b"N(", kind.as_bytes());
            sink.write_ast_frame(b"F", fname.unwrap_or("").as_bytes());
            if node.child_count() == 0
                || kind == "character_literal"
                || (kind == "string_literal" && !has_java_string_interpolation(node))
            {
                let tok = &source[node.start_byte()..node.end_byte()];
                sink.write_ast_frame(b"L", tok);
                sink.write_raw(b")N");
                false
            } else if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-java")]
pub(crate) fn compute_java_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    ctx: &JavaAstContext<'a>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    let mut extra = ctx.extra_context_nodes.to_vec();
    if let Some(m) = ctx.modifiers {
        extra.push(m);
    }
    if let Some(ft) = ctx.field_type {
        extra.push(ft);
    }
    if let Some(rp) = ctx.record_parameters {
        extra.push(rp);
    }
    if has_java_parse_error_in_subtree_or_scope(walk_root, &extra) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }

    let mut hasher = Hasher::new();
    let hdr = format!("java:v{AST_V2_NORMALIZER_VER}:e{JAVA_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        if let Some(m) = ctx.modifiers {
            bhash.write_ast_frame(b"CTX_MODS", b"1");
            serialize_java_node_cursor(m, Some("modifiers"), source, &mut bhash, cursor);
        } else {
            bhash.write_ast_frame(b"CTX_MODS", b"0");
        }
        if let Some(ft) = ctx.field_type {
            bhash.write_ast_frame(b"CTX_FTYPE", b"1");
            serialize_java_node_cursor(ft, Some("field_type"), source, &mut bhash, cursor);
        } else {
            bhash.write_ast_frame(b"CTX_FTYPE", b"0");
        }
        if let Some(rp) = ctx.record_parameters {
            bhash.write_ast_frame(b"CTX_RPARAMS", b"1");
            serialize_java_node_cursor(rp, Some("record_parameters"), source, &mut bhash, cursor);
        } else {
            bhash.write_ast_frame(b"CTX_RPARAMS", b"0");
        }
        serialize_java_node_cursor(walk_root, None, source, &mut bhash, cursor);
        bhash.finish();
    }

    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);

    Ok(Fingerprint::AstV2 {
        lang: "java".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: JAVA_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-java")]
pub fn compute_java_ast_v2(
    walk_root: Node<'_>,
    source: &[u8],
    ctx: &JavaAstContext<'_>,
) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_java_ast_v2_reusing(walk_root, source, ctx, &mut cursor, &mut buf)
}

#[cfg(feature = "lang-csharp")]
#[derive(Debug, Default)]
pub struct CSharpAstContext<'a, 'b> {
    pub modifiers: &'b [Node<'a>],
    pub field_type: Option<Node<'a>>,
    pub extra_context_nodes: &'b [Node<'a>],
}

#[cfg(feature = "lang-csharp")]
fn is_csharp_type_or_ns_decl_kind(kind: &str) -> bool {
    matches!(
        kind,
        "namespace_declaration"
            | "file_scoped_namespace_declaration"
            | "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "record_declaration"
            | "enum_declaration"
    )
}

#[cfg(feature = "lang-csharp")]
fn is_csharp_container_body_kind(kind: &str) -> bool {
    matches!(kind, "declaration_list" | "enum_member_declaration_list")
}

#[cfg(feature = "lang-csharp")]
fn is_csharp_enclosing_stmt_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "method_declaration"
            | "constructor_declaration"
            | "property_declaration"
            | "event_declaration"
            | "accessor_declaration"
            | "block"
            | "if_statement"
            | "try_statement"
            | "catch_clause"
            | "finally_clause"
            | "for_statement"
            | "foreach_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "using_statement"
            | "lock_statement"
    )
}

#[cfg(feature = "lang-csharp")]
pub fn has_csharp_parse_error_in_subtree_or_scope(
    target: Node<'_>,
    extra_context_nodes: &[Node<'_>],
) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    for ctx in extra_context_nodes {
        if ctx.has_error() || ctx.is_error() || ctx.is_missing() {
            return true;
        }
    }

    let t_start = target.start_byte();
    let t_end = target.end_byte();

    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        let kind = cur.kind();
        if kind == "compilation_unit" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        } else if is_csharp_container_body_kind(kind) {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if child.is_error() || child.is_missing() {
                    return true;
                }
            }
        } else if is_csharp_type_or_ns_decl_kind(kind) {
            let body_id = cur.child_by_field_name("body").map(|b| b.id());
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if Some(child.id()) != body_id
                    && (child.has_error() || child.is_error() || child.is_missing())
                {
                    return true;
                }
            }
        } else if is_csharp_enclosing_stmt_scope_kind(kind) && cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-csharp")]
fn serialize_csharp_node_cursor<'a, S: AstFrameSink>(
    root: Node<'a>,
    root_field_name: Option<&str>,
    source: &[u8],
    sink: &mut S,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth: usize = 0;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let descended = if kind == "comment" {
            false
        } else {
            let fname = if depth == 0 {
                root_field_name
            } else {
                cursor.field_name()
            };
            sink.write_ast_frame(b"N(", kind.as_bytes());
            sink.write_ast_frame(b"F", fname.unwrap_or("").as_bytes());
            if node.child_count() == 0
                || matches!(
                    kind,
                    "character_literal"
                        | "string_literal"
                        | "verbatim_string_literal"
                        | "raw_string_literal"
                )
            {
                let tok = &source[node.start_byte()..node.end_byte()];
                sink.write_ast_frame(b"L", tok);
                sink.write_raw(b")N");
                false
            } else if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-csharp")]
pub(crate) fn compute_csharp_ast_v2_reusing<'a, 'b>(
    walk_root: Node<'a>,
    source: &[u8],
    ctx: &CSharpAstContext<'a, 'b>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    let mut extra = Vec::with_capacity(
        ctx.extra_context_nodes.len() + ctx.modifiers.len() + usize::from(ctx.field_type.is_some()),
    );
    extra.extend_from_slice(ctx.extra_context_nodes);
    extra.extend_from_slice(ctx.modifiers);
    if let Some(ft) = ctx.field_type {
        extra.push(ft);
    }
    if has_csharp_parse_error_in_subtree_or_scope(walk_root, &extra) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }

    let mut hasher = Hasher::new();
    let hdr = format!("csharp:v{AST_V2_NORMALIZER_VER}:e{CSHARP_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        bhash.write_ast_frame(b"CTX_MODS_N", &(ctx.modifiers.len() as u32).to_le_bytes());
        for m in ctx.modifiers {
            serialize_csharp_node_cursor(*m, Some("modifier"), source, &mut bhash, cursor);
        }
        if let Some(ft) = ctx.field_type {
            bhash.write_ast_frame(b"CTX_FTYPE", b"1");
            serialize_csharp_node_cursor(ft, Some("field_type"), source, &mut bhash, cursor);
        } else {
            bhash.write_ast_frame(b"CTX_FTYPE", b"0");
        }
        serialize_csharp_node_cursor(walk_root, None, source, &mut bhash, cursor);
        bhash.finish();
    }

    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);

    Ok(Fingerprint::AstV2 {
        lang: "csharp".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: CSHARP_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-csharp")]
pub fn compute_csharp_ast_v2(
    walk_root: Node<'_>,
    source: &[u8],
    ctx: &CSharpAstContext<'_, '_>,
) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_csharp_ast_v2_reusing(walk_root, source, ctx, &mut cursor, &mut buf)
}

#[cfg(feature = "lang-bash")]
fn serialize_bash_node_cursor<'a>(
    root: Node<'a>,
    source: &[u8],
    sink: &mut BoundedBufHasher<'_>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let is_trivia = kind == "comment";
        let descended = if is_trivia {
            false
        } else {
            sink.write_raw(b"(N");
            sink.write_ast_frame(b"K", kind.as_bytes());
            if let Some(fn_str) = cursor.field_name() {
                sink.write_ast_frame(b"F", fn_str.as_bytes());
            } else {
                sink.write_raw(b"f");
            }
            if node.named_child_count() == 0 && node.child_count() == 0 {
                let text = std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
                    .unwrap_or("")
                    .trim();
                sink.write_ast_frame(b"L", text.as_bytes());
            } else {
                sink.write_raw(b"I");
            }
            if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-bash")]
fn has_bash_parse_error_in_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    let t_start = target.start_byte();
    let t_end = target.end_byte();
    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        if cur.kind() == "program" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        if cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-bash")]
pub(crate) fn compute_bash_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    if has_bash_parse_error_in_subtree_or_scope(walk_root) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }
    let mut hasher = Hasher::new();
    let hdr = format!("bash:v{AST_V2_NORMALIZER_VER}:e{BASH_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        serialize_bash_node_cursor(walk_root, source, &mut bhash, cursor);
        bhash.finish();
    }
    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(Fingerprint::AstV2 {
        lang: "bash".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: BASH_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-bash")]
pub fn compute_bash_ast_v2(walk_root: Node<'_>, source: &[u8]) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_bash_ast_v2_reusing(walk_root, source, &mut cursor, &mut buf)
}

#[cfg(feature = "lang-kotlin")]
fn serialize_kotlin_node_cursor<'a>(
    root: Node<'a>,
    source: &[u8],
    sink: &mut BoundedBufHasher<'_>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let is_trivia = matches!(kind, "line_comment" | "multiline_comment");
        let descended = if is_trivia {
            false
        } else {
            sink.write_raw(b"(N");
            sink.write_ast_frame(b"K", kind.as_bytes());
            if let Some(fn_str) = cursor.field_name() {
                sink.write_ast_frame(b"F", fn_str.as_bytes());
            } else {
                sink.write_raw(b"f");
            }
            if node.named_child_count() == 0 && node.child_count() == 0 {
                let text = std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
                    .unwrap_or("")
                    .trim();
                sink.write_ast_frame(b"L", text.as_bytes());
            } else {
                sink.write_raw(b"I");
            }
            if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-kotlin")]
fn has_kotlin_parse_error_in_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    let t_start = target.start_byte();
    let t_end = target.end_byte();
    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        if cur.kind() == "source_file" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        if cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-kotlin")]
pub(crate) fn compute_kotlin_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    if has_kotlin_parse_error_in_subtree_or_scope(walk_root) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }
    if walk_root.end_byte().saturating_sub(walk_root.start_byte()) > BOUNDED_HASH_BUF_CAP {
        return Err(AstV2Error::ParseError(format!(
            "kotlin ast_v2 exceeds {BOUNDED_HASH_BUF_CAP}-byte cap in '{}'",
            walk_root.kind()
        )));
    }
    let mut hasher = Hasher::new();
    let hdr = format!("kotlin:v{AST_V2_NORMALIZER_VER}:e{KOTLIN_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        serialize_kotlin_node_cursor(walk_root, source, &mut bhash, cursor);
        bhash.finish();
    }
    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(Fingerprint::AstV2 {
        lang: "kotlin".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: KOTLIN_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-kotlin")]
pub fn compute_kotlin_ast_v2(walk_root: Node<'_>, source: &[u8]) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_kotlin_ast_v2_reusing(walk_root, source, &mut cursor, &mut buf)
}

#[cfg(feature = "lang-swift")]
fn serialize_swift_node_cursor<'a>(
    root: Node<'a>,
    source: &[u8],
    sink: &mut BoundedBufHasher<'_>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let is_trivia = matches!(kind, "comment" | "multiline_comment");
        let descended = if is_trivia {
            false
        } else {
            sink.write_raw(b"(N");
            sink.write_ast_frame(b"K", kind.as_bytes());
            if let Some(fn_str) = cursor.field_name() {
                sink.write_ast_frame(b"F", fn_str.as_bytes());
            } else {
                sink.write_raw(b"f");
            }
            if node.named_child_count() == 0 && node.child_count() == 0 {
                let text = std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
                    .unwrap_or("")
                    .trim();
                sink.write_ast_frame(b"L", text.as_bytes());
            } else {
                sink.write_raw(b"I");
            }
            if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-swift")]
fn has_swift_parse_error_in_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    let t_start = target.start_byte();
    let t_end = target.end_byte();
    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        if cur.kind() == "source_file" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-swift")]
pub(crate) fn compute_swift_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    if has_swift_parse_error_in_subtree_or_scope(walk_root) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }
    if walk_root.end_byte().saturating_sub(walk_root.start_byte()) > BOUNDED_HASH_BUF_CAP {
        return Err(AstV2Error::ParseError(format!(
            "swift ast_v2 exceeds {BOUNDED_HASH_BUF_CAP}-byte cap in '{}'",
            walk_root.kind()
        )));
    }
    let mut hasher = Hasher::new();
    let hdr = format!("swift:v{AST_V2_NORMALIZER_VER}:e{SWIFT_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        serialize_swift_node_cursor(walk_root, source, &mut bhash, cursor);
        bhash.finish();
    }
    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(Fingerprint::AstV2 {
        lang: "swift".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: SWIFT_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-swift")]
pub fn compute_swift_ast_v2(walk_root: Node<'_>, source: &[u8]) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_swift_ast_v2_reusing(walk_root, source, &mut cursor, &mut buf)
}

#[cfg(feature = "lang-c")]
fn serialize_c_node_cursor<'a>(
    root: Node<'a>,
    source: &[u8],
    sink: &mut BoundedBufHasher<'_>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let is_trivia = kind == "comment";
        let descended = if is_trivia {
            false
        } else {
            sink.write_raw(b"(N");
            sink.write_ast_frame(b"K", kind.as_bytes());
            if let Some(fn_str) = cursor.field_name() {
                sink.write_ast_frame(b"F", fn_str.as_bytes());
            } else {
                sink.write_raw(b"f");
            }
            if node.named_child_count() == 0 && node.child_count() == 0 {
                let text = std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
                    .unwrap_or("")
                    .trim();
                sink.write_ast_frame(b"L", text.as_bytes());
            } else {
                sink.write_raw(b"I");
            }
            if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-c")]
fn has_c_parse_error_in_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    let t_start = target.start_byte();
    let t_end = target.end_byte();
    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        if cur.kind() == "translation_unit" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        if cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-c")]
pub(crate) fn compute_c_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    if has_c_parse_error_in_subtree_or_scope(walk_root) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }
    let mut hasher = Hasher::new();
    let hdr = format!("c:v{AST_V2_NORMALIZER_VER}:e{C_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        serialize_c_node_cursor(walk_root, source, &mut bhash, cursor);
        bhash.finish();
    }
    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(Fingerprint::AstV2 {
        lang: "c".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: C_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-c")]
pub fn compute_c_ast_v2(walk_root: Node<'_>, source: &[u8]) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_c_ast_v2_reusing(walk_root, source, &mut cursor, &mut buf)
}

#[cfg(feature = "lang-cpp")]
fn serialize_cpp_node_cursor<'a>(
    root: Node<'a>,
    source: &[u8],
    sink: &mut BoundedBufHasher<'_>,
    cursor: &mut tree_sitter::TreeCursor<'a>,
) {
    cursor.reset(root);
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let is_trivia = kind == "comment";
        let descended = if is_trivia {
            false
        } else {
            sink.write_raw(b"(N");
            sink.write_ast_frame(b"K", kind.as_bytes());
            if let Some(fn_str) = cursor.field_name() {
                sink.write_ast_frame(b"F", fn_str.as_bytes());
            } else {
                sink.write_raw(b"f");
            }
            if node.named_child_count() == 0 && node.child_count() == 0 {
                let text = std::str::from_utf8(&source[node.start_byte()..node.end_byte()])
                    .unwrap_or("")
                    .trim();
                sink.write_ast_frame(b"L", text.as_bytes());
            } else {
                sink.write_raw(b"I");
            }
            if cursor.goto_first_child() {
                depth += 1;
                true
            } else {
                sink.write_raw(b")N");
                false
            }
        };
        if descended {
            continue;
        }
        loop {
            if depth == 0 {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
            sink.write_raw(b")N");
        }
    }
}

#[cfg(feature = "lang-cpp")]
fn has_cpp_parse_error_in_subtree_or_scope(target: Node<'_>) -> bool {
    if target.has_error() || target.is_error() || target.is_missing() {
        return true;
    }
    let t_start = target.start_byte();
    let t_end = target.end_byte();
    let mut cur_opt = target.parent();
    while let Some(cur) = cur_opt {
        if cur.is_error() || cur.is_missing() {
            return true;
        }
        if cur.kind() == "translation_unit" {
            let mut cursor = cur.walk();
            for child in cur.children(&mut cursor) {
                if (child.is_error() || child.is_missing())
                    && child.start_byte() < t_end
                    && child.end_byte() > t_start
                {
                    return true;
                }
            }
            break;
        }
        if cur.has_error() {
            return true;
        }
        cur_opt = cur.parent();
    }
    false
}

#[cfg(feature = "lang-cpp")]
pub(crate) fn compute_cpp_ast_v2_reusing<'a>(
    walk_root: Node<'a>,
    source: &[u8],
    cursor: &mut tree_sitter::TreeCursor<'a>,
    buf: &mut Vec<u8>,
) -> Result<Fingerprint, AstV2Error> {
    if has_cpp_parse_error_in_subtree_or_scope(walk_root) {
        return Err(AstV2Error::ParseError(format!(
            "syntax error or missing token in '{}' at L{}",
            walk_root.kind(),
            walk_root.start_position().row + 1
        )));
    }
    let mut hasher = Hasher::new();
    let hdr = format!("cpp:v{AST_V2_NORMALIZER_VER}:e{CPP_GRAMMAR_EPOCH}");
    {
        let mut bhash = BoundedBufHasher::new(&mut hasher, buf);
        bhash.write_ast_frame(b"HDR", hdr.as_bytes());
        serialize_cpp_node_cursor(walk_root, source, &mut bhash, cursor);
        bhash.finish();
    }
    let digest = hasher.finalize();
    let mut blake3_128 = [0u8; 16];
    blake3_128.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(Fingerprint::AstV2 {
        lang: "cpp".to_string(),
        normalizer_ver: AST_V2_NORMALIZER_VER,
        grammar_epoch: CPP_GRAMMAR_EPOCH,
        blake3_128,
    })
}

#[cfg(feature = "lang-cpp")]
pub fn compute_cpp_ast_v2(walk_root: Node<'_>, source: &[u8]) -> Result<Fingerprint, AstV2Error> {
    let mut cursor = walk_root.walk();
    let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
    compute_cpp_ast_v2_reusing(walk_root, source, &mut cursor, &mut buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2a5_t14_sig_hash_64_to_128_collision_expansion_and_duplicate_ordinal() {
        let items = vec![
            SigCandidate {
                group_key: (Some("Foo".into()), "bar".into(), "method".into()),
                always_hash: false,
                full_sig: "sig_alpha".into(),
            },
            SigCandidate {
                group_key: (Some("Foo".into()), "bar".into(), "method".into()),
                always_hash: false,
                full_sig: "sig_beta".into(),
            },
            SigCandidate {
                group_key: (Some("Foo".into()), "dup".into(), "method".into()),
                always_hash: false,
                full_sig: "sig_same".into(),
            },
            SigCandidate {
                group_key: (Some("Foo".into()), "dup".into(), "method".into()),
                always_hash: false,
                full_sig: "sig_same".into(),
            },
        ];
        // Synthetic hasher where sig_alpha and sig_beta share the exact same 16-hex prefix
        fn synthetic_digest(signature: &str) -> &'static str {
            match signature {
                "sig_alpha" => "1111222233334444aaaaaaaaaaaaaaaa",
                "sig_beta" => "1111222233334444bbbbbbbbbbbbbbbb",
                _ => "9999888877776666cccccccccccccccc",
            }
        }
        let res = assign_sig_hashes_with_hasher(&items, |sig| synthetic_digest(sig).to_string());
        assert_eq!(res[0], (Some("1111222233334444aaaaaaaaaaaaaaaa".to_string()), false));
        assert_eq!(res[1], (Some("1111222233334444bbbbbbbbbbbbbbbb".to_string()), false));
        assert_eq!(res[2], (Some("9999888877776666_1".to_string()), true));
        assert_eq!(res[3], (Some("9999888877776666_2".to_string()), true));

        #[cfg(any(
            feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript",
            feature = "lang-swift", feature = "lang-java", feature = "lang-go", feature = "lang-c",
            feature = "lang-cpp", feature = "lang-csharp",
        ))]
        {
            use crate::partition_driver::RustBatchScratch;
            use crate::resource::{ResourceBudgetConfig, ResourceBudgetError, ResourceGovernor};
            let mut gov = ResourceGovernor::new(ResourceBudgetConfig::default()).for_dirty_overlay();
            let test_digest = |signature: &str| {
                let mut bytes = [0u8; 16];
                hex::decode_to_slice(synthetic_digest(signature), &mut bytes).unwrap();
                bytes
            };
            {
                let mut scratch = RustBatchScratch::admit_for_path(0, &mut gov).unwrap();
                let packed = assign_packed_sig_hashes(&items, &mut scratch, test_digest).unwrap();
                assert_eq!(packed, res);
            }
            assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
            for resource in ["signature-assignment-order", "signature-assignment-output", "signature-assignment-text"] {
                let failure = crate::resource::with_test_exact_allocation_failure("compact-builder", resource, || {
                    let mut scratch = RustBatchScratch::admit_for_path(0, &mut gov).unwrap();
                    assign_packed_sig_hashes(&items, &mut scratch, test_digest)
                });
                assert!(matches!(failure,
                    Err(ResourceBudgetError::AllocatorReserveFailed { resource: denied, .. })
                    if denied == resource
                ), "{resource}");
                assert_eq!(gov.ledger_snapshot().managed_total_bytes, 0);
            }
        }
    }

    #[cfg(feature = "lang-rust")]
    #[test]
    fn ws4_a1_rust_ast_v2_d_matches_recursive_oracle_and_bounds_buffer() {
        fn ref_serialize(
            node: Node<'_>,
            field_name: Option<&str>,
            source: &[u8],
            hasher: &mut Hasher,
            skip_declaration_list: bool,
        ) {
            if matches!(node.kind(), "line_comment" | "block_comment") {
                return;
            }
            if skip_declaration_list && node.kind() == "declaration_list" {
                return;
            }
            write_frame(hasher, b"N(", node.kind().as_bytes());
            write_frame(hasher, b"F", field_name.unwrap_or("").as_bytes());
            if node.child_count() == 0
                || matches!(
                    node.kind(),
                    "raw_string_literal"
                        | "string_literal"
                        | "byte_string_literal"
                        | "raw_byte_string_literal"
                )
            {
                write_frame(hasher, b"L", &source[node.start_byte()..node.end_byte()]);
                hasher.update(b")N");
                return;
            }
            let mut cursor = node.walk();
            if cursor.goto_first_child() {
                loop {
                    ref_serialize(
                        cursor.node(),
                        cursor.field_name(),
                        source,
                        hasher,
                        skip_declaration_list,
                    );
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
            hasher.update(b")N");
        }

        fn ref_compute(
            walk_root: Node<'_>,
            source: &[u8],
            ctx: &RustAstContext<'_>,
        ) -> Result<Fingerprint, AstV2Error> {
            let mut extra = ctx.attrs.to_vec();
            if let Some(im) = ctx.impl_item {
                extra.push(im);
            }
            if let Some(tr) = ctx.trait_item {
                extra.push(tr);
            }
            if has_rust_parse_error_in_subtree_or_scope(walk_root, &extra) {
                return Err(AstV2Error::ParseError("err".into()));
            }
            let mut hasher = Hasher::new();
            let hdr = format!("rust:v{AST_V2_NORMALIZER_VER}:e{RUST_GRAMMAR_EPOCH}");
            write_frame(&mut hasher, b"HDR", hdr.as_bytes());
            write_frame(&mut hasher, b"CTX_ATTRS", &(ctx.attrs.len() as u32).to_le_bytes());
            for attr in ctx.attrs {
                ref_serialize(*attr, Some("attribute"), source, &mut hasher, false);
            }
            if let Some(im) = ctx.impl_item {
                write_frame(&mut hasher, b"CTX_IMPL", b"1");
                ref_serialize(im, Some("impl_header"), source, &mut hasher, true);
            } else {
                write_frame(&mut hasher, b"CTX_IMPL", b"0");
            }
            if let Some(tr) = ctx.trait_item {
                write_frame(&mut hasher, b"CTX_TRAIT", b"1");
                ref_serialize(tr, Some("trait_header"), source, &mut hasher, true);
            } else {
                write_frame(&mut hasher, b"CTX_TRAIT", b"0");
            }
            ref_serialize(walk_root, None, source, &mut hasher, false);
            let mut blake3_128 = [0u8; 16];
            blake3_128.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
            Ok(Fingerprint::AstV2 {
                lang: "rust".to_string(),
                normalizer_ver: AST_V2_NORMALIZER_VER,
                grammar_epoch: RUST_GRAMMAR_EPOCH,
                blake3_128,
            })
        }

        assert_eq!(AST_V2_NORMALIZER_VER, 1);
        assert_eq!(RUST_GRAMMAR_EPOCH, 1);

        let mut parser = tree_sitter::Parser::new();
        let lang_obj = tree_sitter_rust::LANGUAGE.into();
        parser.set_language(&lang_obj).unwrap();

        let big_16383 = "x".repeat(16_383);
        let big_16384 = "y".repeat(16_384);
        let big_24576 = "z".repeat(24_576);
        let src = format!(
            "/// doc comment\n\
             #[inline]\n\
             pub fn alpha(a: i32) -> i32 {{\n\
                 /* nested /* block */ comment */\n\
                 let s = \"// kept\";\n\
                 let _ = \"{big_16383}\";\n\
                 let _ = r#\"{big_16384}\"#;\n\
                 let _ = br#\"{big_24576}\"#;\n\
                 a + s.len() as i32\n\
             }}\n\
             pub trait Tr {{ fn req(&self); }}\n\
             pub struct St;\n\
             #[allow(dead_code)]\n\
             impl Tr for St {{\n\
                 #[inline]\n\
                 fn req(&self) {{}}\n\
             }}\n\
             pub fn malformed() {{ let x = ; }}\n\
             pub fn missing_semi() {{ let a = 1 let b = 2; }}\n"
        );
        let bytes = src.as_bytes();
        let tree = parser.parse(bytes, None).unwrap();
        let root = tree.root_node();
        let mut cur = root.walk();
        let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);

        let mut rc = root.walk();
        for ch in root.children(&mut rc) {
            if matches!(ch.kind(), "function_item" | "trait_item" | "impl_item") {
                let ctx = RustAstContext::default();
                let expected = ref_compute(ch, bytes, &ctx);
                let actual = compute_rust_ast_v2_reusing(
                    ch, bytes, &[], None, None, &mut cur, &mut buf,
                );
                assert_eq!(actual.is_ok(), expected.is_ok());
                if let (Ok(e), Ok(a)) = (&expected, &actual) {
                    assert_eq!(a, e);
                }
                assert!(buf.capacity() <= BOUNDED_HASH_BUF_CAP);

                let mut h_ref = Hasher::new();
                ref_serialize(ch, None, bytes, &mut h_ref, false);
                let mut h_opt = Hasher::new();
                hash_canonical_rust_tokens(ch, bytes, &mut h_opt);
                assert_eq!(h_opt.finalize().as_bytes(), h_ref.finalize().as_bytes());
            }
        }
    }

    #[cfg(feature = "lang-java")]
    #[test]
    fn p2b2_ja_java_ast_v2_invariance_bounds_and_error_isolation() {
        assert_eq!(AST_V2_NORMALIZER_VER, 1);
        assert_eq!(JAVA_GRAMMAR_EPOCH, 1);

        let mut parser = tree_sitter::Parser::new();
        let lang_obj = tree_sitter_java::LANGUAGE.into();
        parser.set_language(&lang_obj).unwrap();

        let src_a = "package p;\npublic class Demo {\n  // line comment\n  @Deprecated\n  public int f(String... xs) { /* block */ return xs.length; }\n}\n";
        let src_b = "package p;\npublic class Demo { @Deprecated public int f( String...   xs ){return xs.length;} }\n";
        let src_arr = "package p;\npublic class Demo { @Deprecated public int f(String[] xs) { return xs.length; } }\n";
        let src_no_ann = "package p;\npublic class Demo { public int f(String... xs) { return xs.length; } }\n";

        let mut parse_method = |s: &str| {
            let tree = parser.parse(s.as_bytes(), None).unwrap();
            let root = tree.root_node();
            let mut cur = root.walk();
            let cls = root
                .children(&mut cur)
                .find(|n| n.kind() == "class_declaration")
                .unwrap();
            let body = cls.child_by_field_name("body").unwrap();
            let mut bcur = body.walk();
            let meth = body
                .children(&mut bcur)
                .find(|n| n.kind() == "method_declaration")
                .unwrap();
            compute_java_ast_v2(meth, s.as_bytes(), &JavaAstContext::default()).unwrap()
        };

        let fp_a = parse_method(src_a);
        let fp_b = parse_method(src_b);
        let fp_arr = parse_method(src_arr);
        let fp_no_ann = parse_method(src_no_ann);

        assert_eq!(fp_a, fp_b);
        assert_ne!(fp_a, fp_arr);
        assert_ne!(fp_a, fp_no_ann);
        assert!(fp_a.as_storage_string().starts_with("ast-v2:java:1:1:"));

        // Compact record constructor sensitive to record_parameters context
        let rec_1 = "public record R(int x) { public R {} }\n";
        let rec_2 = "public record R(int x, int y) { public R {} }\n";
        let mut parse_compact = |s: &str| {
            let tree = parser.parse(s.as_bytes(), None).unwrap();
            let root = tree.root_node();
            let mut cur = root.walk();
            let rec = root
                .children(&mut cur)
                .find(|n| n.kind() == "record_declaration")
                .unwrap();
            let rparams = rec.child_by_field_name("parameters");
            let body = rec.child_by_field_name("body").unwrap();
            let mut bcur = body.walk();
            let cc = body
                .children(&mut bcur)
                .find(|n| n.kind() == "compact_constructor_declaration")
                .unwrap();
            compute_java_ast_v2(
                cc,
                s.as_bytes(),
                &JavaAstContext {
                    record_parameters: rparams,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        assert_ne!(parse_compact(rec_1), parse_compact(rec_2));

        // Bounded buffer check (>16 KiB string literal)
        let big = "a".repeat(20_000);
        let big_src = format!("public class Big {{ String s() {{ return \"{big}\"; }} }}\n");
        let big_tree = parser.parse(big_src.as_bytes(), None).unwrap();
        let big_root = big_tree.root_node();
        let mut rcur = big_root.walk();
        let big_cls = big_root
            .children(&mut rcur)
            .find(|n| n.kind() == "class_declaration")
            .unwrap();
        let mut cur = big_root.walk();
        let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
        compute_java_ast_v2_reusing(
            big_cls,
            big_src.as_bytes(),
            &JavaAstContext::default(),
            &mut cur,
            &mut buf,
        )
        .unwrap();
        assert!(buf.capacity() <= BOUNDED_HASH_BUF_CAP);

        // Sibling isolation + broken header poisoning
        let err_src = "public class A { public int ok() { return 1; } public int bad() { int y = ; } }\n";
        let err_tree = parser.parse(err_src.as_bytes(), None).unwrap();
        let err_root = err_tree.root_node();
        let mut ecur = err_root.walk();
        let cls_a = err_root
            .children(&mut ecur)
            .find(|n| n.kind() == "class_declaration")
            .unwrap();
        let body_a = cls_a.child_by_field_name("body").unwrap();
        let mut bcur = body_a.walk();
        let methods: Vec<_> = body_a
            .children(&mut bcur)
            .filter(|n| n.kind() == "method_declaration")
            .collect();
        assert_eq!(methods.len(), 2);
        assert!(compute_java_ast_v2(methods[0], err_src.as_bytes(), &JavaAstContext::default()).is_ok());
        assert!(compute_java_ast_v2(methods[1], err_src.as_bytes(), &JavaAstContext::default()).is_err());

        let hdr_err_src = "public class Broken extends { public int ok() { return 1; } }\n";
        let hdr_tree = parser.parse(hdr_err_src.as_bytes(), None).unwrap();
        let hdr_root = hdr_tree.root_node();
        let mut hcur = hdr_root.walk();
        let cls_b = hdr_root
            .children(&mut hcur)
            .find(|n| n.kind() == "class_declaration")
            .unwrap();
        let body_b = cls_b.child_by_field_name("body").unwrap();
        let mut hbcur = body_b.walk();
        let ok_in_broken = body_b
            .children(&mut hbcur)
            .find(|n| n.kind() == "method_declaration")
            .unwrap();
        assert!(compute_java_ast_v2(ok_in_broken, hdr_err_src.as_bytes(), &JavaAstContext::default()).is_err());
    }

    #[cfg(feature = "lang-csharp")]
    #[test]
    fn p2b3_csa_csharp_ast_v2_invariance_bounds_and_error_isolation() {
        assert_eq!(AST_V2_NORMALIZER_VER, 1);
        assert_eq!(CSHARP_GRAMMAR_EPOCH, 1);

        let mut parser = tree_sitter::Parser::new();
        let lang_obj = tree_sitter_c_sharp::LANGUAGE.into();
        parser.set_language(&lang_obj).unwrap();

        let src_a = "namespace P;\npublic class Demo {\n  // line comment\n  public int F(params string[] xs) { /* block */ return xs.Length; }\n}\n";
        let src_b = "namespace P;\npublic class Demo { public int F( params  string[]   xs ){return xs.Length;} }\n";
        let src_arr = "namespace P;\npublic class Demo { public int F(string[] xs) { return xs.Length; } }\n";

        let mut parse_method = |s: &str| {
            let tree = parser.parse(s.as_bytes(), None).unwrap();
            let root = tree.root_node();
            let mut cur = root.walk();
            let cls = root
                .children(&mut cur)
                .find(|n| n.kind() == "class_declaration")
                .unwrap();
            let body = cls.child_by_field_name("body").unwrap();
            let mut bcur = body.walk();
            let meth = body
                .children(&mut bcur)
                .find(|n| n.kind() == "method_declaration")
                .unwrap();
            compute_csharp_ast_v2(meth, s.as_bytes(), &CSharpAstContext::default()).unwrap()
        };

        let fp_a = parse_method(src_a);
        let fp_b = parse_method(src_b);
        let fp_arr = parse_method(src_arr);
        assert_eq!(fp_a, fp_b);
        assert_ne!(fp_a, fp_arr);
        assert!(fp_a.as_storage_string().starts_with("ast-v2:csharp:1:1:"));

        // Bounded buffer check (>16 KiB string literal)
        let big = "a".repeat(20_000);
        let big_src = format!("public class Big {{ string S() {{ return \"{big}\"; }} }}\n");
        let big_tree = parser.parse(big_src.as_bytes(), None).unwrap();
        let big_root = big_tree.root_node();
        let mut rcur = big_root.walk();
        let big_cls = big_root
            .children(&mut rcur)
            .find(|n| n.kind() == "class_declaration")
            .unwrap();
        let mut cur = big_root.walk();
        let mut buf = Vec::with_capacity(BOUNDED_HASH_BUF_CAP);
        compute_csharp_ast_v2_reusing(
            big_cls,
            big_src.as_bytes(),
            &CSharpAstContext::default(),
            &mut cur,
            &mut buf,
        )
        .unwrap();
        assert!(buf.capacity() <= BOUNDED_HASH_BUF_CAP);

        // Sibling error isolation + broken header poisoning
        let err_src = "public class A { public int Ok() { return 1; } public int Bad() { int y = ; } }\n";
        let err_tree = parser.parse(err_src.as_bytes(), None).unwrap();
        let err_root = err_tree.root_node();
        let mut ecur = err_root.walk();
        let cls_a = err_root
            .children(&mut ecur)
            .find(|n| n.kind() == "class_declaration")
            .unwrap();
        let body_a = cls_a.child_by_field_name("body").unwrap();
        let mut bcur = body_a.walk();
        let methods: Vec<_> = body_a
            .children(&mut bcur)
            .filter(|n| n.kind() == "method_declaration")
            .collect();
        assert_eq!(methods.len(), 2);
        assert!(compute_csharp_ast_v2(methods[0], err_src.as_bytes(), &CSharpAstContext::default()).is_ok());
        assert!(compute_csharp_ast_v2(methods[1], err_src.as_bytes(), &CSharpAstContext::default()).is_err());

        let hdr_err_src = "public class Broken : { public int Ok() { return 1; } }\n";
        let hdr_tree = parser.parse(hdr_err_src.as_bytes(), None).unwrap();
        let hdr_root = hdr_tree.root_node();
        let mut hcur = hdr_root.walk();
        let cls_b = hdr_root
            .children(&mut hcur)
            .find(|n| n.kind() == "class_declaration")
            .unwrap();
        let body_b = cls_b.child_by_field_name("body").unwrap();
        let mut hbcur = body_b.walk();
        let ok_in_broken = body_b
            .children(&mut hbcur)
            .find(|n| n.kind() == "method_declaration")
            .unwrap();
        assert!(compute_csharp_ast_v2(ok_in_broken, hdr_err_src.as_bytes(), &CSharpAstContext::default()).is_err());
    }
}
