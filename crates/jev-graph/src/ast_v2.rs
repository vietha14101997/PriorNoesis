use blake3::Hasher;
use jev_symbol::Fingerprint;
use thiserror::Error;
use tree_sitter::Node;

pub const AST_V2_NORMALIZER_VER: u16 = 1;
pub const PYTHON_GRAMMAR_EPOCH: u32 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AstV2Error {
    #[error("parse_error: {0}")]
    ParseError(String),
    #[error("unsupported language for AST-v2: {0}")]
    UnsupportedLanguage(String),
}

fn write_frame(hasher: &mut Hasher, tag: &[u8], payload: &[u8]) {
    hasher.update(tag);
    hasher.update(&(payload.len() as u32).to_le_bytes());
    hasher.update(payload);
}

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
pub fn is_python_docstring_stmt(node: Node<'_>, source: &[u8]) -> bool {
    extract_python_docstring_literal_node(node, source).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AstTokenClass {
    FormattingTrivia,
    AtomicLiteralPayload,
    InterleavedLiteralContainer,
    SyntacticNode,
}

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
