//! Bounded Phase 2B.5-C: Narrow shared lexical & preprocessor utilities for C (and future C++).
//! No macro expansion and no general preprocessor are implemented.

pub const C_ADMISSION_RULE_VER: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LexicalScreenResult {
    pub h1_strict_c_ok: bool,
    pub has_line_continuation: bool,
    pub has_trigraph_or_digraph: bool,
    pub has_unterminated_literal_or_comment: bool,
}

#[inline]
pub fn normalize_cc_rel_path(rel: &str) -> String {
    rel.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

#[inline]
pub fn is_c_header_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    fname.len() > 2 && fname.ends_with(".h")
}

#[inline]
pub fn is_c_candidate_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    (fname.len() > 2 && fname.ends_with(".c")) || (fname.len() > 2 && fname.ends_with(".h"))
}

fn is_cpp_or_polyglot_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "__cplusplus"
            | "namespace"
            | "class"
            | "template"
            | "typename"
            | "using"
            | "public"
            | "private"
            | "protected"
            | "virtual"
            | "override"
            | "final"
            | "explicit"
            | "friend"
            | "mutable"
            | "operator"
            | "nullptr"
            | "constexpr"
            | "consteval"
            | "constinit"
            | "decltype"
            | "noexcept"
            | "concept"
            | "requires"
            | "try"
            | "catch"
            | "throw"
            | "new"
            | "delete"
            | "this"
            | "dynamic_cast"
            | "static_cast"
            | "reinterpret_cast"
            | "const_cast"
            | "typeid"
            | "co_await"
            | "co_return"
            | "co_yield"
            | "char8_t"
            | "char16_t"
            | "char32_t"
            | "wchar_t"
            | "export"
            | "alignas"
            | "alignof"
            | "thread_local"
            | "static_assert"
    )
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Deterministic H1-strict lexical screen for `.c` and `.h` sources.
/// Returns `None` if bytes contain UTF-8 BOM, NUL bytes, or invalid UTF-8.
pub fn screen_c_lexical(bytes: &[u8]) -> Option<LexicalScreenResult> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.contains(&0u8) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let raw = text.as_bytes();

    let mut has_line_continuation = false;
    let mut has_trigraph_or_digraph = false;
    let mut has_unterminated = false;
    let mut h1_strict_c_ok = true;

    // Phase 1/2 scan: trigraphs & physical line continuations (`\` + optional ws + `\r?\n`).
    let mut spliced = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if i + 2 < raw.len()
            && raw[i] == b'?'
            && raw[i + 1] == b'?'
            && matches!(
                raw[i + 2],
                b'=' | b'/' | b'\'' | b'(' | b')' | b'!' | b'<' | b'>' | b'-'
            )
        {
            has_trigraph_or_digraph = true;
            h1_strict_c_ok = false;
        }
        if raw[i] == b'\\' {
            let mut j = i + 1;
            let mut ws_after_slash = false;
            while j < raw.len() && matches!(raw[j], b' ' | b'\t') {
                ws_after_slash = true;
                j += 1;
            }
            if j < raw.len() && raw[j] == b'\r' && j + 1 < raw.len() && raw[j + 1] == b'\n' {
                has_line_continuation = true;
                if ws_after_slash {
                    h1_strict_c_ok = false;
                }
                i = j + 2;
                continue;
            } else if j < raw.len() && raw[j] == b'\n' {
                has_line_continuation = true;
                if ws_after_slash {
                    h1_strict_c_ok = false;
                }
                i = j + 1;
                continue;
            }
        }
        spliced.push(raw[i]);
        i += 1;
    }

    // Phase 3 scan over spliced bytes: skip comments/strings, flag C++/polyglot markers outside.
    let s = &spliced;
    let mut k = 0usize;
    let mut prev_ident_extern = false;

    while k < s.len() {
        let b = s[k];
        if b.is_ascii_whitespace() {
            k += 1;
            continue;
        }
        // Line comment
        if b == b'/' && k + 1 < s.len() && s[k + 1] == b'/' {
            k += 2;
            while k < s.len() && s[k] != b'\n' {
                k += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && k + 1 < s.len() && s[k + 1] == b'*' {
            k += 2;
            let mut closed = false;
            while k + 1 < s.len() {
                if s[k] == b'*' && s[k + 1] == b'/' {
                    k += 2;
                    closed = true;
                    break;
                }
                k += 1;
            }
            if !closed {
                has_unterminated = true;
                h1_strict_c_ok = false;
                break;
            }
            continue;
        }
        // String or char literal
        if b == b'"' || b == b'\'' {
            if b == b'"' && prev_ident_extern {
                h1_strict_c_ok = false;
            }
            prev_ident_extern = false;
            let quote = b;
            k += 1;
            let mut closed = false;
            while k < s.len() {
                if s[k] == b'\\' {
                    if k + 1 >= s.len() {
                        break;
                    }
                    k += 2;
                    continue;
                }
                if s[k] == b'\n' || s[k] == b'\r' {
                    break;
                }
                if s[k] == quote {
                    k += 1;
                    closed = true;
                    break;
                }
                k += 1;
            }
            if !closed {
                has_unterminated = true;
                h1_strict_c_ok = false;
                break;
            }
            continue;
        }

        // Digraphs outside comments/strings
        if k + 1 < s.len()
            && ((s[k] == b'<' && (s[k + 1] == b':' || s[k + 1] == b'%'))
                || (s[k] == b':' && s[k + 1] == b'>')
                || (s[k] == b'%' && (s[k + 1] == b'>' || s[k + 1] == b':')))
        {
            has_trigraph_or_digraph = true;
            h1_strict_c_ok = false;
            prev_ident_extern = false;
            k += 2;
            continue;
        }

        // C++ scope / pointer-to-member operators
        if k + 1 < s.len()
            && ((s[k] == b':' && s[k + 1] == b':') || (s[k] == b'.' && s[k + 1] == b'*'))
        {
            h1_strict_c_ok = false;
            prev_ident_extern = false;
            k += 2;
            continue;
        }
        if k + 2 < s.len() && s[k] == b'-' && s[k + 1] == b'>' && s[k + 2] == b'*' {
            h1_strict_c_ok = false;
            prev_ident_extern = false;
            k += 3;
            continue;
        }

        // Identifiers & C++ raw string prefixes
        if is_ident_start(b) {
            let start = k;
            k += 1;
            while k < s.len() && is_ident_continue(s[k]) {
                k += 1;
            }
            let ident = std::str::from_utf8(&s[start..k]).unwrap_or("");
            if k < s.len()
                && s[k] == b'"'
                && matches!(ident, "R" | "u8R" | "uR" | "UR" | "LR")
            {
                h1_strict_c_ok = false;
            }
            if is_cpp_or_polyglot_keyword(ident) {
                h1_strict_c_ok = false;
            }
            prev_ident_extern = ident == "extern";
            continue;
        }

        prev_ident_extern = false;
        k += 1;
    }

    Some(LexicalScreenResult {
        h1_strict_c_ok,
        has_line_continuation,
        has_trigraph_or_digraph,
        has_unterminated_literal_or_comment: has_unterminated,
    })
}

/// Deterministic C source admission predicate (D-CC-1 H1-strict):
/// - Lowercase `.c` admitted if valid UTF-8 without BOM/NUL.
/// - Lowercase `.h` admitted ONLY if `screen_c_lexical` passes `h1_strict_c_ok`.
pub fn is_c_source_admitted(rel_path: &str, bytes: &[u8]) -> bool {
    if !is_c_candidate_path(rel_path) {
        return false;
    }
    let Some(screen) = screen_c_lexical(bytes) else {
        return false;
    };
    if is_c_header_path(rel_path) {
        screen.h1_strict_c_ok
    } else {
        true
    }
}

pub fn parse_quoted_include_literal(raw_text: &str) -> Option<String> {
    let trimmed = raw_text.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if inner.is_empty()
        || inner.contains('\\')
        || inner.contains('\n')
        || inner.contains('\r')
        || inner.contains('\0')
    {
        return None;
    }
    Some(inner.to_string())
}

pub fn resolve_relative_include_path(from_rel_path: &str, quoted_raw: &str) -> Option<String> {
    if quoted_raw.is_empty()
        || quoted_raw.contains('\0')
        || quoted_raw.starts_with('/')
        || quoted_raw.starts_with('\\')
    {
        return None;
    }
    let qb = quoted_raw.as_bytes();
    if qb.len() >= 2 && qb[0].is_ascii_alphabetic() && qb[1] == b':' {
        return None;
    }
    let norm_from = normalize_cc_rel_path(from_rel_path);
    let mut parts: Vec<&str> = match norm_from.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.split('/').filter(|s| !s.is_empty()).collect(),
        _ => Vec::new(),
    };
    let norm_inc = quoted_raw.replace('\\', "/");
    for seg in norm_inc.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

#[inline]
pub fn is_pragma_once(directive_text: &str, arg_text: &str) -> bool {
    directive_text.trim() == "#pragma" && arg_text.trim() == "once"
}

/// Recognizes a canonical whole-file `#ifndef GUARD` / `#define GUARD` (empty) / `#endif` guard.
/// Returns `None` if `#ifdef` is used, if `#else`/`#elif`/`#elifdef` is present, if other top-level
/// non-comment items exist, if `#define GUARD` has a non-empty value or parameters, or if `GUARD`
/// is referenced anywhere else inside the guard body.
#[cfg(any(feature = "lang-c", feature = "lang-cpp"))]
pub fn detect_canonical_include_guard(root: tree_sitter::Node<'_>, source: &[u8]) -> Option<String> {
    let mut cursor = root.walk();
    let mut top_non_comments = Vec::new();
    for child in root.children(&mut cursor) {
        if child.kind() != "comment" {
            top_non_comments.push(child);
        }
    }
    if top_non_comments.len() != 1 {
        return None;
    }
    let ifdef_node = top_non_comments[0];
    if ifdef_node.kind() != "preproc_ifdef" || ifdef_node.has_error() {
        return None;
    }
    if ifdef_node.child_by_field_name("alternative").is_some() {
        return None;
    }
    let mut ifdef_cursor = ifdef_node.walk();
    let mut dir_tok = None;
    for ch in ifdef_node.children(&mut ifdef_cursor) {
        if ch.kind() != "comment" {
            dir_tok = std::str::from_utf8(&source[ch.start_byte()..ch.end_byte()])
                .ok()
                .map(str::trim);
            break;
        }
    }
    if dir_tok != Some("#ifndef") {
        return None;
    }
    let name_node = ifdef_node.child_by_field_name("name")?;
    if name_node.kind() != "identifier" {
        return None;
    }
    let guard_name = std::str::from_utf8(&source[name_node.start_byte()..name_node.end_byte()])
        .ok()?
        .trim()
        .to_string();
    if guard_name.is_empty() {
        return None;
    }

    let mut body_cursor = ifdef_node.walk();
    let mut named_body = Vec::new();
    for ch in ifdef_node.named_children(&mut body_cursor) {
        if ch.id() == name_node.id() || ch.kind() == "comment" {
            continue;
        }
        named_body.push(ch);
    }
    let first_def = *named_body.first()?;
    if first_def.kind() != "preproc_def" {
        return None;
    }
    let def_name_node = first_def.child_by_field_name("name")?;
    let def_name = std::str::from_utf8(&source[def_name_node.start_byte()..def_name_node.end_byte()])
        .ok()?
        .trim();
    if def_name != guard_name {
        return None;
    }
    if let Some(val_node) = first_def.child_by_field_name("value") {
        let val_text = std::str::from_utf8(&source[val_node.start_byte()..val_node.end_byte()])
            .ok()?
            .trim();
        if !val_text.is_empty() {
            return None;
        }
    }

    // Ensure `guard_name` is never referenced, redefined, or #undef'd in the remainder of the guard body.
    for &node in &named_body[1..] {
        if subtree_references_ident(node, source, &guard_name) {
            return None;
        }
    }

    Some(guard_name)
}

#[cfg(any(feature = "lang-c", feature = "lang-cpp"))]
fn subtree_references_ident(root: tree_sitter::Node<'_>, source: &[u8], target: &str) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "comment" {
            continue;
        }
        if n.kind() == "identifier" {
            if let Ok(txt) = std::str::from_utf8(&source[n.start_byte()..n.end_byte()]) {
                if txt.trim() == target {
                    return true;
                }
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Bounded Phase 2B.5-CPP: C++-specific path admission & lexical screening.
// Kept strictly independent of `screen_c_lexical` / `is_c_source_admitted`.
// ---------------------------------------------------------------------------

pub const CPP_ADMISSION_RULE_VER: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CppLexicalScreenResult {
    pub admitted_ok: bool,
    pub has_line_continuation: bool,
    pub has_trigraph_or_digraph: bool,
    pub has_unterminated_or_malformed_literal: bool,
}

#[inline]
pub fn is_cpp_header_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    (fname.len() > 4 && fname.ends_with(".hpp"))
        || (fname.len() > 3 && fname.ends_with(".hh"))
        || (fname.len() > 4 && fname.ends_with(".hxx"))
}

#[inline]
pub fn is_cpp_source_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    (fname.len() > 4 && fname.ends_with(".cpp"))
        || (fname.len() > 3 && fname.ends_with(".cc"))
        || (fname.len() > 4 && fname.ends_with(".cxx"))
}

#[inline]
pub fn is_cpp_candidate_path(rel_path: &str) -> bool {
    is_cpp_source_path(rel_path) || is_cpp_header_path(rel_path)
}

#[inline]
fn is_valid_cpp_raw_delim_char(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) && !matches!(b, b'(' | b')' | b'\\')
}

/// Deterministic C++ lexical screen for `.cpp`/`.cc`/`.cxx`/`.hpp`/`.hh`/`.hxx` sources.
/// Returns `None` if bytes contain UTF-8 BOM, NUL bytes, or invalid UTF-8.
/// Recognizes C++14 numeric digit separators and raw string literals (`D-CPP-LEX`)
/// without interpreting literal contents as directives or tokens; fails closed on malformed boundaries.
pub fn screen_cpp_lexical(bytes: &[u8]) -> Option<CppLexicalScreenResult> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.contains(&0u8) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let raw = text.as_bytes();

    let mut has_line_continuation = false;
    let mut has_trigraph_or_digraph = false;
    let mut has_malformed = false;
    let mut admitted_ok = true;

    // Phase 1/2: trigraphs & physical line continuations (`\` + optional ws + `\r?\n`).
    let mut spliced = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if i + 2 < raw.len()
            && raw[i] == b'?'
            && raw[i + 1] == b'?'
            && matches!(
                raw[i + 2],
                b'=' | b'/' | b'\'' | b'(' | b')' | b'!' | b'<' | b'>' | b'-'
            )
        {
            has_trigraph_or_digraph = true;
            admitted_ok = false;
        }
        if raw[i] == b'\\' {
            let mut j = i + 1;
            let mut ws_after_slash = false;
            while j < raw.len() && matches!(raw[j], b' ' | b'\t') {
                ws_after_slash = true;
                j += 1;
            }
            if j < raw.len() && raw[j] == b'\r' && j + 1 < raw.len() && raw[j + 1] == b'\n' {
                has_line_continuation = true;
                if ws_after_slash {
                    admitted_ok = false;
                }
                i = j + 2;
                continue;
            } else if j < raw.len() && raw[j] == b'\n' {
                has_line_continuation = true;
                if ws_after_slash {
                    admitted_ok = false;
                }
                i = j + 1;
                continue;
            }
        }
        spliced.push(raw[i]);
        i += 1;
    }

    // Phase 3: comments, raw strings, normal/char literals, numeric digit separators, digraphs.
    let s = &spliced;
    let mut k = 0usize;
    while k < s.len() {
        let b = s[k];
        if b.is_ascii_whitespace() {
            k += 1;
            continue;
        }
        // Line comment
        if b == b'/' && k + 1 < s.len() && s[k + 1] == b'/' {
            k += 2;
            while k < s.len() && s[k] != b'\n' {
                k += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && k + 1 < s.len() && s[k + 1] == b'*' {
            k += 2;
            let mut closed = false;
            while k + 1 < s.len() {
                if s[k] == b'*' && s[k + 1] == b'/' {
                    k += 2;
                    closed = true;
                    break;
                }
                k += 1;
            }
            if !closed {
                has_malformed = true;
                admitted_ok = false;
                break;
            }
            continue;
        }
        // Numeric literal with optional C++14 `'` digit separators
        if b.is_ascii_digit() || (b == b'.' && k + 1 < s.len() && s[k + 1].is_ascii_digit()) {
            let mut prev_digit = b.is_ascii_alphanumeric();
            k += 1;
            while k < s.len() {
                let c = s[k];
                if c == b'\'' {
                    if !prev_digit || k + 1 >= s.len() || !s[k + 1].is_ascii_alphanumeric() {
                        has_malformed = true;
                        admitted_ok = false;
                        break;
                    }
                    prev_digit = false;
                    k += 1;
                    continue;
                }
                if c.is_ascii_alphanumeric() || c == b'.' {
                    prev_digit = c.is_ascii_alphanumeric();
                    k += 1;
                    continue;
                }
                if matches!(c, b'+' | b'-')
                    && k > 0
                    && matches!(s[k - 1], b'e' | b'E' | b'p' | b'P')
                {
                    prev_digit = false;
                    k += 1;
                    continue;
                }
                break;
            }
            if !admitted_ok {
                break;
            }
            continue;
        }
        // Identifiers & raw string literal prefixes (`R"d(...)d"`, `u8R"..."`, `uR"..."`, `UR"..."`, `LR"..."`)
        if is_ident_start(b) {
            let start = k;
            k += 1;
            while k < s.len() && is_ident_continue(s[k]) {
                k += 1;
            }
            let ident = std::str::from_utf8(&s[start..k]).unwrap_or("");
            if k < s.len()
                && s[k] == b'"'
                && matches!(ident, "R" | "u8R" | "uR" | "UR" | "LR")
            {
                // Scan delimiter `d-char-seq` up to `(` (max 16 bytes)
                k += 1;
                let delim_start = k;
                let mut found_open_paren = false;
                while k < s.len() {
                    if s[k] == b'(' {
                        found_open_paren = true;
                        break;
                    }
                    if !is_valid_cpp_raw_delim_char(s[k]) || (k - delim_start) >= 16 {
                        break;
                    }
                    k += 1;
                }
                if !found_open_paren {
                    has_malformed = true;
                    admitted_ok = false;
                    break;
                }
                let delim = &s[delim_start..k];
                k += 1; // consume '('
                let mut closed = false;
                while k < s.len() {
                    if s[k] == b')'
                        && k + 1 + delim.len() < s.len()
                        && &s[k + 1..k + 1 + delim.len()] == delim
                        && s[k + 1 + delim.len()] == b'"'
                    {
                        k = k + 1 + delim.len() + 1;
                        closed = true;
                        break;
                    }
                    k += 1;
                }
                if !closed {
                    has_malformed = true;
                    admitted_ok = false;
                    break;
                }
            }
            continue;
        }
        // String or char literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            k += 1;
            let mut closed = false;
            while k < s.len() {
                if s[k] == b'\\' {
                    if k + 1 >= s.len() {
                        break;
                    }
                    k += 2;
                    continue;
                }
                if s[k] == b'\n' || s[k] == b'\r' {
                    break;
                }
                if s[k] == quote {
                    k += 1;
                    closed = true;
                    break;
                }
                k += 1;
            }
            if !closed {
                has_malformed = true;
                admitted_ok = false;
                break;
            }
            continue;
        }
        // Digraphs outside comments/strings
        if k + 1 < s.len()
            && ((s[k] == b'<' && (s[k + 1] == b':' || s[k + 1] == b'%'))
                || (s[k] == b':' && s[k + 1] == b'>')
                || (s[k] == b'%' && (s[k + 1] == b'>' || s[k + 1] == b':')))
        {
            has_trigraph_or_digraph = true;
            admitted_ok = false;
            k += 2;
            continue;
        }
        k += 1;
    }

    Some(CppLexicalScreenResult {
        admitted_ok,
        has_line_continuation,
        has_trigraph_or_digraph,
        has_unterminated_or_malformed_literal: has_malformed,
    })
}

/// Deterministic C++ source admission predicate (`D-CC-1` H1-strict):
/// - Lowercase `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx` admitted iff `screen_cpp_lexical` passes.
/// - Never admits `.c` or `.h`.
pub fn is_cpp_source_admitted(rel_path: &str, bytes: &[u8]) -> bool {
    if !is_cpp_candidate_path(rel_path) {
        return false;
    }
    screen_cpp_lexical(bytes).is_some_and(|r| r.admitted_ok)
}

/// Collect all lexical identifiers and keywords in admitted C++ source bytes while
/// excluding comments, ordinary/char literals, raw string literals, `#include <...>`
/// system header tokens, and the validated canonical guard's `#ifndef`/`#define` name spans.
#[cfg(feature = "lang-cpp")]
pub fn collect_cpp_lexical_idents(
    bytes: &[u8],
    excluded_raw_spans: &[(usize, usize)],
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return out;
    };
    let raw = text.as_bytes();

    // Splice physical line continuations while preserving each byte's raw start offset.
    let mut spliced = Vec::with_capacity(raw.len());
    let mut raw_pos = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' {
            let mut j = i + 1;
            while j < raw.len() && matches!(raw[j], b' ' | b'\t') {
                j += 1;
            }
            if j < raw.len() && raw[j] == b'\r' && j + 1 < raw.len() && raw[j + 1] == b'\n' {
                i = j + 2;
                continue;
            } else if j < raw.len() && raw[j] == b'\n' {
                i = j + 1;
                continue;
            }
        }
        spliced.push(raw[i]);
        raw_pos.push(i);
        i += 1;
    }

    let s = &spliced;
    let mut k = 0usize;
    let mut at_line_start = true;
    let mut in_include_directive = false;
    while k < s.len() {
        let b = s[k];
        if b == b'\n' {
            at_line_start = true;
            in_include_directive = false;
            k += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            k += 1;
            continue;
        }
        // Line comment
        if b == b'/' && k + 1 < s.len() && s[k + 1] == b'/' {
            k += 2;
            while k < s.len() && s[k] != b'\n' {
                k += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && k + 1 < s.len() && s[k + 1] == b'*' {
            k += 2;
            while k + 1 < s.len() {
                if s[k] == b'*' && s[k + 1] == b'/' {
                    k += 2;
                    break;
                }
                k += 1;
            }
            continue;
        }
        // `#include <...>` system header token
        if at_line_start && b == b'#' {
            at_line_start = false;
            k += 1;
            while k < s.len() && matches!(s[k], b' ' | b'\t') {
                k += 1;
            }
            if k < s.len() && is_ident_start(s[k]) {
                let d_start = k;
                k += 1;
                while k < s.len() && is_ident_continue(s[k]) {
                    k += 1;
                }
                let dir = std::str::from_utf8(&s[d_start..k]).unwrap_or("");
                if dir == "include" {
                    in_include_directive = true;
                } else {
                    out.insert(dir.to_string());
                }
            }
            continue;
        }
        at_line_start = false;

        if in_include_directive && b == b'<' {
            k += 1;
            while k < s.len() && s[k] != b'>' && s[k] != b'\n' {
                k += 1;
            }
            if k < s.len() && s[k] == b'>' {
                k += 1;
            }
            in_include_directive = false;
            continue;
        }
        in_include_directive = false;

        // Numeric literal with optional `'` digit separators
        if b.is_ascii_digit() || (b == b'.' && k + 1 < s.len() && s[k + 1].is_ascii_digit()) {
            k += 1;
            while k < s.len() {
                let c = s[k];
                if c == b'\'' && k + 1 < s.len() && s[k + 1].is_ascii_alphanumeric() {
                    k += 1;
                    continue;
                }
                if c.is_ascii_alphanumeric() || c == b'.' {
                    k += 1;
                    continue;
                }
                if matches!(c, b'+' | b'-')
                    && k > 0
                    && matches!(s[k - 1], b'e' | b'E' | b'p' | b'P')
                {
                    k += 1;
                    continue;
                }
                break;
            }
            continue;
        }

        // Identifiers / keywords / raw-string or encoding prefixes
        if is_ident_start(b) {
            let start = k;
            k += 1;
            while k < s.len() && is_ident_continue(s[k]) {
                k += 1;
            }
            let ident = std::str::from_utf8(&s[start..k]).unwrap_or("");
            if k < s.len()
                && s[k] == b'"'
                && matches!(ident, "R" | "u8R" | "uR" | "UR" | "LR")
            {
                k += 1;
                let delim_start = k;
                let mut found_open_paren = false;
                while k < s.len() {
                    if s[k] == b'(' {
                        found_open_paren = true;
                        break;
                    }
                    if !is_valid_cpp_raw_delim_char(s[k]) || (k - delim_start) >= 16 {
                        break;
                    }
                    k += 1;
                }
                if !found_open_paren {
                    break;
                }
                let delim = &s[delim_start..k];
                k += 1;
                let mut closed = false;
                while k < s.len() {
                    if s[k] == b')'
                        && k + 1 + delim.len() < s.len()
                        && &s[k + 1..k + 1 + delim.len()] == delim
                        && s[k + 1 + delim.len()] == b'"'
                    {
                        k = k + 1 + delim.len() + 1;
                        closed = true;
                        break;
                    }
                    k += 1;
                }
                if !closed {
                    break;
                }
                continue;
            }
            if k < s.len()
                && matches!(s[k], b'"' | b'\'')
                && matches!(ident, "u8" | "u" | "U" | "L")
            {
                continue;
            }
            let raw_start = raw_pos[start];
            let raw_end = raw_pos[k - 1] + 1;
            let is_excluded_guard_occ = excluded_raw_spans
                .iter()
                .any(|&(gs, ge)| raw_start < ge && gs < raw_end);
            if !is_excluded_guard_occ && !ident.is_empty() {
                out.insert(ident.to_string());
            }
            continue;
        }

        // Ordinary string or char literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            k += 1;
            while k < s.len() {
                if s[k] == b'\\' {
                    if k + 1 >= s.len() {
                        break;
                    }
                    k += 2;
                    continue;
                }
                if s[k] == b'\n' || s[k] == b'\r' || s[k] == quote {
                    if s[k] == quote {
                        k += 1;
                    }
                    break;
                }
                k += 1;
            }
            continue;
        }

        k += 1;
    }

    out
}
