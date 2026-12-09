use crate::{
    AnchorResolver, AnchorState, AnchorVerification, AnchorVerifyInput, Fingerprint, ResolveError,
    ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
};
use regex::Regex;
use sha1::{Digest, Sha1};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionKind {
    Symbol,
    File,
    SymbolMissing,
    Missing,
}

pub fn clean_symbol_name(symbol: Option<&str>) -> String {
    let Some(s) = symbol else {
        return String::new();
    };
    s.trim().trim_end_matches("()").trim_matches('`').to_string()
}

fn is_brace_ext(ext: &str) -> bool {
    matches!(
        ext,
        "mjs" | "cjs" | "js" | "jsx" | "ts" | "tsx" | "go" | "rs" | "java" | "kt" | "swift" | "c" | "cc" | "cpp"
    )
}

pub fn strip_c_style_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < n {
        let ch = bytes[i];
        let nxt = if i + 1 < n { bytes[i + 1] } else { 0 };
        if let Some(q) = quote {
            out.push(ch);
            if ch == b'\\' && i + 1 < n {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' || ch == b'`' {
            quote = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == b'/' && nxt == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(b' ');
            continue;
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn skip_balanced_delim(text: &str, open_pos: usize, open_ch: u8, close_ch: u8) -> usize {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut quote: Option<u8> = None;

    while i < n {
        let ch = bytes[i];
        if let Some(q) = quote {
            if ch == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' || ch == b'`' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    n
}

fn sha1_16(data: &[u8]) -> String {
    let digest = Sha1::digest(data);
    hex::encode(&digest[..8])
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Pure-Rust brace-scoped symbol fingerprint matching `memory.py:408-462`.
pub fn brace_symbol_fingerprint(source: &str, symbol: &str) -> Option<String> {
    let cleaned = strip_c_style_comments(source);
    let leaf = symbol.rsplit('.').next().unwrap_or("");
    if leaf.is_empty() {
        return None;
    }
    let esc = regex::escape(leaf);
    let pat1 = Regex::new(&format!(
        r"\b(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|fn|func|class|struct)\s+{esc}\b"
    ))
    .ok()?;
    let pat2 = Regex::new(&format!(r"\b(?:export\s+)?(?:const|let|var)\s+{esc}\s*=")).ok()?;
    let pat3 = Regex::new(&format!(
        r"(?m)(?:^|[\n;{{])\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*{esc}\s*(?:<[^>]*>)?\s*\("
    ))
    .ok()?;

    let mut start_idx = None;
    let mut scan_idx = 0usize;
    for pat in [&pat1, &pat2, &pat3] {
        if let Some(m) = pat.find(&cleaned) {
            start_idx = Some(m.start());
            scan_idx = m.end();
            break;
        }
    }
    let start = start_idx?;
    let bytes = cleaned.as_bytes();
    let n = bytes.len();
    let mut cur = scan_idx;
    while cur < n && matches!(bytes[cur], b' ' | b'\t' | b'\r' | b'\n') {
        cur += 1;
    }
    if cur < n && bytes[cur] == b'<' {
        cur = skip_balanced_delim(&cleaned, cur, b'<', b'>');
        while cur < n && matches!(bytes[cur], b' ' | b'\t' | b'\r' | b'\n') {
            cur += 1;
        }
    }
    if cur < n && bytes[cur] == b'(' {
        cur = skip_balanced_delim(&cleaned, cur, b'(', b')');
    }

    let brace_open = cleaned[cur..].find('{').map(|off| cur + off);
    let semi_pos = cleaned[cur..].find(';').map(|off| cur + off);

    if brace_open.is_none()
        || (semi_pos.is_some()
            && brace_open.is_some()
            && semi_pos.unwrap() < brace_open.unwrap()
            && cleaned[start..semi_pos.unwrap()].contains("=>"))
    {
        let end_idx = semi_pos.map(|s| s + 1).unwrap_or_else(|| n.min(cur + 400));
        let norm = collapse_whitespace(&cleaned[start..end_idx]);
        return Some(format!("sha1:{}", sha1_16(norm.as_bytes())));
    }

    let mut b_open = brace_open?;
    let header_between = cleaned[cur..b_open].trim();
    if header_between.starts_with(':') && !header_between.contains("=>") {
        let after_type = skip_balanced_delim(&cleaned, b_open, b'{', b'}');
        let mut rem = after_type;
        while rem < n && matches!(bytes[rem], b' ' | b'\t' | b'\r' | b'\n') {
            rem += 1;
        }
        if rem < n && bytes[rem] == b'{' {
            b_open = rem;
        }
    }

    let end_idx = skip_balanced_delim(&cleaned, b_open, b'{', b'}');
    let norm = collapse_whitespace(&cleaned[start..end_idx]);
    Some(format!("sha1:{}", sha1_16(norm.as_bytes())))
}

/// Pure-Rust indentation-aware Python symbol extractor for normal zero-Python runtime.
pub fn python_rust_symbol_fingerprint(source: &str, symbol: &str) -> Option<String> {
    let target_full = symbol.trim_start_matches('.');
    let target_leaf = target_full.rsplit('.').next().unwrap_or("");
    if target_leaf.is_empty() {
        return None;
    }

    let lines: Vec<&str> = source.lines().collect();
    let esc = regex::escape(target_leaf);
    let def_re = Regex::new(&format!(r"^(\s*)(?:async\s+def|def|class)\s+{esc}\b")).ok()?;

    let mut match_idx: Option<usize> = None;
    let mut base_indent = 0usize;

    // If qualified `Class.method`, try locating inside `class Class` first
    if let Some((cls_name, _)) = target_full.rsplit_once('.') {
        let cls_re = Regex::new(&format!(r"^(\s*)class\s+{}\b", regex::escape(cls_name))).ok()?;
        for (i, line) in lines.iter().enumerate() {
            if let Some(cap) = cls_re.captures(line) {
                let cls_indent = cap[1].len();
                for (j, sub) in lines.iter().enumerate().skip(i + 1) {
                    let trimmed = sub.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let ind = sub.len() - sub.trim_start().len();
                    if ind <= cls_indent {
                        break;
                    }
                    if let Some(dcap) = def_re.captures(sub) {
                        match_idx = Some(j);
                        base_indent = dcap[1].len();
                        break;
                    }
                }
                if match_idx.is_some() {
                    break;
                }
            }
        }
    }

    if match_idx.is_none() {
        for (i, line) in lines.iter().enumerate() {
            if let Some(cap) = def_re.captures(line) {
                match_idx = Some(i);
                base_indent = cap[1].len();
                break;
            }
        }
    }

    let start = match_idx?;
    let mut block_lines = Vec::new();
    block_lines.push(lines[start].trim_end().to_string());

    for line in lines.iter().skip(start + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ind = line.len() - line.trim_start().len();
        if ind <= base_indent {
            break;
        }
        block_lines.push(line.trim_end().to_string());
    }

    let joined = block_lines.join("\n");
    let hash = blake3::hash(joined.as_bytes());
    Some(format!("py-v1-rust:{}", hex::encode(&hash.as_bytes()[..16])))
}

const PY_BRIDGE_SCRIPT: &str = r#"
import ast, hashlib, sys
src = sys.stdin.read()
sym = sys.argv[1]
try:
    tree = ast.parse(src)
except SyntaxError:
    sys.exit(2)
target_full = sym.lstrip(".")
target_leaf = target_full.split(".")[-1]
matched_node = None
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        if node.name in (target_full, target_leaf):
            matched_node = node
            if isinstance(node, ast.ClassDef) and "." in target_full:
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == target_leaf:
                        matched_node = item
                        break
            if matched_node is not None and (node.name == target_full or "." not in target_full):
                break
    if isinstance(node, ast.ClassDef):
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{node.name}.{item.name}"
                if qual == target_full or (matched_node is None and item.name == target_leaf):
                    matched_node = item
                    if qual == target_full:
                        break
if matched_node is None:
    for sub in ast.walk(tree):
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and sub.name == target_leaf:
            matched_node = sub
            break
if matched_node is None:
    sys.exit(3)
body = getattr(matched_node, "body", None)
if isinstance(body, list) and len(body) > 1 and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
    matched_node.body = body[1:]
dumped = ast.dump(matched_node, annotate_fields=True, include_attributes=False)
print("sha1:" + hashlib.sha1(dumped.encode("utf-8")).hexdigest()[:16])
"#;

/// Migration-only Python bridge (ADR-004): invokes `python3` once on `&[u8]` to verify legacy v1 `.py` `ast.dump()` hashes.
pub fn python_v1_ast_dump_fingerprint(
    source_bytes: &[u8],
    symbol: &str,
) -> Result<Option<String>, ResolveError> {
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(PY_BRIDGE_SCRIPT)
        .arg(symbol)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ResolveError::Unavailable(format!("python3 bridge unavailable: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(source_bytes);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| ResolveError::Unavailable(format!("python3 bridge failed: {e}")))?;

    match out.status.code() {
        Some(0) => {
            let fp = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Ok((!fp.is_empty()).then_some(fp))
        }
        Some(2) => Err(ResolveError::Unavailable("python syntax error".to_string())),
        Some(3) => Ok(None),
        _ => Err(ResolveError::Unavailable(format!(
            "python3 bridge exited with {:?}",
            out.status.code()
        ))),
    }
}

pub fn file_level_fingerprint(ext: &str, source: &str) -> String {
    let norm = if is_brace_ext(ext) {
        collapse_whitespace(&strip_c_style_comments(source))
    } else if ext == "py" || ext == "pyi" {
        source
            .lines()
            .map(|ln| ln.trim())
            .filter(|ln| !ln.is_empty() && !ln.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        source
            .lines()
            .map(|ln| ln.trim())
            .filter(|ln| !ln.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };
    format!("file_sha1:{}", sha1_16(norm.as_bytes()))
}

#[derive(Debug, Clone, Default)]
pub struct LegacyV1Resolver {
    pub allow_python_bridge: bool,
}

impl LegacyV1Resolver {
    pub fn new() -> Self {
        Self {
            allow_python_bridge: false,
        }
    }

    pub fn with_python_bridge(allow: bool) -> Self {
        Self {
            allow_python_bridge: allow,
        }
    }

    pub fn compute_bytes_fingerprint(
        &self,
        path: &Path,
        source_bytes: &[u8],
        symbol: Option<&str>,
    ) -> Result<(Option<String>, ResolutionKind), ResolveError> {
        let source = String::from_utf8_lossy(source_bytes);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sym = clean_symbol_name(symbol);

        if !sym.is_empty() {
            if ext == "py" || ext == "pyi" {
                if self.allow_python_bridge {
                    return match python_v1_ast_dump_fingerprint(source_bytes, &sym) {
                        Ok(Some(fp)) => Ok((Some(fp), ResolutionKind::Symbol)),
                        Ok(None) => Ok((None, ResolutionKind::SymbolMissing)),
                        Err(e) => Err(e),
                    };
                }
                if let Some(fp) = python_rust_symbol_fingerprint(&source, &sym) {
                    return Ok((Some(fp), ResolutionKind::Symbol));
                }
                return Ok((None, ResolutionKind::SymbolMissing));
            }
            if is_brace_ext(&ext) {
                if let Some(fp) = brace_symbol_fingerprint(&source, &sym) {
                    return Ok((Some(fp), ResolutionKind::Symbol));
                }
                return Ok((None, ResolutionKind::SymbolMissing));
            }
            let leaf = sym.rsplit('.').next().unwrap_or(&sym);
            let pat = Regex::new(&format!(r"\b{}\b", regex::escape(leaf)))
                .map_err(|e| ResolveError::Unavailable(e.to_string()))?;
            if let Some(m) = pat.find(&source) {
                let start = m.start().saturating_sub(40);
                let end = (m.end() + 400).min(source.len());
                // Ensure UTF-8 char boundary safety
                let start_c = floor_char_boundary(&source, start);
                let end_c = ceil_char_boundary(&source, end);
                let norm = collapse_whitespace(&source[start_c..end_c]);
                return Ok((Some(format!("sha1:{}", sha1_16(norm.as_bytes()))), ResolutionKind::Symbol));
            }
            return Ok((None, ResolutionKind::SymbolMissing));
        }

        Ok((Some(file_level_fingerprint(&ext, &source)), ResolutionKind::File))
    }

    pub fn verify_anchor(
        &self,
        path: &Path,
        source_bytes: Option<&[u8]>,
        symbol: Option<&str>,
        saved_fp: Option<&str>,
    ) -> AnchorState {
        let Some(bytes) = source_bytes else {
            return AnchorState::TargetRemoved;
        };
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let saved_trimmed = saved_fp.map(str::trim).filter(|s| !s.is_empty());

        // If saved fingerprint is a legacy Python CPython ast.dump sha1 and bridge is disabled,
        // we cannot verify byte-for-byte without Python bridge unless file-level or upgraded.
        if let Some(sfp) = saved_trimmed {
            if (ext == "py" || ext == "pyi")
                && sfp.starts_with("sha1:")
                && !self.allow_python_bridge
                && !clean_symbol_name(symbol).is_empty()
            {
                return AnchorState::VerificationUnavailable;
            }
        }

        match self.compute_bytes_fingerprint(path, bytes, symbol) {
            Ok((Some(cur_fp), _)) => match saved_trimmed {
                Some(sfp) => {
                    if !Fingerprint::family_compatible(sfp, &cur_fp) {
                        AnchorState::VerificationUnavailable
                    } else if sfp != cur_fp {
                        AnchorState::CodeModifiedSinceSaved
                    } else {
                        AnchorState::AnchorUnchanged
                    }
                }
                None => AnchorState::VerificationUnavailable,
            },
            Ok((None, ResolutionKind::SymbolMissing)) => AnchorState::CodeModifiedSinceSaved,
            Ok((None, ResolutionKind::Missing)) => AnchorState::TargetRemoved,
            Ok((None, _)) => AnchorState::VerificationUnavailable,
            Err(_) => AnchorState::VerificationUnavailable,
        }
    }
}

impl SymbolResolver for LegacyV1Resolver {
    fn resolve(&self, code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
        let path = code_root.join(&key.rel_path);
        if !path.is_file() {
            return Err(ResolveError::NotFound(key.rel_path.clone()));
        }
        let content = std::fs::read_to_string(&path)
            .map_err(|e| ResolveError::Unavailable(e.to_string()))?;
        let leaf = key.name.rsplit('.').next().unwrap_or(&key.name);
        if leaf.is_empty() {
            return Err(ResolveError::NotFound(key.to_canonical_string()));
        }

        let def_pat = Regex::new(&format!(
            r"\b(?:async\s+def|def|class|function|fn|func|struct)\s+{}\b",
            regex::escape(leaf)
        ))
        .map_err(|e| ResolveError::Unavailable(e.to_string()))?;

        let mut def_lines: Vec<(u32, String)> = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            if def_pat.is_match(line) {
                def_lines.push(((idx + 1) as u32, line.to_string()));
            }
        }

        // If container is given, prefer matches inside a matching class/struct/impl block.
        if def_lines.len() > 1 {
            if let Some(ref container) = key.container {
                if !container.is_empty() {
                    let c_pat = Regex::new(&format!(
                        r"\b(?:class|struct|impl)\s+{}\b",
                        regex::escape(container)
                    ))
                    .ok();
                    if let Some(cp) = c_pat {
                        let lines_vec: Vec<&str> = content.lines().collect();
                        let mut active_container_indent: Option<usize> = None;
                        let mut filtered = Vec::new();
                        for (idx, line) in lines_vec.iter().enumerate() {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let indent = line.len() - line.trim_start().len();
                            if cp.is_match(line) {
                                active_container_indent = Some(indent);
                                continue;
                            }
                            if let Some(ci) = active_container_indent {
                                if indent <= ci && !trimmed.starts_with('}') {
                                    active_container_indent = None;
                                } else if def_pat.is_match(line) {
                                    filtered.push(((idx + 1) as u32, (*line).to_string()));
                                }
                            }
                        }
                        if !filtered.is_empty() {
                            def_lines = filtered;
                        }
                    }
                }
            }
        }

        if def_lines.len() > 1 {
            let candidates = def_lines
                .into_iter()
                .map(|(ln, txt)| format!("{}:L{ln} ({})", key.rel_path, txt.trim()))
                .collect();
            return Err(ResolveError::Ambiguous {
                target: key.to_canonical_string(),
                candidates,
            });
        }

        if let Some((ln, _)) = def_lines.into_iter().next() {
            return Ok(ResolvedSymbol {
                key: key.clone(),
                start_line: ln,
                end_line: ln,
            });
        }

        // Fallback for non-keyword declarations (e.g., const foo = ...)
        for (idx, line) in content.lines().enumerate() {
            if line.contains(leaf) {
                let ln = (idx + 1) as u32;
                return Ok(ResolvedSymbol {
                    key: key.clone(),
                    start_line: ln,
                    end_line: ln,
                });
            }
        }
        Err(ResolveError::NotFound(key.to_canonical_string()))
    }

    fn fingerprint(&self, key: &SymbolKey, source_bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
        let sym = if key.name.is_empty() {
            None
        } else {
            Some(match &key.container {
                Some(c) if !c.is_empty() => format!("{c}.{}", key.name),
                _ => key.name.clone(),
            })
        };
        match self.compute_bytes_fingerprint(Path::new(&key.rel_path), source_bytes, sym.as_deref())? {
            (Some(fp), _) => Ok(Fingerprint::LegacyV1(fp)),
            (None, _) => Err(ResolveError::NotFound(key.to_canonical_string())),
        }
    }
}

impl AnchorResolver for LegacyV1Resolver {
    fn build_anchor_from_bytes(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
        symbol_hint: Option<&str>,
    ) -> Result<ResolvedAnchorSpec, ResolveError> {
        let sym = clean_symbol_name(symbol_hint);
        let sym_opt = (!sym.is_empty()).then_some(sym.as_str());
        let (fp_opt, res_kind) =
            self.compute_bytes_fingerprint(Path::new(rel_path), source_bytes, sym_opt)?;
        if sym_opt.is_some() && matches!(res_kind, ResolutionKind::Missing | ResolutionKind::SymbolMissing) {
            return Err(ResolveError::NotFound(sym));
        }
        Ok(ResolvedAnchorSpec {
            symbol_name: sym_opt.map(ToString::to_string),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: fp_opt,
            fp_v2_ast: None,
        })
    }

    fn verify_anchor_bytes(
        &self,
        input: &AnchorVerifyInput<'_>,
        source_bytes: &[u8],
    ) -> AnchorVerification {
        if input
            .fp_v2_ast
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        {
            return AnchorVerification {
                state: AnchorState::VerificationUnavailable,
                upgrade: None,
            };
        }
        let state = self.verify_anchor(
            Path::new(input.rel_path),
            Some(source_bytes),
            input.symbol_name,
            input.fp_v1_legacy,
        );
        AnchorVerification {
            state,
            upgrade: None,
        }
    }

    fn is_ast_v2_compatible(&self, _raw_fp_v2: &str) -> bool {
        false
    }

    fn matches_relocation_candidate(
        &self,
        input: &AnchorVerifyInput<'_>,
        candidate_rel_path: &str,
        candidate_bytes: &[u8],
    ) -> Option<Option<String>> {
        let sym = input.symbol_name.map(str::trim).filter(|s| !s.is_empty())?;
        let (Some(fp), ResolutionKind::Symbol) = self
            .compute_bytes_fingerprint(Path::new(candidate_rel_path), candidate_bytes, Some(sym))
            .ok()?
        else {
            return None;
        };
        if input.fp_v1_legacy.is_none() || input.fp_v1_legacy == Some(fp.as_str()) {
            Some(None)
        } else {
            None
        }
    }
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brace_fingerprint_ignores_comments_and_unrelated_functions() {
        let src1 = r#"
// header comment
export async function processOrder(id: string) {
    // inner comment
    return id.trim();
}
export function unrelated() { return 1; }
"#;
        let src2 = r#"
/* changed comment */
export async function processOrder(id: string) {
    return id.trim();
}
export function unrelated() { return 999999; }
"#;
        let fp1 = brace_symbol_fingerprint(src1, "processOrder").unwrap();
        let fp2 = brace_symbol_fingerprint(src2, "processOrder").unwrap();
        assert_eq!(fp1, fp2);

        let src3 = r#"
export async function processOrder(id: string) {
    return id.toUpperCase();
}
"#;
        let fp3 = brace_symbol_fingerprint(src3, "processOrder").unwrap();
        assert_ne!(fp1, fp3);
    }

    #[test]
    fn missing_or_mismatched_saved_fp_returns_verification_unavailable() {
        let resolver = LegacyV1Resolver::new();
        let src = b"def greet():\n    return 'hi'\n";
        assert_eq!(
            resolver.verify_anchor(Path::new("a.py"), Some(src), Some("greet"), None),
            AnchorState::VerificationUnavailable
        );
        assert_eq!(
            resolver.verify_anchor(Path::new("a.py"), Some(src), Some("greet"), Some("")),
            AnchorState::VerificationUnavailable
        );
        assert_eq!(
            resolver.verify_anchor(
                Path::new("a.py"),
                Some(src),
                Some("greet"),
                Some("ast-v2:python:1:1:00112233445566778899aabbccddeeff")
            ),
            AnchorState::VerificationUnavailable
        );
        assert_eq!(
            resolver.verify_anchor(Path::new("a.py"), Some(src), Some("missing_fn"), None),
            AnchorState::CodeModifiedSinceSaved
        );
    }

    #[test]
    fn symbol_resolver_uses_explicit_code_root_and_detects_ambiguity() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("mod.py"),
            "class A:\n    def run(self):\n        return 1\n\nclass B:\n    def run(self):\n        return 2\n",
        )
        .unwrap();
        let resolver = LegacyV1Resolver::new();
        let amb_key = SymbolKey {
            rel_path: "mod.py".to_string(),
            container: None,
            name: "run".to_string(),
            kind: "method".to_string(),
            sig_hash: None,
        };
        let err = resolver.resolve(tmp.path(), &amb_key).unwrap_err();
        assert!(matches!(err, ResolveError::Ambiguous { .. }));

        let scoped_key = SymbolKey {
            rel_path: "mod.py".to_string(),
            container: Some("B".to_string()),
            name: "run".to_string(),
            kind: "method".to_string(),
            sig_hash: None,
        };
        let resolved = resolver.resolve(tmp.path(), &scoped_key).unwrap();
        assert_eq!(resolved.start_line, 6);
    }
}
