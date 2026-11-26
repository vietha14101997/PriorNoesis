use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrInvariantError, IrNode, IrResolutionCompleteness,
    NodeIdentityKind, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
};
use crate::ts_js::{
    extract_ts_js_file, normalize_ts_js_rel_path, TsJsDialect, TsJsFileExtraction, TsJsParseStatus,
};
use crate::RelationKind;
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser};

const MAX_EXPORT_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsJsResolutionProfile {
    NodeNextEsm,
    BundlerStatic,
    CommonJs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num,
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

fn parse_jsonc(input: &str, allow_comments: bool, allow_trailing_commas: bool) -> Result<JsonVal, String> {
    let bytes = input.as_bytes();
    let mut cleaned = Vec::with_capacity(bytes.len());
    if allow_comments {
        let mut i = 0;
        let mut in_str = false;
        while i < bytes.len() {
            if in_str {
                cleaned.push(bytes[i]);
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    cleaned.push(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_str = false;
                }
                i += 1;
            } else if bytes[i] == b'"' {
                in_str = true;
                cleaned.push(b'"');
                i += 1;
            } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                if i + 1 >= bytes.len() {
                    return Err("unterminated block comment".to_string());
                }
                i += 2;
                cleaned.push(b' ');
            } else {
                cleaned.push(bytes[i]);
                i += 1;
            }
        }
    } else {
        cleaned.extend_from_slice(bytes);
    }

    let s = std::str::from_utf8(&cleaned).map_err(|_| "invalid utf-8 in json".to_string())?;
    let mut p = JsonParser {
        b: s.as_bytes(),
        pos: 0,
        allow_trailing_commas,
    };
    p.skip_ws();
    let val = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err("trailing characters after json".to_string());
    }
    Ok(val)
}

struct JsonParser<'a> {
    b: &'a [u8],
    pos: usize,
    allow_trailing_commas: bool,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("json nesting depth exceeded".to_string());
        }
        self.skip_ws();
        let Some(&ch) = self.b.get(self.pos) else {
            return Err("unexpected EOF".to_string());
        };
        match ch {
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' if self.b.get(self.pos..self.pos + 4) == Some(b"true") => {
                self.pos += 4;
                Ok(JsonVal::Bool(true))
            }
            b'f' if self.b.get(self.pos..self.pos + 5) == Some(b"false") => {
                self.pos += 5;
                Ok(JsonVal::Bool(false))
            }
            b'n' if self.b.get(self.pos..self.pos + 4) == Some(b"null") => {
                self.pos += 4;
                Ok(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => {
                if self.b[self.pos] == b'-' {
                    self.pos += 1;
                }
                let start = self.pos;
                while self.pos < self.b.len()
                    && (self.b[self.pos].is_ascii_digit()
                        || matches!(self.b[self.pos], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err("invalid number".to_string());
                }
                Ok(JsonVal::Num)
            }
            _ => Err(format!("unexpected byte '{}' at {}", ch as char, self.pos)),
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.b.len() {
            let ch = self.b[self.pos];
            if ch == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if ch == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.b.get(self.pos) else {
                    return Err("unterminated escape".to_string());
                };
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(esc as char),
                }
                self.pos += 1;
            } else {
                let s = std::str::from_utf8(&self.b[self.pos..])
                    .map_err(|_| "invalid utf8 in string".to_string())?;
                let c = s.chars().next().ok_or("eof")?;
                out.push(c);
                self.pos += c.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.b.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(JsonVal::Arr(items));
            }
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.b.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.allow_trailing_commas && self.b.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        return Ok(JsonVal::Arr(items));
                    }
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.b.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(JsonVal::Obj(map));
            }
            if self.b.get(self.pos) != Some(&b'"') {
                return Err("expected string key".to_string());
            }
            let k = self.parse_str()?;
            self.skip_ws();
            if self.b.get(self.pos) != Some(&b':') {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let v = self.parse_val(depth)?;
            map.insert(k, v);
            self.skip_ws();
            match self.b.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.allow_trailing_commas && self.b.get(self.pos) == Some(&b'}') {
                        self.pos += 1;
                        return Ok(JsonVal::Obj(map));
                    }
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct TsJsConfig {
    module_resolution: Option<String>,
    base_url: Option<String>,
    config_dir: String,
    paths: Vec<(String, Vec<String>)>,
    package_type_module: bool,
    has_package_exports_or_imports: bool,
    unsupported_error: Option<String>,
}

fn join_rel_dir_and_spec(dir: &str, spec: &str) -> Option<String> {
    let mut parts: Vec<String> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').filter(|s| !s.is_empty()).map(ToString::to_string).collect()
    };
    for seg in spec.replace('\\', "/").split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other.to_string()),
        }
    }
    Some(parts.join("/"))
}

fn parent_rel_dir(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((d, _)) => d.to_string(),
        None => String::new(),
    }
}

fn build_config_for_file(rel_path: &str, manifests: &BTreeMap<String, Vec<u8>>) -> TsJsConfig {
    let mut cur_dir = parent_rel_dir(rel_path);
    let mut ts_path: Option<String> = None;
    let mut pkg_path: Option<String> = None;
    let mut conflict_err: Option<String> = None;

    loop {
        let ts_cand = if cur_dir.is_empty() {
            "tsconfig.json".to_string()
        } else {
            format!("{cur_dir}/tsconfig.json")
        };
        let js_cand = if cur_dir.is_empty() {
            "jsconfig.json".to_string()
        } else {
            format!("{cur_dir}/jsconfig.json")
        };
        let has_ts = manifests.contains_key(&ts_cand);
        let has_js = manifests.contains_key(&js_cand);
        if ts_path.is_none() {
            if has_ts && has_js {
                conflict_err = Some(format!("conflicting tsconfig.json and jsconfig.json in '{cur_dir}'"));
                break;
            } else if has_ts {
                ts_path = Some(ts_cand);
            } else if has_js {
                ts_path = Some(js_cand);
            }
        }
        if pkg_path.is_none() {
            let pc = if cur_dir.is_empty() {
                "package.json".to_string()
            } else {
                format!("{cur_dir}/package.json")
            };
            if manifests.contains_key(&pc) {
                pkg_path = Some(pc);
            }
        }
        if cur_dir.is_empty() {
            break;
        }
        cur_dir = parent_rel_dir(&cur_dir);
    }

    let mut cfg = TsJsConfig {
        module_resolution: None,
        base_url: None,
        config_dir: ts_path
            .as_deref()
            .map(parent_rel_dir)
            .unwrap_or_default(),
        paths: Vec::new(),
        package_type_module: false,
        has_package_exports_or_imports: false,
        unsupported_error: conflict_err,
    };

    if let Some(ref pk) = pkg_path {
        if let Some(bytes) = manifests.get(pk) {
            match std::str::from_utf8(bytes)
                .map_err(|_| "non-utf8 package.json".to_string())
                .and_then(|s| parse_jsonc(s, false, false))
            {
                Ok(JsonVal::Obj(obj)) => {
                    if let Some(JsonVal::Str(t)) = obj.get("type") {
                        if t == "module" {
                            cfg.package_type_module = true;
                        }
                    }
                    if obj.contains_key("exports") || obj.contains_key("imports") {
                        cfg.has_package_exports_or_imports = true;
                    }
                }
                Ok(_) => {
                    cfg.unsupported_error = Some(format!("invalid package.json object in {pk}"));
                }
                Err(e) => {
                    cfg.unsupported_error = Some(format!("invalid package.json in {pk}: {e}"));
                }
            }
        }
    }

    if let Some(ref tp) = ts_path {
        if let Some(bytes) = manifests.get(tp) {
            match std::str::from_utf8(bytes)
                .map_err(|_| "non-utf8 tsconfig".to_string())
                .and_then(|s| parse_jsonc(s, true, true))
            {
                Ok(JsonVal::Obj(obj)) => {
                    if let Some(JsonVal::Str(ext)) = obj.get("extends") {
                        let base_dir = parent_rel_dir(tp);
                        let resolved_ext = join_rel_dir_and_spec(&base_dir, ext);
                        if !resolved_ext.is_some_and(|p| manifests.contains_key(&p)) {
                            cfg.unsupported_error =
                                Some(format!("unsupported tsconfig extends '{ext}'"));
                        }
                    }
                    if let Some(JsonVal::Obj(co)) = obj.get("compilerOptions") {
                        if let Some(JsonVal::Str(mr)) = co.get("moduleResolution") {
                            let low = mr.to_ascii_lowercase();
                            if matches!(
                                low.as_str(),
                                "nodenext" | "node16" | "bundler" | "node" | "node10"
                            ) {
                                cfg.module_resolution = Some(low);
                            } else {
                                cfg.unsupported_error =
                                    Some(format!("unsupported moduleResolution '{mr}'"));
                            }
                        }
                        if let Some(JsonVal::Str(bu)) = co.get("baseUrl") {
                            cfg.base_url = join_rel_dir_and_spec(&cfg.config_dir, bu);
                        }
                        if let Some(JsonVal::Obj(paths_obj)) = co.get("paths") {
                            for (pat, target_val) in paths_obj {
                                if pat.matches('*').count() > 1 {
                                    cfg.unsupported_error =
                                        Some(format!("multi-wildcard tsconfig path '{pat}'"));
                                    break;
                                }
                                if let JsonVal::Arr(arr) = target_val {
                                    let mut targets = Vec::new();
                                    for item in arr {
                                        if let JsonVal::Str(ts) = item {
                                            if ts.matches('*').count() > 1 {
                                                cfg.unsupported_error = Some(format!(
                                                    "multi-wildcard tsconfig path target '{ts}'"
                                                ));
                                                break;
                                            }
                                            targets.push(ts.clone());
                                        }
                                    }
                                    cfg.paths.push((pat.clone(), targets));
                                }
                            }
                        }
                    }
                }
                Ok(_) => {
                    cfg.unsupported_error = Some(format!("invalid tsconfig object in {tp}"));
                }
                Err(e) => {
                    cfg.unsupported_error = Some(format!("invalid tsconfig in {tp}: {e}"));
                }
            }
        }
    }

    cfg
}

fn determine_profile(rel_path: &str, cfg: &TsJsConfig, is_require: bool) -> TsJsResolutionProfile {
    if is_require {
        return TsJsResolutionProfile::CommonJs;
    }
    let low = rel_path.to_ascii_lowercase();
    if low.ends_with(".mts") || low.ends_with(".mjs") {
        return TsJsResolutionProfile::NodeNextEsm;
    }
    if low.ends_with(".cts") || low.ends_with(".cjs") {
        return TsJsResolutionProfile::CommonJs;
    }
    if let Some(ref mr) = cfg.module_resolution {
        if mr == "nodenext" || mr == "node16" {
            return TsJsResolutionProfile::NodeNextEsm;
        }
        return TsJsResolutionProfile::BundlerStatic;
    }
    if cfg.package_type_module {
        return TsJsResolutionProfile::NodeNextEsm;
    }
    TsJsResolutionProfile::BundlerStatic
}

enum SpecResolveResult {
    Resolved(String),
    Unresolved(UnresolvedRefReason),
}

fn probe_bundler_stem(stem: &str, source_set: &BTreeSet<String>) -> SpecResolveResult {
    const TS_EXTS: &[&str] = &[".ts", ".tsx", ".d.ts", ".mts", ".cts"];
    const JS_EXTS: &[&str] = &[".js", ".jsx", ".mjs", ".cjs"];

    if source_set.contains(stem) {
        return SpecResolveResult::Resolved(stem.to_string());
    }
    let ts_hits: Vec<String> = TS_EXTS
        .iter()
        .map(|ext| format!("{stem}{ext}"))
        .filter(|c| source_set.contains(c))
        .collect();
    let js_hits: Vec<String> = JS_EXTS
        .iter()
        .map(|ext| format!("{stem}{ext}"))
        .filter(|c| source_set.contains(c))
        .collect();

    if !ts_hits.is_empty() && !js_hits.is_empty() {
        let mut cands = ts_hits;
        cands.extend(js_hits);
        cands.sort();
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: cands,
        });
    }
    if ts_hits.len() == 1 {
        return SpecResolveResult::Resolved(ts_hits.into_iter().next().unwrap());
    }
    if ts_hits.len() > 1 {
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: ts_hits,
        });
    }
    if js_hits.len() == 1 {
        return SpecResolveResult::Resolved(js_hits.into_iter().next().unwrap());
    }
    if js_hits.len() > 1 {
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: js_hits,
        });
    }

    // Barrel /index.*
    let idx_ts: Vec<String> = TS_EXTS
        .iter()
        .map(|ext| format!("{stem}/index{ext}"))
        .filter(|c| source_set.contains(c))
        .collect();
    let idx_js: Vec<String> = JS_EXTS
        .iter()
        .map(|ext| format!("{stem}/index{ext}"))
        .filter(|c| source_set.contains(c))
        .collect();
    if !idx_ts.is_empty() && !idx_js.is_empty() {
        let mut cands = idx_ts;
        cands.extend(idx_js);
        cands.sort();
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: cands,
        });
    }
    if idx_ts.len() == 1 {
        return SpecResolveResult::Resolved(idx_ts.into_iter().next().unwrap());
    }
    if idx_ts.len() > 1 {
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: idx_ts,
        });
    }
    if idx_js.len() == 1 {
        return SpecResolveResult::Resolved(idx_js.into_iter().next().unwrap());
    }
    if idx_js.len() > 1 {
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: idx_js,
        });
    }

    SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule)
}

fn resolve_module_specifier(
    importer_path: &str,
    specifier: &str,
    is_require: bool,
    source_set: &BTreeSet<String>,
    cfg: &TsJsConfig,
) -> SpecResolveResult {
    if let Some(ref detail) = cfg.unsupported_error {
        return SpecResolveResult::Unresolved(UnresolvedRefReason::UnsupportedBuildConfig {
            detail: detail.clone(),
        });
    }
    let profile = determine_profile(importer_path, cfg, is_require);
    let is_ts_importer = TsJsDialect::from_rel_path(importer_path)
        .is_some_and(|d| d != TsJsDialect::JavaScript);

    if specifier.starts_with("./") || specifier.starts_with("../") || specifier == "." || specifier == ".." {
        let imp_dir = parent_rel_dir(importer_path);
        let Some(joined) = join_rel_dir_and_spec(&imp_dir, specifier) else {
            return SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule);
        };

        if profile == TsJsResolutionProfile::CommonJs {
            if joined.ends_with(".mjs") || joined.ends_with(".mts") {
                return SpecResolveResult::Unresolved(UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "CJS require cannot resolve ESM .mjs/.mts".to_string(),
                });
            }
            if source_set.contains(&joined) {
                return SpecResolveResult::Resolved(joined);
            }
            if !joined
                .rsplit('/')
                .next()
                .unwrap_or("")
                .contains('.')
            {
                const CJS_PROBES: &[&str] = &[
                    ".cjs", ".js", ".cts", ".ts", "/index.cjs", "/index.js", "/index.cts", "/index.ts",
                ];
                for ext in CJS_PROBES {
                    let cand = format!("{joined}{ext}");
                    if source_set.contains(&cand) {
                        return SpecResolveResult::Resolved(cand);
                    }
                }
            }
            return SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule);
        }

        // Explicit JS-mapped extension (.js / .jsx / .mjs / .cjs)
        let js_sub_exts: Option<(&str, &[&str])> = if let Some(stem) = joined.strip_suffix(".js") {
            Some((stem, &[".ts", ".tsx", ".d.ts"]))
        } else if let Some(stem) = joined.strip_suffix(".jsx") {
            Some((stem, &[".tsx", ".d.ts"]))
        } else if let Some(stem) = joined.strip_suffix(".mjs") {
            Some((stem, &[".mts", ".d.mts"]))
        } else if let Some(stem) = joined.strip_suffix(".cjs") {
            Some((stem, &[".cts", ".d.cts"]))
        } else {
            None
        };

        if let Some((stem, ts_exts)) = js_sub_exts {
            let js_exists = source_set.contains(&joined);
            if !is_ts_importer {
                return if js_exists {
                    SpecResolveResult::Resolved(joined)
                } else {
                    SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule)
                };
            }
            let ts_hits: Vec<String> = ts_exts
                .iter()
                .map(|ext| format!("{stem}{ext}"))
                .filter(|c| source_set.contains(c))
                .collect();
            if js_exists && !ts_hits.is_empty() {
                let mut cands = ts_hits;
                cands.push(joined);
                cands.sort();
                return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                    candidates: cands,
                });
            }
            if ts_hits.len() > 1 {
                return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                    candidates: ts_hits,
                });
            }
            if let Some(ts_one) = ts_hits.into_iter().next() {
                return SpecResolveResult::Resolved(ts_one);
            }
            if js_exists {
                return SpecResolveResult::Resolved(joined);
            }
            return SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule);
        }

        if joined.ends_with(".ts")
            || joined.ends_with(".tsx")
            || joined.ends_with(".d.ts")
            || joined.ends_with(".mts")
            || joined.ends_with(".cts")
            || joined.ends_with(".d.mts")
            || joined.ends_with(".d.cts")
        {
            return if source_set.contains(&joined) {
                SpecResolveResult::Resolved(joined)
            } else {
                SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule)
            };
        }

        // Extensionless relative import
        if profile == TsJsResolutionProfile::NodeNextEsm {
            return SpecResolveResult::Unresolved(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("extensionless relative import '{specifier}' forbidden in NodeNext ESM"),
            });
        }

        return probe_bundler_stem(&joined, source_set);
    }

    // Non-relative specifier: check package.json exports/imports or tsconfig paths
    if cfg.has_package_exports_or_imports {
        return SpecResolveResult::Unresolved(UnresolvedRefReason::UnsupportedBuildConfig {
            detail: format!("package.json exports/imports conditional map unsupported for '{specifier}'"),
        });
    }

    let base_dir = cfg.base_url.as_deref().unwrap_or(&cfg.config_dir);
    let mut path_hits = Vec::new();
    for (pat, targets) in &cfg.paths {
        let matched_star = if let Some((pre, suf)) = pat.split_once('*') {
            specifier
                .strip_prefix(pre)
                .and_then(|rest| rest.strip_suffix(suf))
        } else if pat == specifier {
            Some("")
        } else {
            None
        };
        if let Some(star) = matched_star {
            for t in targets {
                let replaced = t.replace('*', star);
                if let Some(joined) = join_rel_dir_and_spec(base_dir, &replaced) {
                    if let SpecResolveResult::Resolved(hit) = probe_bundler_stem(&joined, source_set) {
                        if !path_hits.contains(&hit) {
                            path_hits.push(hit);
                        }
                    }
                }
            }
        }
    }
    if path_hits.len() == 1 {
        return SpecResolveResult::Resolved(path_hits.into_iter().next().unwrap());
    }
    if path_hits.len() > 1 {
        path_hits.sort();
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: path_hits,
        });
    }

    SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule)
}

#[derive(Debug, Clone)]
struct ImportBinding {
    local_name: String,
    specifier: String,
    imported_name: Option<String>, // None = namespace, Some("default") = default
    is_type_only: bool,
    is_require: bool,
    line: u32,
}

#[derive(Debug, Clone)]
struct ReExportDecl {
    specifier: String,
    items: Vec<(String, String)>, // (orig_name, exported_name)
    is_wildcard: bool,
    is_type_only: bool,
    line: u32,
}

#[derive(Debug, Clone)]
struct CallSite {
    enclosing_key: String,
    callee_expr: String,
    line: u32,
    local_types: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct DynamicSite {
    enclosing_key: String,
    raw_target: String,
    line: u32,
}

#[derive(Debug, Clone)]
struct HeritageSite {
    sub_key: String,
    target_name: String,
    is_implements: bool,
    is_interface_extends: bool,
    line: u32,
}

#[derive(Debug, Clone)]
struct ParsedTsJsFile {
    extraction: TsJsFileExtraction,
    imports: Vec<ImportBinding>,
    side_effect_imports: Vec<(String, u32)>,
    reexports: Vec<ReExportDecl>,
    exported_names: BTreeMap<String, String>, // exported_name -> canonical_key
    calls: Vec<CallSite>,
    dynamics: Vec<DynamicSite>,
    heritage: Vec<HeritageSite>,
    inferred_returns: BTreeMap<String, String>, // fn_name -> type_name
    has_unannotated_factory: bool,
    has_exported_alias: bool,
    content_blake3: String,
    body_fp: String,
    resolution_fp: String,
}

fn node_str<'a>(n: Node<'_>, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[n.start_byte()..n.end_byte()]).unwrap_or("")
}

fn unquote_str(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .or_else(|| t.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
        .unwrap_or(t)
        .to_string()
}

fn collect_local_bindings_in_block(block: Node<'_>, src: &[u8], out: &mut BTreeMap<String, String>) {
    let mut c = block.walk();
    for ch in block.children(&mut c) {
        if matches!(ch.kind(), "lexical_declaration" | "variable_declaration") {
            let mut vc = ch.walk();
            for vd in ch.named_children(&mut vc) {
                if vd.kind() != "variable_declarator" {
                    continue;
                }
                let Some(nn) = vd.child_by_field_name("name") else {
                    continue;
                };
                let lname = node_str(nn, src).trim().to_string();
                if let Some(ty) = vd.child_by_field_name("type") {
                    let ty_txt = node_str(ty, src).trim_start_matches(':').trim();
                    let base = ty_txt.split('<').next().unwrap_or(ty_txt).trim();
                    if !base.is_empty() {
                        out.insert(lname.clone(), base.to_string());
                        continue;
                    }
                }
                if let Some(val) = vd.child_by_field_name("value") {
                    if val.kind() == "new_expression" {
                        if let Some(ctor) = val.child_by_field_name("constructor") {
                            let cname = node_str(ctor, src).trim().to_string();
                            out.insert(lname.clone(), cname);
                        }
                    } else if val.kind() == "call_expression" {
                        if let Some(func) = val.child_by_field_name("function") {
                            let fn_name = node_str(func, src).trim().to_string();
                            out.insert(lname.clone(), format!("@call:{fn_name}"));
                        }
                    }
                }
            }
        }
    }
}

fn collect_calls_in_subtree(
    node: Node<'_>,
    src: &[u8],
    enclosing_key: &str,
    local_types: &BTreeMap<String, String>,
    calls: &mut Vec<CallSite>,
    dynamics: &mut Vec<DynamicSite>,
) {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            let ftxt = node_str(func, src).trim().to_string();
            let line = node.start_position().row as u32 + 1;
            if func.kind() == "import" {
                dynamics.push(DynamicSite {
                    enclosing_key: enclosing_key.to_string(),
                    raw_target: node_str(node, src).trim().to_string(),
                    line,
                });
            } else if ftxt == "require" {
                // Static require handled as import; dynamic require recorded if arg isn't string literal
                let mut is_static = false;
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut ac = args.walk();
                    let named: Vec<Node<'_>> = args.named_children(&mut ac).collect();
                    if named.len() == 1 && named[0].kind() == "string" {
                        is_static = true;
                    }
                }
                if !is_static {
                    dynamics.push(DynamicSite {
                        enclosing_key: enclosing_key.to_string(),
                        raw_target: node_str(node, src).trim().to_string(),
                        line,
                    });
                }
            } else {
                calls.push(CallSite {
                    enclosing_key: enclosing_key.to_string(),
                    callee_expr: ftxt,
                    line,
                    local_types: local_types.clone(),
                });
            }
        }
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if matches!(
            ch.kind(),
            "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "class_declaration"
                | "abstract_class_declaration"
        ) {
            continue;
        }
        collect_calls_in_subtree(ch, src, enclosing_key, local_types, calls, dynamics);
    }
}

fn infer_return_type_for_body(body: Node<'_>, src: &[u8]) -> (Option<String>, bool) {
    let mut ret_ty: Option<String> = None;
    let mut transitive = false;
    fn walk(n: Node<'_>, src: &[u8], ret_ty: &mut Option<String>, transitive: &mut bool) {
        if n.kind() == "return_statement" {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                if ch.kind() == "new_expression" {
                    if let Some(ctor) = ch.child_by_field_name("constructor") {
                        *ret_ty = Some(node_str(ctor, src).trim().to_string());
                    }
                } else if ch.kind() == "call_expression" {
                    *transitive = true;
                    if let Some(func) = ch.child_by_field_name("function") {
                        *ret_ty = Some(format!("@call:{}", node_str(func, src).trim()));
                    }
                }
            }
            return;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            if !matches!(ch.kind(), "function_declaration" | "arrow_function" | "function_expression") {
                walk(ch, src, ret_ty, transitive);
            }
        }
    }
    walk(body, src, &mut ret_ty, &mut transitive);
    (ret_ty, transitive)
}

fn parse_ts_js_file(
    rel_path: &str,
    bytes: &[u8],
    manifests: &BTreeMap<String, Vec<u8>>,
) -> ParsedTsJsFile {
    let extraction = extract_ts_js_file(rel_path, bytes);
    let content_blake3 = hex::encode(blake3::hash(bytes).as_bytes());
    let mut imports = Vec::new();
    let mut side_effect_imports = Vec::new();
    let mut reexports = Vec::new();
    let mut exported_names = BTreeMap::new();
    let mut calls = Vec::new();
    let mut dynamics = Vec::new();
    let mut heritage = Vec::new();
    let mut inferred_returns = BTreeMap::new();
    let mut has_unannotated_factory = false;
    let mut has_exported_alias = false;

    for sym in &extraction.symbols {
        if sym.is_exported && sym.container.is_none() {
            exported_names.insert(sym.name.clone(), sym.key.to_canonical_string());
        }
    }

    let dialect = TsJsDialect::from_rel_path(rel_path);
    let lang_obj = dialect.and_then(|d| d.tree_sitter_language());
    let module_ck = format!("{}::<module>#module", extraction.rel_path);

    if let Some(lang) = lang_obj {
        let mut parser = Parser::new();
        if parser.set_language(&lang).is_ok() {
            if let Some(tree) = parser.parse(bytes, None) {
                let root = tree.root_node();
                let mut module_locals = BTreeMap::new();
                collect_local_bindings_in_block(root, bytes, &mut module_locals);

                let mut rc = root.walk();
                for ch in root.children(&mut rc) {
                    let line = ch.start_position().row as u32 + 1;
                    match ch.kind() {
                        "import_statement" => {
                            let is_type_only = node_str(ch, bytes)
                                .trim_start()
                                .starts_with("import type");
                            let Some(src_node) = ch.child_by_field_name("source") else {
                                continue;
                            };
                            let spec = unquote_str(node_str(src_node, bytes));
                            let mut found_clause = false;
                            let mut ic = ch.walk();
                            for ich in ch.named_children(&mut ic) {
                                if ich.kind() == "import_clause" {
                                    found_clause = true;
                                    let mut cc = ich.walk();
                                    for cch in ich.named_children(&mut cc) {
                                        match cch.kind() {
                                            "identifier" => {
                                                imports.push(ImportBinding {
                                                    local_name: node_str(cch, bytes).trim().to_string(),
                                                    specifier: spec.clone(),
                                                    imported_name: Some("default".to_string()),
                                                    is_type_only,
                                                    is_require: false,
                                                    line,
                                                });
                                            }
                                            "namespace_import" => {
                                                let id_opt = {
                                                    let mut nc = cch.walk();
                                                    let found = cch.named_children(&mut nc).find(|n| n.kind() == "identifier");
                                                    found
                                                };
                                                if let Some(id) = id_opt {
                                                    imports.push(ImportBinding {
                                                        local_name: node_str(id, bytes).trim().to_string(),
                                                        specifier: spec.clone(),
                                                        imported_name: None,
                                                        is_type_only,
                                                        is_require: false,
                                                        line,
                                                    });
                                                }
                                            }
                                            "named_imports" => {
                                                let mut nc = cch.walk();
                                                for spec_n in cch.named_children(&mut nc) {
                                                    if spec_n.kind() != "import_specifier" {
                                                        continue;
                                                    }
                                                    let orig = spec_n
                                                        .child_by_field_name("name")
                                                        .map(|n| node_str(n, bytes).trim().to_string())
                                                        .unwrap_or_default();
                                                    let local = spec_n
                                                        .child_by_field_name("alias")
                                                        .map(|n| node_str(n, bytes).trim().to_string())
                                                        .unwrap_or_else(|| orig.clone());
                                                    let spec_type = is_type_only
                                                        || node_str(spec_n, bytes)
                                                            .trim_start()
                                                            .starts_with("type ");
                                                    if !orig.is_empty() {
                                                        imports.push(ImportBinding {
                                                            local_name: local,
                                                            specifier: spec.clone(),
                                                            imported_name: Some(orig),
                                                            is_type_only: spec_type,
                                                            is_require: false,
                                                            line,
                                                        });
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            if !found_clause {
                                side_effect_imports.push((spec, line));
                            }
                        }
                        "lexical_declaration" | "variable_declaration" => {
                            let mut vc = ch.walk();
                            for vd in ch.named_children(&mut vc) {
                                if vd.kind() != "variable_declarator" {
                                    continue;
                                }
                                if let (Some(nn), Some(val)) = (
                                    vd.child_by_field_name("name"),
                                    vd.child_by_field_name("value"),
                                ) {
                                    if val.kind() == "call_expression"
                                        && val
                                            .child_by_field_name("function")
                                            .is_some_and(|f| node_str(f, bytes).trim() == "require")
                                    {
                                        if let Some(args) = val.child_by_field_name("arguments") {
                                            let mut ac = args.walk();
                                            let named: Vec<Node<'_>> =
                                                args.named_children(&mut ac).collect();
                                            if named.len() == 1 && named[0].kind() == "string" {
                                                let spec = unquote_str(node_str(named[0], bytes));
                                                if nn.kind() == "identifier" {
                                                    imports.push(ImportBinding {
                                                        local_name: node_str(nn, bytes).trim().to_string(),
                                                        specifier: spec,
                                                        imported_name: None,
                                                        is_type_only: false,
                                                        is_require: true,
                                                        line,
                                                    });
                                                } else if nn.kind() == "object_pattern" {
                                                    let mut oc = nn.walk();
                                                    for prop in nn.named_children(&mut oc) {
                                                        let pname = node_str(prop, bytes).trim().to_string();
                                                        if !pname.is_empty() {
                                                            imports.push(ImportBinding {
                                                                local_name: pname.clone(),
                                                                specifier: spec.clone(),
                                                                imported_name: Some(pname),
                                                                is_type_only: false,
                                                                is_require: true,
                                                                line,
                                                            });
                                                        }
                                                    }
                                                }
                                            } else {
                                                dynamics.push(DynamicSite {
                                                    enclosing_key: module_ck.clone(),
                                                    raw_target: node_str(val, bytes).trim().to_string(),
                                                    line,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "export_statement" => {
                            let is_type_only = node_str(ch, bytes)
                                .trim_start()
                                .starts_with("export type");
                            if let Some(src_node) = ch.child_by_field_name("source") {
                                let spec = unquote_str(node_str(src_node, bytes));
                                let raw = node_str(ch, bytes);
                                let is_wildcard = raw.contains("export *") || raw.contains("export type *");
                                let mut items = Vec::new();
                                let mut ec = ch.walk();
                                for ech in ch.named_children(&mut ec) {
                                    if ech.kind() == "export_clause" {
                                        let mut cc = ech.walk();
                                        for sp in ech.named_children(&mut cc) {
                                            if sp.kind() == "export_specifier" {
                                                let orig = sp
                                                    .child_by_field_name("name")
                                                    .map(|n| node_str(n, bytes).trim().to_string())
                                                    .unwrap_or_default();
                                                let exp = sp
                                                    .child_by_field_name("alias")
                                                    .map(|n| node_str(n, bytes).trim().to_string())
                                                    .unwrap_or_else(|| orig.clone());
                                                if !orig.is_empty() {
                                                    items.push((orig, exp));
                                                }
                                            }
                                        }
                                    }
                                }
                                if !items.is_empty() {
                                    has_exported_alias = true;
                                }
                                reexports.push(ReExportDecl {
                                    specifier: spec,
                                    items,
                                    is_wildcard,
                                    is_type_only,
                                    line,
                                });
                            } else {
                                // Check `export { foo as bar }`
                                let mut ec = ch.walk();
                                for ech in ch.named_children(&mut ec) {
                                    if ech.kind() == "export_clause" {
                                        has_exported_alias = true;
                                        let mut cc = ech.walk();
                                        for sp in ech.named_children(&mut cc) {
                                            if sp.kind() == "export_specifier" {
                                                let orig = sp
                                                    .child_by_field_name("name")
                                                    .map(|n| node_str(n, bytes).trim().to_string())
                                                    .unwrap_or_default();
                                                let exp = sp
                                                    .child_by_field_name("alias")
                                                    .map(|n| node_str(n, bytes).trim().to_string())
                                                    .unwrap_or_else(|| orig.clone());
                                                if let Some(sym) = extraction
                                                    .symbols
                                                    .iter()
                                                    .find(|s| s.container.is_none() && s.name == orig)
                                                {
                                                    exported_names
                                                        .insert(exp, sym.key.to_canonical_string());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }

                    // Extract heritage + calls from functions/classes
                    let inner = if ch.kind() == "export_statement" {
                        let mut ec = ch.walk();
                        let found = ch.named_children(&mut ec).find(|n| {
                            matches!(
                                n.kind(),
                                "class_declaration"
                                    | "abstract_class_declaration"
                                    | "interface_declaration"
                                    | "function_declaration"
                                    | "generator_function_declaration"
                                    | "lexical_declaration"
                            )
                        });
                        found
                    } else {
                        Some(ch)
                    };

                    if let Some(decl) = inner {
                        match decl.kind() {
                            "function_declaration" | "generator_function_declaration" => {
                                let fname = decl
                                    .child_by_field_name("name")
                                    .map(|n| node_str(n, bytes).trim().to_string())
                                    .unwrap_or_else(|| "<default>".to_string());
                                if let Some(sym) = extraction
                                    .symbols
                                    .iter()
                                    .find(|s| s.container.is_none() && s.name == fname)
                                {
                                    let ck = sym.key.to_canonical_string();
                                    let mut fn_locals = module_locals.clone();
                                    if let Some(params) = decl.child_by_field_name("parameters") {
                                        let mut pc = params.walk();
                                        for p in params.named_children(&mut pc) {
                                            if let (Some(pn), Some(pt)) = (
                                                p.child_by_field_name("pattern")
                                                    .or_else(|| p.child_by_field_name("name")),
                                                p.child_by_field_name("type"),
                                            ) {
                                                let ty = node_str(pt, bytes)
                                                    .trim_start_matches(':')
                                                    .trim();
                                                let base = ty.split('<').next().unwrap_or(ty).trim();
                                                fn_locals.insert(
                                                    node_str(pn, bytes).trim().to_string(),
                                                    base.to_string(),
                                                );
                                            }
                                        }
                                    }
                                    if let Some(body) = decl.child_by_field_name("body") {
                                        collect_local_bindings_in_block(body, bytes, &mut fn_locals);
                                        collect_calls_in_subtree(
                                            body,
                                            bytes,
                                            &ck,
                                            &fn_locals,
                                            &mut calls,
                                            &mut dynamics,
                                        );
                                        if decl.child_by_field_name("return_type").is_none() {
                                            let (ret, trans) = infer_return_type_for_body(body, bytes);
                                            if let Some(rt) = ret {
                                                inferred_returns.insert(fname.clone(), rt);
                                                has_unannotated_factory |= trans || sym.is_exported;
                                            }
                                        }
                                    }
                                }
                            }
                            "class_declaration" | "abstract_class_declaration" => {
                                let cname = decl
                                    .child_by_field_name("name")
                                    .map(|n| node_str(n, bytes).trim().to_string())
                                    .unwrap_or_else(|| "<default>".to_string());
                                if let Some(csym) = extraction
                                    .symbols
                                    .iter()
                                    .find(|s| s.container.is_none() && s.name == cname)
                                {
                                    let ckey = csym.key.to_canonical_string();
                                    let mut hc = decl.walk();
                                    for hch in decl.named_children(&mut hc) {
                                        if hch.kind() == "class_heritage" {
                                            let mut h2 = hch.walk();
                                            for clause in hch.named_children(&mut h2) {
                                                if clause.kind() == "extends_clause" {
                                                    let mut xc = clause.walk();
                                                    for xch in clause.named_children(&mut xc) {
                                                        if matches!(xch.kind(), "identifier" | "type_identifier") {
                                                            heritage.push(HeritageSite {
                                                                sub_key: ckey.clone(),
                                                                target_name: node_str(xch, bytes).trim().to_string(),
                                                                is_implements: false,
                                                                is_interface_extends: false,
                                                                line: xch.start_position().row as u32 + 1,
                                                            });
                                                        }
                                                    }
                                                } else if clause.kind() == "implements_clause" {
                                                    let mut xc = clause.walk();
                                                    for xch in clause.named_children(&mut xc) {
                                                        if matches!(xch.kind(), "identifier" | "type_identifier") {
                                                            heritage.push(HeritageSite {
                                                                sub_key: ckey.clone(),
                                                                target_name: node_str(xch, bytes).trim().to_string(),
                                                                is_implements: true,
                                                                is_interface_extends: false,
                                                                line: xch.start_position().row as u32 + 1,
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if let Some(body) = decl.child_by_field_name("body") {
                                        let mut bc = body.walk();
                                        for m in body.named_children(&mut bc) {
                                            if m.kind() == "method_definition" {
                                                if let Some(mn) = m.child_by_field_name("name") {
                                                    let mname = node_str(mn, bytes).trim();
                                                    if let Some(msym) = extraction.symbols.iter().find(|s| {
                                                        s.container.as_deref() == Some(cname.as_str())
                                                            && s.name == mname
                                                    }) {
                                                        let mut mlocals = module_locals.clone();
                                                        mlocals.insert("this".to_string(), cname.clone());
                                                        if let Some(mbody) = m.child_by_field_name("body") {
                                                            collect_local_bindings_in_block(mbody, bytes, &mut mlocals);
                                                            collect_calls_in_subtree(
                                                                mbody,
                                                                bytes,
                                                                &msym.key.to_canonical_string(),
                                                                &mlocals,
                                                                &mut calls,
                                                                &mut dynamics,
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            "interface_declaration" => {
                                if let Some(iname) = decl.child_by_field_name("name").map(|n| node_str(n, bytes).trim().to_string()) {
                                    if let Some(isym) = extraction.symbols.iter().find(|s| s.container.is_none() && s.name == iname) {
                                        let mut ic = decl.walk();
                                        for ich in decl.named_children(&mut ic) {
                                            if ich.kind() == "extends_type_clause" {
                                                let mut xc = ich.walk();
                                                for xch in ich.named_children(&mut xc) {
                                                    if matches!(xch.kind(), "identifier" | "type_identifier") {
                                                        heritage.push(HeritageSite {
                                                            sub_key: isym.key.to_canonical_string(),
                                                            target_name: node_str(xch, bytes).trim().to_string(),
                                                            is_implements: false,
                                                            is_interface_extends: true,
                                                            line: xch.start_position().row as u32 + 1,
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }

                    // Top-level calls (outside declarations, e.g. service.test.ts)
                    if !matches!(
                        ch.kind(),
                        "import_statement"
                            | "export_statement"
                            | "function_declaration"
                            | "generator_function_declaration"
                            | "class_declaration"
                            | "abstract_class_declaration"
                            | "interface_declaration"
                    ) {
                        collect_calls_in_subtree(
                            ch,
                            bytes,
                            &module_ck,
                            &module_locals,
                            &mut calls,
                            &mut dynamics,
                        );
                    }
                }
            }
        }
    }

    let mut body_h = Hasher::new();
    body_h.update(bytes);
    let body_fp = hex::encode(&body_h.finalize().as_bytes()[..16]);

    let mut res_h = Hasher::new();
    res_h.update(extraction.rel_path.as_bytes());
    res_h.update(&extraction.parse_error_count.to_le_bytes());
    for (ename, eck) in &exported_names {
        res_h.update(ename.as_bytes());
        res_h.update(eck.as_bytes());
    }
    for (fn_name, ret) in &inferred_returns {
        res_h.update(fn_name.as_bytes());
        res_h.update(ret.as_bytes());
    }
    for imp in &imports {
        res_h.update(imp.specifier.as_bytes());
        res_h.update(imp.local_name.as_bytes());
    }
    for re in &reexports {
        res_h.update(re.specifier.as_bytes());
        res_h.update(&[re.is_wildcard as u8]);
    }
    for (mp, mbytes) in manifests {
        res_h.update(mp.as_bytes());
        res_h.update(blake3::hash(mbytes).as_bytes());
    }
    let resolution_fp = hex::encode(&res_h.finalize().as_bytes()[..16]);

    ParsedTsJsFile {
        extraction,
        imports,
        side_effect_imports,
        reexports,
        exported_names,
        calls,
        dynamics,
        heritage,
        inferred_returns,
        has_unannotated_factory,
        has_exported_alias,
        content_blake3,
        body_fp,
        resolution_fp,
    }
}

#[derive(Debug, Clone)]
pub struct TsJsGraphBuilder {
    graph: GraphIr,
    sources: BTreeMap<String, Vec<u8>>,
    manifests: BTreeMap<String, Vec<u8>>,
}

impl TsJsGraphBuilder {
    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn build_full_from_map(
        sources: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests(sources, &BTreeMap::new())
    }

    pub fn build_full_from_map_with_manifests(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        let mut norm_sources = BTreeMap::new();
        for (p, b) in sources {
            let np = normalize_ts_js_rel_path(p);
            if TsJsDialect::from_rel_path(&np)
                .and_then(|d| d.tree_sitter_language())
                .is_some()
            {
                norm_sources.insert(np, b.clone());
            }
        }
        let mut norm_manifests = BTreeMap::new();
        for (p, b) in manifests {
            norm_manifests.insert(normalize_ts_js_rel_path(p), b.clone());
        }

        let graph = build_ts_js_graph(&norm_sources, &norm_manifests)?;
        Ok(Self {
            graph,
            sources: norm_sources,
            manifests: norm_manifests,
        })
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        let mut next_sources = self.sources.clone();
        let mut next_manifests = self.manifests.clone();
        let mut report = IncrementalUpdateReport::default();

        let manifest_changed = !updated_manifests.is_empty() || !removed_manifests.is_empty();
        for p in removed_manifests {
            next_manifests.remove(&normalize_ts_js_rel_path(p));
        }
        for (p, b) in updated_manifests {
            next_manifests.insert(normalize_ts_js_rel_path(p), b.clone());
        }

        let mut added_or_removed = !removed_sources.is_empty();
        for p in removed_sources {
            let np = normalize_ts_js_rel_path(p);
            if next_sources.remove(&np).is_some() {
                report.removed_files.insert(np.clone());
                report.invalidations.push(FileInvalidationRecord {
                    file: np,
                    reasons: [InvalidationReason::FileDeleted].into_iter().collect(),
                });
            }
        }

        let mut changed_files = BTreeSet::new();
        for (p, b) in updated_sources {
            let np = normalize_ts_js_rel_path(p);
            if TsJsDialect::from_rel_path(&np)
                .and_then(|d| d.tree_sitter_language())
                .is_none()
            {
                continue;
            }
            if !next_sources.contains_key(&np) {
                added_or_removed = true;
                changed_files.insert(np.clone());
                report.reparsed_files.insert(np.clone());
                report.invalidations.push(FileInvalidationRecord {
                    file: np.clone(),
                    reasons: [InvalidationReason::FileAdded].into_iter().collect(),
                });
            } else if next_sources.get(&np) != Some(b) {
                changed_files.insert(np.clone());
                report.reparsed_files.insert(np.clone());
                report.invalidations.push(FileInvalidationRecord {
                    file: np.clone(),
                    reasons: [InvalidationReason::FileContentChanged].into_iter().collect(),
                });
            }
            next_sources.insert(np, b.clone());
        }

        if !manifest_changed && !added_or_removed && changed_files.is_empty() {
            for f in self.graph.files.keys() {
                report.unchanged_reused_files.insert(f.clone());
            }
            return Ok(report);
        }

        // Check R2 strict local-only gate
        let mut can_local_only = !manifest_changed && !added_or_removed;
        if can_local_only {
            for f in &changed_files {
                let Some(old_sum) = self.graph.files.get(f) else {
                    can_local_only = false;
                    break;
                };
                if old_sum.resolution_completeness != IrResolutionCompleteness::Complete
                    || old_sum.parse_error_count > 0
                {
                    can_local_only = false;
                    break;
                }
                let parsed = parse_ts_js_file(f, &next_sources[f], &next_manifests);
                let new_complete = !parsed.has_unannotated_factory
                    && !parsed.has_exported_alias
                    && !parsed.reexports.iter().any(|r| r.is_wildcard)
                    && parsed.extraction.parse_error_count == 0;
                if !new_complete || parsed.resolution_fp != old_sum.resolution_fp {
                    can_local_only = false;
                    break;
                }
            }
        }

        if can_local_only {
            for f in self.graph.files.keys() {
                if !changed_files.contains(f) {
                    report.unchanged_reused_files.insert(f.clone());
                } else {
                    report.reresolved_files.insert(f.clone());
                }
            }
        } else {
            report.conservative_fallback_triggered = true;
            for f in next_sources.keys() {
                report.reresolved_files.insert(f.clone());
            }
        }

        let staged_graph = build_ts_js_graph(&next_sources, &next_manifests)?;
        self.graph = staged_graph;
        self.sources = next_sources;
        self.manifests = next_manifests;
        Ok(report)
    }
}

enum ExportLookup {
    Found(String),
    Ambiguous(Vec<String>),
    UnknownWildcard,
    NotFound,
}

fn resolve_export_symbol(
    file: &str,
    sym_name: &str,
    parsed_by_file: &BTreeMap<String, ParsedTsJsFile>,
    configs: &BTreeMap<String, TsJsConfig>,
    source_set: &BTreeSet<String>,
    depth: usize,
    visiting: &mut BTreeSet<(String, String)>,
) -> ExportLookup {
    if depth > MAX_EXPORT_DEPTH || !visiting.insert((file.to_string(), sym_name.to_string())) {
        return ExportLookup::NotFound;
    }
    let Some(pf) = parsed_by_file.get(file) else {
        return ExportLookup::NotFound;
    };
    if let Some(ck) = pf.exported_names.get(sym_name) {
        return ExportLookup::Found(ck.clone());
    }
    for re in &pf.reexports {
        if !re.is_wildcard {
            for (orig, exp) in &re.items {
                if exp == sym_name {
                    if let SpecResolveResult::Resolved(target_file) =
                        resolve_module_specifier(file, &re.specifier, false, source_set, &configs[file])
                    {
                        return resolve_export_symbol(
                            &target_file,
                            orig,
                            parsed_by_file,
                            configs,
                            source_set,
                            depth + 1,
                            visiting,
                        );
                    }
                }
            }
        }
    }
    let mut found_targets = Vec::new();
    let mut saw_unknown_wildcard = false;
    for re in &pf.reexports {
        if re.is_wildcard {
            match resolve_module_specifier(file, &re.specifier, false, source_set, &configs[file]) {
                SpecResolveResult::Resolved(target_file) => {
                    match resolve_export_symbol(
                        &target_file,
                        sym_name,
                        parsed_by_file,
                        configs,
                        source_set,
                        depth + 1,
                        visiting,
                    ) {
                        ExportLookup::Found(ck) => {
                            if !found_targets.contains(&ck) {
                                found_targets.push(ck);
                            }
                        }
                        ExportLookup::Ambiguous(cands) => return ExportLookup::Ambiguous(cands),
                        ExportLookup::UnknownWildcard => saw_unknown_wildcard = true,
                        ExportLookup::NotFound => {}
                    }
                }
                SpecResolveResult::Unresolved(_) => {
                    saw_unknown_wildcard = true;
                }
            }
        }
    }
    if found_targets.len() == 1 {
        ExportLookup::Found(found_targets.into_iter().next().unwrap())
    } else if found_targets.len() > 1 {
        ExportLookup::Ambiguous(found_targets)
    } else if saw_unknown_wildcard {
        ExportLookup::UnknownWildcard
    } else {
        ExportLookup::NotFound
    }
}

fn build_ts_js_graph(
    sources: &BTreeMap<String, Vec<u8>>,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> Result<GraphIr, IrInvariantError> {
    let source_set: BTreeSet<String> = sources.keys().cloned().collect();
    let mut parsed_by_file = BTreeMap::new();
    let mut configs = BTreeMap::new();
    for (rel, bytes) in sources {
        parsed_by_file.insert(rel.clone(), parse_ts_js_file(rel, bytes, manifests));
        configs.insert(rel.clone(), build_config_for_file(rel, manifests));
    }

    let mut ir = GraphIr::default();

    // 1. Insert module & symbol nodes
    for (rel, pf) in &parsed_by_file {
        let mod_ck = format!("{rel}::<module>#module");
        ir.nodes.insert(
            mod_ck.clone(),
            IrNode {
                canonical_key: mod_ck,
                file_path: rel.clone(),
                module_name: pf.extraction.module_name.clone(),
                container: None,
                name: "<module>".to_string(),
                qualified_name: pf.extraction.module_name.clone(),
                kind: "module".to_string(),
                start_line: 1,
                end_line: 1,
                identity_kind: NodeIdentityKind::Module,
                identity_stability: crate::ir::IrIdentityStability::DurableCanonical,
                has_parse_error: pf.extraction.parse_status == TsJsParseStatus::Failed,
                ast_v2_fp: None,
                resolution_fp: pf.resolution_fp.clone(),
                docstring: None,
            },
        );
        for sym in &pf.extraction.symbols {
            let ck = sym.key.to_canonical_string();
            ir.nodes.insert(
                ck.clone(),
                IrNode {
                    canonical_key: ck,
                    file_path: rel.clone(),
                    module_name: pf.extraction.module_name.clone(),
                    container: sym.container.clone(),
                    name: sym.name.clone(),
                    qualified_name: sym.qualified_name.clone(),
                    kind: sym.kind.clone(),
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                    identity_kind: NodeIdentityKind::Symbol,
                    identity_stability: sym.identity_stability,
                    has_parse_error: sym.has_parse_error,
                    ast_v2_fp: sym.fingerprint.as_ref().map(|f| f.as_storage_string()),
                    resolution_fp: pf.resolution_fp.clone(),
                    docstring: sym.docstring.clone(),
                },
            );
        }
    }

    // 2. Resolve imports, reexports, heritage, calls
    let mut unresolved_counts: BTreeMap<String, u32> = BTreeMap::new();
    for (rel, pf) in &parsed_by_file {
        let cfg = &configs[rel];
        let mod_ck = format!("{rel}::<module>#module");
        let mut imported_symbols: BTreeMap<String, String> = BTreeMap::new();
        let mut imported_namespaces: BTreeMap<String, String> = BTreeMap::new();
        let mut fdeps = BTreeSet::new();

        for (spec, line) in &pf.side_effect_imports {
            match resolve_module_specifier(rel, spec, false, &source_set, cfg) {
                SpecResolveResult::Resolved(target_file) => {
                    fdeps.insert(target_file.clone());
                    ir.edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        format!("{target_file}::<module>#module"),
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::EsSideEffectImport,
                        rel.clone(),
                        *line,
                        vec![spec.clone()],
                    ));
                }
                SpecResolveResult::Unresolved(reason) => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: *line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: spec.clone(),
                        reason,
                    });
                    ir.dependencies
                        .unresolved_module_waiters
                        .entry(format!("tsjs:{spec}"))
                        .or_default()
                        .insert(rel.clone());
                }
            }
        }

        for imp in &pf.imports {
            match resolve_module_specifier(rel, &imp.specifier, imp.is_require, &source_set, cfg) {
                SpecResolveResult::Resolved(target_file) => {
                    fdeps.insert(target_file.clone());
                    let target_mod_ck = format!("{target_file}::<module>#module");
                    let (rel_kind, prov_kind) = if imp.is_type_only {
                        (RelationKind::References, EdgeProvenanceKind::TypeOnlyImport)
                    } else if imp.is_require {
                        (RelationKind::ImportsFrom, EdgeProvenanceKind::CommonJsStaticRequire)
                    } else if imp.imported_name.as_deref() == Some("default") {
                        (RelationKind::ImportsFrom, EdgeProvenanceKind::EsDefaultImport)
                    } else if imp.imported_name.is_none() {
                        (RelationKind::ImportsFrom, EdgeProvenanceKind::EsNamespaceImport)
                    } else {
                        (RelationKind::ImportsFrom, EdgeProvenanceKind::EsNamedImport)
                    };

                    if let Some(ref iname) = imp.imported_name {
                        let mut visiting = BTreeSet::new();
                        match resolve_export_symbol(
                            &target_file,
                            iname,
                            &parsed_by_file,
                            &configs,
                            &source_set,
                            0,
                            &mut visiting,
                        ) {
                            ExportLookup::Found(target_ck) => {
                                imported_symbols.insert(imp.local_name.clone(), target_ck.clone());
                                ir.edges.insert(IrEdge::new(
                                    mod_ck.clone(),
                                    target_ck,
                                    rel_kind,
                                    prov_kind,
                                    rel.clone(),
                                    imp.line,
                                    vec![imp.specifier.clone()],
                                ));
                            }
                            ExportLookup::Ambiguous(candidates) => {
                                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                                ir.unresolved_references.insert(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(mod_ck.clone()),
                                    line: imp.line,
                                    kind: UnresolvedRefKind::Import,
                                    raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                                });
                            }
                            ExportLookup::UnknownWildcard => {
                                *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                                ir.unresolved_references.insert(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(mod_ck.clone()),
                                    line: imp.line,
                                    kind: UnresolvedRefKind::Import,
                                    raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                    reason: UnresolvedRefReason::WildcardSourceUnavailable,
                                });
                            }
                            ExportLookup::NotFound => {
                                ir.edges.insert(IrEdge::new(
                                    mod_ck.clone(),
                                    target_mod_ck,
                                    rel_kind,
                                    prov_kind,
                                    rel.clone(),
                                    imp.line,
                                    vec![imp.specifier.clone()],
                                ));
                            }
                        }
                    } else {
                        imported_namespaces.insert(imp.local_name.clone(), target_file.clone());
                        ir.edges.insert(IrEdge::new(
                            mod_ck.clone(),
                            target_mod_ck,
                            rel_kind,
                            prov_kind,
                            rel.clone(),
                            imp.line,
                            vec![imp.specifier.clone()],
                        ));
                    }
                }
                SpecResolveResult::Unresolved(reason) => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: imp.specifier.clone(),
                        reason,
                    });
                    ir.dependencies
                        .unresolved_module_waiters
                        .entry(format!("tsjs:{}", imp.specifier))
                        .or_default()
                        .insert(rel.clone());
                }
            }
        }

        for re in &pf.reexports {
            match resolve_module_specifier(rel, &re.specifier, false, &source_set, cfg) {
                SpecResolveResult::Resolved(target_file) => {
                    fdeps.insert(target_file.clone());
                    ir.edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        format!("{target_file}::<module>#module"),
                        if re.is_type_only {
                            RelationKind::References
                        } else {
                            RelationKind::ImportsFrom
                        },
                        if re.is_type_only {
                            EdgeProvenanceKind::TypeOnlyImport
                        } else if re.is_wildcard {
                            EdgeProvenanceKind::TsJsWildcardImport
                        } else {
                            EdgeProvenanceKind::TsJsReExportChain
                        },
                        rel.clone(),
                        re.line,
                        vec![re.specifier.clone()],
                    ));
                }
                SpecResolveResult::Unresolved(reason) => {
                    *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
                    ir.unresolved_references.insert(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: Some(mod_ck.clone()),
                        line: re.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: re.specifier.clone(),
                        reason,
                    });
                    ir.dependencies
                        .unresolved_module_waiters
                        .entry(format!("tsjs:{}", re.specifier))
                        .or_default()
                        .insert(rel.clone());
                }
            }
        }

        for her in &pf.heritage {
            let local_target = pf
                .extraction
                .symbols
                .iter()
                .find(|s| s.container.is_none() && s.name == her.target_name)
                .map(|s| s.key.to_canonical_string())
                .or_else(|| imported_symbols.get(&her.target_name).cloned());
            if let Some(tkey) = local_target {
                let prov = if her.is_implements {
                    EdgeProvenanceKind::ImplementsInterface
                } else if her.is_interface_extends {
                    EdgeProvenanceKind::InterfaceExtends
                } else {
                    EdgeProvenanceKind::ExplicitClassBase
                };
                ir.edges.insert(IrEdge::new(
                    her.sub_key.clone(),
                    tkey,
                    RelationKind::Inherits,
                    prov,
                    rel.clone(),
                    her.line,
                    vec![her.target_name.clone()],
                ));
            }
        }

        for dyn_site in &pf.dynamics {
            *unresolved_counts.entry(rel.clone()).or_insert(0) += 1;
            ir.unresolved_references.insert(UnresolvedReference {
                file: rel.clone(),
                enclosing_symbol: Some(dyn_site.enclosing_key.clone()),
                line: dyn_site.line,
                kind: UnresolvedRefKind::Import,
                raw_target: dyn_site.raw_target.clone(),
                reason: UnresolvedRefReason::DynamicImportOrRequire,
            });
        }

        for call in &pf.calls {
            if let Some((recv, meth)) = call.callee_expr.rsplit_once('.') {
                if let Some(ns_file) = imported_namespaces.get(recv) {
                    let mut visiting = BTreeSet::new();
                    if let ExportLookup::Found(tkey) = resolve_export_symbol(
                        ns_file,
                        meth,
                        &parsed_by_file,
                        &configs,
                        &source_set,
                        0,
                        &mut visiting,
                    ) {
                        ir.edges.insert(IrEdge::new(
                            call.enclosing_key.clone(),
                            tkey,
                            RelationKind::Calls,
                            EdgeProvenanceKind::ModuleQualifiedCall,
                            rel.clone(),
                            call.line,
                            vec![call.callee_expr.clone()],
                        ));
                        continue;
                    }
                }
                if let Some(ty_hint) = call.local_types.get(recv) {
                    let resolved_ty = if let Some(fn_call) = ty_hint.strip_prefix("@call:") {
                        // Resolve factory return type across local/imported functions
                        let mut found_ret = None;
                        if let Some(rt) = pf.inferred_returns.get(fn_call) {
                            found_ret = Some((rel.clone(), rt.clone()));
                        } else if let Some(imp_ck) = imported_symbols.get(fn_call) {
                            if let Some((imp_file, _)) = imp_ck.split_once("::") {
                                if let Some(ipf) = parsed_by_file.get(imp_file) {
                                    if let Some(rt) = ipf.inferred_returns.get(fn_call) {
                                        found_ret = Some((imp_file.to_string(), rt.clone()));
                                    }
                                }
                            }
                        }
                        found_ret
                    } else {
                        Some((rel.clone(), ty_hint.clone()))
                    };
                    if let Some((hint_file, mut ty_name)) = resolved_ty {
                        // Follow 1-hop @call: chain if factory delegates to inner factory
                        let mut class_file = hint_file.clone();
                        if let Some(inner_fn) = ty_name.strip_prefix("@call:") {
                            if let Some(ipf) = parsed_by_file.get(&hint_file) {
                                if let Some(rt2) = ipf.inferred_returns.get(inner_fn) {
                                    ty_name = rt2.clone();
                                } else if let Some(imp) = ipf.imports.iter().find(|i| i.local_name == inner_fn) {
                                    if let SpecResolveResult::Resolved(tf) = resolve_module_specifier(
                                        &hint_file,
                                        &imp.specifier,
                                        imp.is_require,
                                        &source_set,
                                        &configs[&hint_file],
                                    ) {
                                        if let Some(tpf) = parsed_by_file.get(&tf) {
                                            if let Some(rt2) = tpf.inferred_returns.get(inner_fn) {
                                                ty_name = rt2.clone();
                                                class_file = tf;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // Find class in class_file or imported_symbols
                        let target_class_ck = parsed_by_file
                            .get(&class_file)
                            .and_then(|cpf| {
                                cpf.extraction
                                    .symbols
                                    .iter()
                                    .find(|s| s.container.is_none() && s.name == ty_name)
                                    .map(|s| s.key.to_canonical_string())
                            })
                            .or_else(|| imported_symbols.get(&ty_name).cloned());
                        if let Some(cck) = target_class_ck {
                            if let Some((cfile, _)) = cck.split_once("::") {
                                if let Some(cpf) = parsed_by_file.get(cfile) {
                                    if let Some(msym) = cpf.extraction.symbols.iter().find(|s| {
                                        s.container.as_deref() == Some(ty_name.as_str())
                                            && s.name == meth
                                            && s.kind != "overload_decl"
                                    }) {
                                        let prov = if recv == "this" {
                                            EdgeProvenanceKind::SelfDirectMethodCall
                                        } else if ty_hint.starts_with("@call:") {
                                            EdgeProvenanceKind::InferredReturnCalleeMethodDispatch
                                        } else {
                                            EdgeProvenanceKind::ConstructorBindingMethodDispatch
                                        };
                                        ir.edges.insert(IrEdge::new(
                                            call.enclosing_key.clone(),
                                            msym.key.to_canonical_string(),
                                            RelationKind::Calls,
                                            prov,
                                            rel.clone(),
                                            call.line,
                                            vec![call.callee_expr.clone()],
                                        ));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                // Direct call
                if let Some(lsym) = pf
                    .extraction
                    .symbols
                    .iter()
                    .find(|s| s.container.is_none() && s.name == call.callee_expr && s.kind != "overload_decl")
                {
                    ir.edges.insert(IrEdge::new(
                        call.enclosing_key.clone(),
                        lsym.key.to_canonical_string(),
                        RelationKind::Calls,
                        EdgeProvenanceKind::LexicalDirectCall,
                        rel.clone(),
                        call.line,
                        vec![call.callee_expr.clone()],
                    ));
                } else if let Some(tck) = imported_symbols.get(&call.callee_expr) {
                    ir.edges.insert(IrEdge::new(
                        call.enclosing_key.clone(),
                        tck.clone(),
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        rel.clone(),
                        call.line,
                        vec![call.callee_expr.clone()],
                    ));
                }
            }
        }

        ir.dependencies.forward_deps.insert(rel.clone(), fdeps);
    }

    for (rel, pf) in &parsed_by_file {
        let mut cap = pf.extraction.capability.clone();
        let unres = unresolved_counts.get(rel).copied().unwrap_or(0);
        cap.unresolved_references = unres;
        let has_wildcard = pf.reexports.iter().any(|r| r.is_wildcard);
        let completeness = if pf.extraction.parse_error_count > 0
            || has_wildcard
            || pf.has_unannotated_factory
            || pf.has_exported_alias
            || configs[rel].unsupported_error.is_some()
        {
            IrResolutionCompleteness::ConservativeApproximate
        } else {
            IrResolutionCompleteness::Complete
        };
        ir.files.insert(
            rel.clone(),
            FileIrSummary {
                rel_path: rel.clone(),
                module_name: pf.extraction.module_name.clone(),
                content_blake3: pf.content_blake3.clone(),
                body_fp: pf.body_fp.clone(),
                resolution_fp: pf.resolution_fp.clone(),
                resolution_completeness: completeness,
                has_wildcard_import: has_wildcard,
                parse_error_count: pf.extraction.parse_error_count,
                capability: cap,
            },
        );
    }

    ir.dependencies.rebuild_from_forward();
    ir.validate_invariants()?;
    Ok(ir)
}
