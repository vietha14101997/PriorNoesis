use crate::ir::{
    framed_blake3_128_pair, hash_frame, union_dependency_index, verify_p1_ir_01_postcondition,
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrInvariantError, IrNode, IrResolutionCompleteness,
    NodeIdentityKind, ProbeOutcome, ProbedTarget, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::ts_js::{
    normalize_ts_js_rel_path, TsJsDialect, TsJsFileExtraction, TsJsParseStatus,
};
use crate::workspace_ir::is_ts_js_manifest;
use crate::{Confidence, IrIdentityStability, RelationKind};
use blake3::Hasher;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Tree};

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
                    if obj.contains_key("extends") {
                        cfg.unsupported_error =
                            Some(format!("unsupported tsconfig extends in {tp}"));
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

fn record_probe(
    probes: &mut BTreeSet<ProbedTarget>,
    specifier: &str,
    path: &str,
    outcome: ProbeOutcome,
) {
    probes.insert(ProbedTarget {
        specifier: specifier.to_string(),
        probed_rel_path: path.to_string(),
        outcome,
    });
}

fn probe_bundler_stem(
    specifier: &str,
    stem: &str,
    source_set: &BTreeSet<String>,
    probes: &mut BTreeSet<ProbedTarget>,
) -> SpecResolveResult {
    const TS_EXTS: &[&str] = &[".ts", ".tsx", ".d.ts", ".mts", ".cts"];
    const JS_EXTS: &[&str] = &[".js", ".jsx", ".mjs", ".cjs"];

    if source_set.contains(stem) {
        record_probe(probes, specifier, stem, ProbeOutcome::Positive);
        return SpecResolveResult::Resolved(stem.to_string());
    }
    record_probe(probes, specifier, stem, ProbeOutcome::Negative);

    let ts_cands: Vec<String> = TS_EXTS.iter().map(|ext| format!("{stem}{ext}")).collect();
    let js_cands: Vec<String> = JS_EXTS.iter().map(|ext| format!("{stem}{ext}")).collect();
    let ts_hits: Vec<String> = ts_cands
        .iter()
        .filter(|c| source_set.contains(*c))
        .cloned()
        .collect();
    let js_hits: Vec<String> = js_cands
        .iter()
        .filter(|c| source_set.contains(*c))
        .cloned()
        .collect();

    for c in ts_cands.iter().chain(js_cands.iter()) {
        if !source_set.contains(c) {
            record_probe(probes, specifier, c, ProbeOutcome::Negative);
        }
    }

    if !ts_hits.is_empty() && !js_hits.is_empty() {
        let mut cands = ts_hits;
        cands.extend(js_hits);
        cands.sort();
        for c in &cands {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: cands,
        });
    }
    if ts_hits.len() == 1 {
        record_probe(probes, specifier, &ts_hits[0], ProbeOutcome::Positive);
        return SpecResolveResult::Resolved(ts_hits.into_iter().next().unwrap());
    }
    if ts_hits.len() > 1 {
        for c in &ts_hits {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: ts_hits,
        });
    }
    if js_hits.len() == 1 {
        record_probe(probes, specifier, &js_hits[0], ProbeOutcome::Positive);
        return SpecResolveResult::Resolved(js_hits.into_iter().next().unwrap());
    }
    if js_hits.len() > 1 {
        for c in &js_hits {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: js_hits,
        });
    }

    // Barrel /index.*
    let idx_ts_cands: Vec<String> = TS_EXTS
        .iter()
        .map(|ext| format!("{stem}/index{ext}"))
        .collect();
    let idx_js_cands: Vec<String> = JS_EXTS
        .iter()
        .map(|ext| format!("{stem}/index{ext}"))
        .collect();
    let idx_ts: Vec<String> = idx_ts_cands
        .iter()
        .filter(|c| source_set.contains(*c))
        .cloned()
        .collect();
    let idx_js: Vec<String> = idx_js_cands
        .iter()
        .filter(|c| source_set.contains(*c))
        .cloned()
        .collect();

    for c in idx_ts_cands.iter().chain(idx_js_cands.iter()) {
        if !source_set.contains(c) {
            record_probe(probes, specifier, c, ProbeOutcome::Negative);
        }
    }

    if !idx_ts.is_empty() && !idx_js.is_empty() {
        let mut cands = idx_ts;
        cands.extend(idx_js);
        cands.sort();
        for c in &cands {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: cands,
        });
    }
    if idx_ts.len() == 1 {
        record_probe(probes, specifier, &idx_ts[0], ProbeOutcome::Positive);
        return SpecResolveResult::Resolved(idx_ts.into_iter().next().unwrap());
    }
    if idx_ts.len() > 1 {
        for c in &idx_ts {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
        return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
            candidates: idx_ts,
        });
    }
    if idx_js.len() == 1 {
        record_probe(probes, specifier, &idx_js[0], ProbeOutcome::Positive);
        return SpecResolveResult::Resolved(idx_js.into_iter().next().unwrap());
    }
    if idx_js.len() > 1 {
        for c in &idx_js {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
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
    probes: &mut BTreeSet<ProbedTarget>,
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
                record_probe(probes, specifier, &joined, ProbeOutcome::Positive);
                return SpecResolveResult::Resolved(joined);
            }
            record_probe(probes, specifier, &joined, ProbeOutcome::Negative);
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
                        record_probe(probes, specifier, &cand, ProbeOutcome::Positive);
                        return SpecResolveResult::Resolved(cand);
                    }
                    record_probe(probes, specifier, &cand, ProbeOutcome::Negative);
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
                record_probe(
                    probes,
                    specifier,
                    &joined,
                    if js_exists {
                        ProbeOutcome::Positive
                    } else {
                        ProbeOutcome::Negative
                    },
                );
                return if js_exists {
                    SpecResolveResult::Resolved(joined)
                } else {
                    SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule)
                };
            }
            let ts_cands: Vec<String> = ts_exts.iter().map(|ext| format!("{stem}{ext}")).collect();
            let ts_hits: Vec<String> = ts_cands
                .iter()
                .filter(|c| source_set.contains(*c))
                .cloned()
                .collect();
            for c in &ts_cands {
                if !source_set.contains(c) {
                    record_probe(probes, specifier, c, ProbeOutcome::Negative);
                }
            }
            if !js_exists {
                record_probe(probes, specifier, &joined, ProbeOutcome::Negative);
            }
            if js_exists && !ts_hits.is_empty() {
                let mut cands = ts_hits;
                cands.push(joined);
                cands.sort();
                for c in &cands {
                    record_probe(probes, specifier, c, ProbeOutcome::Rejected);
                }
                return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                    candidates: cands,
                });
            }
            if ts_hits.len() > 1 {
                for c in &ts_hits {
                    record_probe(probes, specifier, c, ProbeOutcome::Rejected);
                }
                return SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget {
                    candidates: ts_hits,
                });
            }
            if let Some(ts_one) = ts_hits.into_iter().next() {
                record_probe(probes, specifier, &ts_one, ProbeOutcome::Positive);
                return SpecResolveResult::Resolved(ts_one);
            }
            if js_exists {
                record_probe(probes, specifier, &joined, ProbeOutcome::Positive);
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
                record_probe(probes, specifier, &joined, ProbeOutcome::Positive);
                SpecResolveResult::Resolved(joined)
            } else {
                record_probe(probes, specifier, &joined, ProbeOutcome::Negative);
                SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule)
            };
        }

        // Extensionless relative import
        if profile == TsJsResolutionProfile::NodeNextEsm {
            return SpecResolveResult::Unresolved(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!("extensionless relative import '{specifier}' forbidden in NodeNext ESM"),
            });
        }

        return probe_bundler_stem(specifier, &joined, source_set, probes);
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
                    if let SpecResolveResult::Resolved(hit) =
                        probe_bundler_stem(specifier, &joined, source_set, probes)
                    {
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
        for c in &path_hits {
            record_probe(probes, specifier, c, ProbeOutcome::Rejected);
        }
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
    file_resolution_fp: String,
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
                        out.insert(lname.clone(), format!("@type:{base}"));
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

fn collect_param_type_bindings(fn_node: Node<'_>, bytes: &[u8], out: &mut BTreeMap<String, String>) {
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return;
    };
    let mut pc = params.walk();
    for p in params.named_children(&mut pc) {
        if let (Some(pn), Some(pt)) = (
            p.child_by_field_name("pattern")
                .or_else(|| p.child_by_field_name("name")),
            p.child_by_field_name("type"),
        ) {
            let ty = node_str(pt, bytes).trim_start_matches(':').trim();
            let base = ty.split('<').next().unwrap_or(ty).trim();
            if !base.is_empty() {
                out.insert(node_str(pn, bytes).trim().to_string(), format!("@type:{base}"));
            }
        }
    }
}

fn infer_return_type_for_body(body: Node<'_>, src: &[u8]) -> (Option<String>, bool) {
    fn infer_expr(expr: Node<'_>, src: &[u8]) -> Option<(String, bool)> {
        let mut cur = expr;
        while cur.kind() == "parenthesized_expression" {
            let inner_opt = {
                let mut pc = cur.walk();
                let found = cur.named_children(&mut pc).next();
                found
            };
            if let Some(inner) = inner_opt {
                cur = inner;
            } else {
                break;
            }
        }
        if cur.kind() == "new_expression" {
            if let Some(ctor) = cur.child_by_field_name("constructor") {
                return Some((node_str(ctor, src).trim().to_string(), false));
            }
        } else if cur.kind() == "call_expression" {
            if let Some(func) = cur.child_by_field_name("function") {
                return Some((format!("@call:{}", node_str(func, src).trim()), true));
            }
        }
        None
    }

    if body.kind() != "statement_block" {
        return match infer_expr(body, src) {
            Some((r, t)) => (Some(r), t),
            None => (None, false),
        };
    }

    let mut ret_ty: Option<String> = None;
    let mut transitive = false;
    fn walk(n: Node<'_>, src: &[u8], ret_ty: &mut Option<String>, transitive: &mut bool) {
        if n.kind() == "return_statement" {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                if let Some((r, t)) = infer_expr(ch, src) {
                    *ret_ty = Some(r);
                    *transitive |= t;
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

#[allow(clippy::too_many_arguments)]
fn compute_ts_js_file_resolution_fp(
    extraction: &crate::ts_js::TsJsFileExtraction,
    exported_names: &BTreeMap<String, String>,
    inferred_returns: &BTreeMap<String, String>,
    imports: &[ImportBinding],
    side_effect_imports: &[(String, u32)],
    reexports: &[ReExportDecl],
    heritage: &[HeritageSite],
    has_unannotated_factory: bool,
    has_exported_alias: bool,
) -> String {
    let mut res_h = Hasher::new();
    hash_frame(&mut res_h, b"PATH", extraction.rel_path.as_bytes());
    hash_frame(&mut res_h, b"PSTAT", extraction.parse_status.as_str().as_bytes());
    hash_frame(
        &mut res_h,
        b"PERR",
        &extraction.parse_error_count.to_le_bytes(),
    );
    for sym in &extraction.symbols {
        hash_frame(&mut res_h, b"SYM_CK", sym.key.to_canonical_string().as_bytes());
        hash_frame(
            &mut res_h,
            b"SYM_CONT",
            sym.container.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(&mut res_h, b"SYM_NAME", sym.name.as_bytes());
        hash_frame(&mut res_h, b"SYM_KIND", sym.kind.as_bytes());
        hash_frame(&mut res_h, b"SYM_EXP", &[sym.is_exported as u8]);
        hash_frame(
            &mut res_h,
            b"SYM_STAB",
            format!("{:?}", sym.identity_stability).as_bytes(),
        );
    }
    for (ename, eck) in exported_names {
        hash_frame(&mut res_h, b"EXP_N", ename.as_bytes());
        hash_frame(&mut res_h, b"EXP_K", eck.as_bytes());
    }
    for (fn_name, ret) in inferred_returns {
        hash_frame(&mut res_h, b"RET_F", fn_name.as_bytes());
        hash_frame(&mut res_h, b"RET_T", ret.as_bytes());
    }
    for imp in imports {
        hash_frame(&mut res_h, b"IMP_S", imp.specifier.as_bytes());
        hash_frame(&mut res_h, b"IMP_L", imp.local_name.as_bytes());
        hash_frame(
            &mut res_h,
            b"IMP_I",
            imp.imported_name.as_deref().unwrap_or("").as_bytes(),
        );
        hash_frame(
            &mut res_h,
            b"IMP_F",
            &[imp.is_type_only as u8, imp.is_require as u8],
        );
    }
    for (spec, _) in side_effect_imports {
        hash_frame(&mut res_h, b"SE_IMP", spec.as_bytes());
    }
    for re in reexports {
        hash_frame(&mut res_h, b"RE_S", re.specifier.as_bytes());
        hash_frame(
            &mut res_h,
            b"RE_F",
            &[re.is_wildcard as u8, re.is_type_only as u8],
        );
        for (orig, exp) in &re.items {
            hash_frame(&mut res_h, b"RE_IT", orig.as_bytes());
            hash_frame(&mut res_h, b"RE_EX", exp.as_bytes());
        }
    }
    for her in heritage {
        hash_frame(&mut res_h, b"HER_S", her.sub_key.as_bytes());
        hash_frame(&mut res_h, b"HER_T", her.target_name.as_bytes());
        hash_frame(
            &mut res_h,
            b"HER_F",
            &[her.is_implements as u8, her.is_interface_extends as u8],
        );
    }
    hash_frame(
        &mut res_h,
        b"FLAGS",
        &[has_unannotated_factory as u8, has_exported_alias as u8],
    );
    hex::encode(&res_h.finalize().as_bytes()[..16])
}

fn compute_ts_js_body_fp(tree: Option<&Tree>, bytes: &[u8]) -> String {
    let mut h = Hasher::new();
    let Some(t) = tree else {
        hash_frame(&mut h, b"RAW", bytes);
        return hex::encode(&h.finalize().as_bytes()[..16]);
    };
    fn walk(n: Node<'_>, src: &[u8], h: &mut Hasher) {
        if n.kind() == "comment" {
            return;
        }
        hash_frame(h, b"N", n.kind().as_bytes());
        if n.child_count() == 0 {
            hash_frame(h, b"T", &src[n.start_byte()..n.end_byte()]);
        } else {
            let mut c = n.walk();
            for ch in n.children(&mut c) {
                walk(ch, src, h);
            }
        }
        hash_frame(h, b"E", b"");
    }
    walk(t.root_node(), bytes, &mut h);
    hex::encode(&h.finalize().as_bytes()[..16])
}

fn parse_ts_js_file(
    rel_path: &str,
    bytes: &[u8],
    parser_cache: &mut crate::ts_js::TsJsParserCache,
) -> ParsedTsJsFile {
    let (extraction, tree) =
        crate::ts_js::extract_ts_js_file_with_cache(rel_path, bytes, parser_cache);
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
    let mut default_exported_decl_starts = BTreeSet::new();

    let module_ck = format!("{}::<module>#module", extraction.rel_path);

    if let Some(ref tree) = tree {
        let root = tree.root_node();
        let mut dcur = root.walk();
        for ch in root.children(&mut dcur) {
            if ch.kind() == "export_statement" {
                let mut ec = ch.walk();
                let mut has_default = false;
                let mut decl_child: Option<Node<'_>> = None;
                for ech in ch.children(&mut ec) {
                    match ech.kind() {
                        "default" => has_default = true,
                        "class_declaration"
                        | "abstract_class_declaration"
                        | "class"
                        | "function_declaration"
                        | "generator_function_declaration"
                        | "function_expression" => decl_child = Some(ech),
                        _ => {}
                    }
                }
                if has_default {
                    if let Some(dc) = decl_child {
                        default_exported_decl_starts.insert(dc.start_byte());
                    } else if let Some(val_id) = ch
                        .child_by_field_name("value")
                        .or_else(|| {
                            let mut vc = ch.walk();
                            let found = ch
                                .named_children(&mut vc)
                                .find(|n| n.kind() == "identifier");
                            found
                        })
                        .filter(|n| n.kind() == "identifier")
                    {
                        let vname = node_str(val_id, bytes).trim();
                        if let Some(sym) = extraction.symbols.iter().find(|s| {
                            s.container.is_none()
                                && s.name == vname
                                && s.kind != "overload_decl"
                        }) {
                            exported_names
                                .insert("default".to_string(), sym.key.to_canonical_string());
                        }
                    }
                }
            }
        }
    }

    for sym in &extraction.symbols {
        if sym.is_exported && sym.container.is_none() && sym.kind != "overload_decl" {
            if default_exported_decl_starts.contains(&sym.decl_start_byte)
                || sym.name == "<default>"
            {
                exported_names.insert("default".to_string(), sym.key.to_canonical_string());
            } else {
                exported_names.insert(sym.name.clone(), sym.key.to_canonical_string());
            }
        }
    }

    if let Some(ref tree) = tree {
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
                                                        match prop.kind() {
                                                            "shorthand_property_identifier_pattern" => {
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
                                                            "pair_pattern" => {
                                                                if let (Some(k), Some(v)) = (
                                                                    prop.child_by_field_name("key"),
                                                                    prop.child_by_field_name("value"),
                                                                ) {
                                                                    if v.kind() == "identifier" {
                                                                        let kname = node_str(k, bytes).trim().to_string();
                                                                        let vname = node_str(v, bytes).trim().to_string();
                                                                        if !kname.is_empty() && !vname.is_empty() {
                                                                            imports.push(ImportBinding {
                                                                                local_name: vname,
                                                                                specifier: spec.clone(),
                                                                                imported_name: Some(kname),
                                                                                is_type_only: false,
                                                                                is_require: true,
                                                                                line,
                                                                            });
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            _ => {}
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
                                let mut has_star = false;
                                let mut has_clause_or_ns = false;
                                let mut wc = ch.walk();
                                for wch in ch.children(&mut wc) {
                                    match wch.kind() {
                                        "*" => has_star = true,
                                        "export_clause" | "namespace_export" => {
                                            has_clause_or_ns = true;
                                        }
                                        _ => {}
                                    }
                                }
                                let is_wildcard = has_star && !has_clause_or_ns;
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
                                                    .find(|s| {
                                                        s.container.is_none()
                                                            && s.name == orig
                                                            && s.kind != "overload_decl"
                                                    })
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

                    // Extract heritage + calls from functions/classes/variables
                    let inner = if ch.kind() == "export_statement" {
                        let mut ec = ch.walk();
                        let found = ch.named_children(&mut ec).find(|n| {
                            matches!(
                                n.kind(),
                                "class_declaration"
                                    | "abstract_class_declaration"
                                    | "class"
                                    | "interface_declaration"
                                    | "function_declaration"
                                    | "generator_function_declaration"
                                    | "function_expression"
                                    | "lexical_declaration"
                                    | "variable_declaration"
                            )
                        });
                        found
                    } else {
                        Some(ch)
                    };

                    let mut walk_callable = |fn_node: Node<'_>,
                                             calls: &mut Vec<CallSite>,
                                             dynamics: &mut Vec<DynamicSite>| {
                        if let Some(sym) = extraction.symbols.iter().find(|s| {
                            s.container.is_none()
                                && s.kind != "overload_decl"
                                && s.decl_start_byte == fn_node.start_byte()
                        }) {
                            let ck = sym.key.to_canonical_string();
                            let mut fn_locals = module_locals.clone();
                            collect_param_type_bindings(fn_node, bytes, &mut fn_locals);
                            if let Some(body) = fn_node.child_by_field_name("body") {
                                if body.kind() == "statement_block" {
                                    collect_local_bindings_in_block(body, bytes, &mut fn_locals);
                                }
                                collect_calls_in_subtree(
                                    body,
                                    bytes,
                                    &ck,
                                    &fn_locals,
                                    calls,
                                    dynamics,
                                );
                                if fn_node.child_by_field_name("return_type").is_none() {
                                    let (ret, trans) = infer_return_type_for_body(body, bytes);
                                    if let Some(rt) = ret {
                                        inferred_returns.insert(sym.name.clone(), rt);
                                        has_unannotated_factory |= trans || sym.is_exported;
                                    }
                                }
                            }
                        }
                    };

                    let walk_class = |decl: Node<'_>,
                                      cname: &str,
                                      heritage: &mut Vec<HeritageSite>,
                                      calls: &mut Vec<CallSite>,
                                      dynamics: &mut Vec<DynamicSite>| {
                        let Some(csym) = extraction.symbols.iter().find(|s| {
                            s.container.is_none()
                                && s.kind != "overload_decl"
                                && s.decl_start_byte == decl.start_byte()
                        }) else {
                            return;
                        };
                        let ckey = csym.key.to_canonical_string();
                        let mut hc = decl.walk();
                        for hch in decl.named_children(&mut hc) {
                            if hch.kind() == "class_heritage" {
                                let mut h2 = hch.walk();
                                for clause in hch.named_children(&mut h2) {
                                    if clause.kind() == "extends_clause" {
                                        let mut xc = clause.walk();
                                        for xch in clause.named_children(&mut xc) {
                                            if matches!(
                                                xch.kind(),
                                                "identifier" | "type_identifier" | "member_expression"
                                            ) {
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
                                    } else if matches!(
                                        clause.kind(),
                                        "identifier" | "type_identifier" | "member_expression"
                                    ) {
                                        heritage.push(HeritageSite {
                                            sub_key: ckey.clone(),
                                            target_name: node_str(clause, bytes).trim().to_string(),
                                            is_implements: false,
                                            is_interface_extends: false,
                                            line: clause.start_position().row as u32 + 1,
                                        });
                                    }
                                }
                            }
                        }
                        if let Some(body) = decl.child_by_field_name("body") {
                            let mut bc = body.walk();
                            for m in body.named_children(&mut bc) {
                                if m.kind() == "method_definition" {
                                    if let Some(msym) = extraction.symbols.iter().find(|s| {
                                        s.container.as_deref() == Some(cname)
                                            && s.kind != "overload_decl"
                                            && s.decl_start_byte == m.start_byte()
                                    }) {
                                        let mut mlocals = module_locals.clone();
                                        mlocals.insert("this".to_string(), cname.to_string());
                                        collect_param_type_bindings(m, bytes, &mut mlocals);
                                        if let Some(mbody) = m.child_by_field_name("body") {
                                            collect_local_bindings_in_block(
                                                mbody,
                                                bytes,
                                                &mut mlocals,
                                            );
                                            collect_calls_in_subtree(
                                                mbody,
                                                bytes,
                                                &msym.key.to_canonical_string(),
                                                &mlocals,
                                                calls,
                                                dynamics,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    };

                    if let Some(decl) = inner {
                        match decl.kind() {
                            "function_declaration"
                            | "generator_function_declaration"
                            | "function_expression" => {
                                walk_callable(decl, &mut calls, &mut dynamics);
                            }
                            "class_declaration" | "abstract_class_declaration" | "class" => {
                                let cname = decl
                                    .child_by_field_name("name")
                                    .map(|n| node_str(n, bytes).trim().to_string())
                                    .unwrap_or_else(|| "<default>".to_string());
                                walk_class(
                                    decl,
                                    &cname,
                                    &mut heritage,
                                    &mut calls,
                                    &mut dynamics,
                                );
                            }
                            "lexical_declaration" | "variable_declaration" => {
                                let mut vc = decl.walk();
                                for vd in decl.named_children(&mut vc) {
                                    if vd.kind() != "variable_declarator" {
                                        continue;
                                    }
                                    let Some(nn) = vd.child_by_field_name("name") else {
                                        continue;
                                    };
                                    if nn.kind() != "identifier" {
                                        continue;
                                    }
                                    let vname = node_str(nn, bytes).trim().to_string();
                                    let Some(val) = vd.child_by_field_name("value") else {
                                        continue;
                                    };
                                    if matches!(
                                        val.kind(),
                                        "arrow_function"
                                            | "function_expression"
                                            | "generator_function"
                                    ) {
                                        walk_callable(val, &mut calls, &mut dynamics);
                                    } else if val.kind() == "class" {
                                        walk_class(
                                            val,
                                            &vname,
                                            &mut heritage,
                                            &mut calls,
                                            &mut dynamics,
                                        );
                                    } else if !(val.kind() == "call_expression"
                                        && val
                                            .child_by_field_name("function")
                                            .is_some_and(|f| node_str(f, bytes).trim() == "require"))
                                    {
                                        collect_calls_in_subtree(
                                            val,
                                            bytes,
                                            &module_ck,
                                            &module_locals,
                                            &mut calls,
                                            &mut dynamics,
                                        );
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
                            | "function_expression"
                            | "class_declaration"
                            | "abstract_class_declaration"
                            | "class"
                            | "interface_declaration"
                            | "lexical_declaration"
                            | "variable_declaration"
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

    let body_fp = compute_ts_js_body_fp(tree.as_ref(), bytes);
    let file_resolution_fp = compute_ts_js_file_resolution_fp(
        &extraction,
        &exported_names,
        &inferred_returns,
        &imports,
        &side_effect_imports,
        &reexports,
        &heritage,
        has_unannotated_factory,
        has_exported_alias,
    );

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
        file_resolution_fp,
    }
}

#[derive(Debug, Clone)]
struct ResolvedTsJsFile {
    summary: FileIrSummary,
    nodes: Vec<IrNode>,
    edges: BTreeSet<IrEdge>,
    unresolved_references: BTreeSet<UnresolvedReference>,
    forward_file_deps: BTreeSet<String>,
    unresolved_waiters: BTreeSet<String>,
    probed_targets: BTreeSet<ProbedTarget>,
    has_unsupported_config: bool,
}

#[derive(Debug, Clone)]
struct TsJsFileCacheEntry {
    parsed: ParsedTsJsFile,
    resolved: ResolvedTsJsFile,
}

fn compute_effective_ts_js_manifest_fp(manifests: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Hasher::new();
    for (mp, mbytes) in manifests {
        if is_ts_js_manifest(mp) {
            hash_frame(&mut h, b"MP", mp.as_bytes());
            hash_frame(&mut h, b"MB", blake3::hash(mbytes).as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

#[derive(Debug, Clone)]
pub struct TsJsGraphBuilder {
    files: BTreeMap<String, TsJsFileCacheEntry>,
    manifests: BTreeMap<String, Vec<u8>>,
    graph: GraphIr,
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
            let np = normalize_ts_js_rel_path(p);
            if is_ts_js_manifest(&np) {
                norm_manifests.insert(np, b.clone());
            }
        }

        let source_set: BTreeSet<String> = norm_sources.keys().cloned().collect();
        let mut parsed_by_file = BTreeMap::new();
        let mut configs = BTreeMap::new();
        let mut parser_cache = crate::ts_js::TsJsParserCache::new();
        for (rel, bytes) in &norm_sources {
            parsed_by_file.insert(rel.clone(), parse_ts_js_file(rel, bytes, &mut parser_cache));
            configs.insert(rel.clone(), build_config_for_file(rel, &norm_manifests));
        }

        let effective_manifest_fp = compute_effective_ts_js_manifest_fp(&norm_manifests);
        let mut files = BTreeMap::new();
        for (rel, pf) in &parsed_by_file {
            let resolved = resolve_ts_js_file(
                rel,
                pf,
                &parsed_by_file,
                &configs,
                &source_set,
                &effective_manifest_fp,
            );
            files.insert(
                rel.clone(),
                TsJsFileCacheEntry {
                    parsed: pf.clone(),
                    resolved,
                },
            );
        }

        let graph = assemble_ts_js_graph(&files);
        graph.validate_invariants()?;
        Ok(Self {
            files,
            manifests: norm_manifests,
            graph,
        })
    }

    pub fn apply_changes(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            false,
            |_, _| Ok(()),
        )
    }

    #[doc(hidden)]
    pub fn apply_changes_with_post_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            false,
            |next_graph, _| post_check(next_graph),
        )
    }

    pub(crate) fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            false,
            post_check,
        )
    }

    #[doc(hidden)]
    pub fn apply_changes_skip_rev_for_test(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes_internal(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            true,
            |_, _| Ok(()),
        )
    }

    fn apply_changes_internal<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        skip_rev_for_test: bool,
        post_check: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let old_deps = self.graph.dependencies.clone();
        let mut next_manifests = self.manifests.clone();
        for p in removed_manifests {
            let np = normalize_ts_js_rel_path(p);
            if is_ts_js_manifest(&np) {
                next_manifests.remove(&np);
            }
        }
        for (p, b) in updated_manifests {
            let np = normalize_ts_js_rel_path(p);
            if is_ts_js_manifest(&np) {
                next_manifests.insert(np, b.clone());
            }
        }
        let manifest_changed = next_manifests != self.manifests;

        let mut next_parsed: BTreeMap<String, ParsedTsJsFile> = self
            .files
            .iter()
            .map(|(k, v)| (k.clone(), v.parsed.clone()))
            .collect();
        let mut report = IncrementalUpdateReport::default();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut dirty_resolve: BTreeSet<String> = BTreeSet::new();
        let mut rev_seeds: BTreeSet<String> = BTreeSet::new();
        let mut approx_changed: BTreeSet<String> = BTreeSet::new();
        let mut added_or_deleted_paths: BTreeSet<String> = BTreeSet::new();
        let mut added_files: BTreeSet<String> = BTreeSet::new();

        for p in removed_sources {
            let np = normalize_ts_js_rel_path(p);
            if next_parsed.remove(&np).is_some() {
                added_or_deleted_paths.insert(np.clone());
                report.removed_files.insert(np.clone());
                rev_seeds.insert(np.clone());
                if self
                    .files
                    .get(&np)
                    .is_some_and(|e| {
                        e.resolved.summary.resolution_completeness
                            == IrResolutionCompleteness::ConservativeApproximate
                    })
                {
                    report.conservative_fallback_triggered = true;
                    approx_changed.insert(np);
                }
            }
        }

        let mut parser_cache: Option<crate::ts_js::TsJsParserCache> = None;
        let mut seen_dialects: BTreeSet<u8> = BTreeSet::new();
        let mut local_parser_inits: u64 = 0;
        let mut local_parse_calls: u64 = 0;

        for (p, b) in updated_sources {
            let np = normalize_ts_js_rel_path(p);
            let Some(dialect) = TsJsDialect::from_rel_path(&np) else {
                continue;
            };
            if dialect.tree_sitter_language().is_none() {
                continue;
            }
            let new_hash = hex::encode(blake3::hash(b).as_bytes());
            if let Some(old_entry) = self.files.get(&np) {
                if old_entry.parsed.content_blake3 == new_hash {
                    continue;
                }
            } else {
                added_or_deleted_paths.insert(np.clone());
                added_files.insert(np.clone());
            }

            let d_tag = match dialect {
                TsJsDialect::TypeScript => 1,
                TsJsDialect::Tsx => 2,
                TsJsDialect::JavaScript => 3,
            };
            if seen_dialects.insert(d_tag) {
                local_parser_inits += 1;
            }
            local_parse_calls += 1;
            let pc = parser_cache.get_or_insert_with(crate::ts_js::TsJsParserCache::new);
            let new_parsed = parse_ts_js_file(&np, b, pc);
            report.reparsed_files.insert(np.clone());
            dirty_resolve.insert(np.clone());

            if let Some(old_entry) = self.files.get(&np) {
                let mut reasons = BTreeSet::new();
                reasons.insert(InvalidationReason::FileContentChanged);
                if old_entry.parsed.file_resolution_fp != new_parsed.file_resolution_fp {
                    reasons.insert(InvalidationReason::ResolutionSurfaceChanged);
                    rev_seeds.insert(np.clone());
                }
                if old_entry.parsed.extraction.parse_status != new_parsed.extraction.parse_status {
                    reasons.insert(InvalidationReason::ParseStatusChanged);
                    rev_seeds.insert(np.clone());
                }
                let old_wc = old_entry.parsed.reexports.iter().any(|r| r.is_wildcard);
                let new_wc = new_parsed.reexports.iter().any(|r| r.is_wildcard);
                if old_wc || new_wc {
                    reasons.insert(InvalidationReason::WildcardImportPresent);
                    rev_seeds.insert(np.clone());
                }
                let old_approx = old_entry.resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate;
                let new_approx = ts_js_is_approx(&new_parsed, false);
                if (old_approx || new_approx)
                    && (old_entry.parsed.body_fp != new_parsed.body_fp
                        || old_entry.parsed.file_resolution_fp != new_parsed.file_resolution_fp)
                {
                    reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
                    report.conservative_fallback_triggered = true;
                    rev_seeds.insert(np.clone());
                    approx_changed.insert(np.clone());
                }
                invalidation_map.entry(np.clone()).or_default().extend(reasons);
            } else {
                invalidation_map
                    .entry(np.clone())
                    .or_default()
                    .insert(InvalidationReason::FileAdded);
            }

            next_parsed.insert(np, new_parsed);
        }

        if !manifest_changed && report.reparsed_files.is_empty() && report.removed_files.is_empty()
        {
            for f in self.files.keys() {
                report.unchanged_reused_files.insert(f.clone());
            }
            let n = self.files.len() as u64;
            report.parse_reused_file_count = n;
            report.fully_reused_file_count = n;
            return Ok(report);
        }

        let source_set: BTreeSet<String> = next_parsed.keys().cloned().collect();
        let mut configs = BTreeMap::new();
        let mut any_unsupported_cfg = false;
        for rel in &source_set {
            let cfg = build_config_for_file(rel, &next_manifests);
            if cfg.unsupported_error.is_some() {
                any_unsupported_cfg = true;
            }
            configs.insert(rel.clone(), cfg);
        }
        let any_old_unsupported = self
            .files
            .values()
            .any(|e| e.resolved.has_unsupported_config);
        let effective_manifest_fp = compute_effective_ts_js_manifest_fp(&next_manifests);

        let mut next_files: BTreeMap<String, TsJsFileCacheEntry> = BTreeMap::new();
        for (rel, pf) in &next_parsed {
            if let Some(old_e) = self.files.get(rel) {
                next_files.insert(
                    rel.clone(),
                    TsJsFileCacheEntry {
                        parsed: pf.clone(),
                        resolved: old_e.resolved.clone(),
                    },
                );
            }
        }

        let mut force_partition_resolve = manifest_changed || any_unsupported_cfg || any_old_unsupported;
        if manifest_changed {
            report.conservative_fallback_triggered = true;
        }

        if !force_partition_resolve {
            // Wake files whose probed_targets (Positive, Negative, or Rejected) intersect added/deleted paths
            if !added_or_deleted_paths.is_empty() {
                for (rel, old_e) in &self.files {
                    if !next_parsed.contains_key(rel) {
                        continue;
                    }
                    if old_e
                        .resolved
                        .probed_targets
                        .iter()
                        .any(|pt| added_or_deleted_paths.contains(&pt.probed_rel_path))
                    {
                        dirty_resolve.insert(rel.clone());
                        rev_seeds.insert(rel.clone());
                        invalidation_map
                            .entry(rel.clone())
                            .or_default()
                            .insert(InvalidationReason::ProbedCandidateChanged);
                    }
                }
            }

            if !skip_rev_for_test {
                for seed in &rev_seeds {
                    for dep in old_deps.transitive_dependents(seed) {
                        if next_parsed.contains_key(&dep) {
                            dirty_resolve.insert(dep.clone());
                            invalidation_map
                                .entry(dep)
                                .or_default()
                                .insert(InvalidationReason::TransitiveReverseDependent);
                        }
                    }
                }
            }

            // Fixed-point resolution loop over old_deps U new_deps
            let max_iters = next_parsed.len().min(64) + 1;
            let mut resolved_once: BTreeSet<String> = BTreeSet::new();
            let mut iters = 0usize;
            loop {
                let to_resolve: Vec<String> = dirty_resolve
                    .iter()
                    .filter(|f| !resolved_once.contains(*f) && next_parsed.contains_key(*f))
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

                let mut iter_new_deps = ReverseDependencyIndex::default();
                for f in &to_resolve {
                    let pf = &next_parsed[f];
                    let res = resolve_ts_js_file(
                        f,
                        pf,
                        &next_parsed,
                        &configs,
                        &source_set,
                        &effective_manifest_fp,
                    );
                    if !res.forward_file_deps.is_empty() {
                        iter_new_deps
                            .forward_deps
                            .insert(f.clone(), res.forward_file_deps.clone());
                    }
                    if !skip_rev_for_test
                        && res.summary.resolution_completeness
                            == IrResolutionCompleteness::ConservativeApproximate
                        && (added_files.contains(f) || rev_seeds.contains(f))
                    {
                        approx_changed.insert(f.clone());
                        report.conservative_fallback_triggered = true;
                    }
                    next_files.insert(
                        f.clone(),
                        TsJsFileCacheEntry {
                            parsed: pf.clone(),
                            resolved: res,
                        },
                    );
                    resolved_once.insert(f.clone());
                }

                if !skip_rev_for_test {
                    let union_deps = union_dependency_index(&old_deps, &iter_new_deps);
                    for f in &to_resolve {
                        if rev_seeds.contains(f) || approx_changed.contains(f) {
                            for dep in union_deps.transitive_dependents(f) {
                                if next_parsed.contains_key(&dep) && dirty_resolve.insert(dep.clone())
                                {
                                    invalidation_map
                                        .entry(dep)
                                        .or_default()
                                        .insert(InvalidationReason::TransitiveReverseDependent);
                                }
                            }
                        }
                    }
                }
            }
        }

        if force_partition_resolve {
            report.partition_resolve_fallbacks = 1;
            report.conservative_fallback_triggered = true;
            for (rel, pf) in &next_parsed {
                let res = resolve_ts_js_file(
                    rel,
                    pf,
                    &next_parsed,
                    &configs,
                    &source_set,
                    &effective_manifest_fp,
                );
                next_files.insert(
                    rel.clone(),
                    TsJsFileCacheEntry {
                        parsed: pf.clone(),
                        resolved: res,
                    },
                );
                dirty_resolve.insert(rel.clone());
                if manifest_changed {
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::BuildManifestChanged);
                } else {
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ClosureUnprovenFallback);
                }
            }
        }

        for rel in next_parsed.keys() {
            if dirty_resolve.contains(rel) {
                report.reresolved_files.insert(rel.clone());
            } else {
                report.unchanged_reused_files.insert(rel.clone());
            }
        }
        report.invalidations = invalidation_map
            .into_iter()
            .map(|(file, reasons)| FileInvalidationRecord { file, reasons })
            .collect();

        report.parsed_file_count = report.reparsed_files.len() as u64;
        report.resolved_file_count = report.reresolved_files.len() as u64;
        report.fully_reused_file_count = report.unchanged_reused_files.len() as u64;
        report.parse_reused_file_count = next_parsed
            .len()
            .saturating_sub(report.reparsed_files.len()) as u64;
        report.parser_init_count = local_parser_inits;
        report.parse_call_count = local_parse_calls;

        let next_graph = assemble_ts_js_graph(&next_files);
        verify_p1_ir_01_postcondition(
            &old_deps,
            &next_graph.dependencies,
            &approx_changed,
            &source_set,
            &report,
        )?;
        next_graph.validate_invariants()?;
        post_check(&next_graph, &report)?;

        self.files = next_files;
        self.manifests = next_manifests;
        self.graph = next_graph;
        Ok(report)
    }
}

fn ts_js_is_approx(pf: &ParsedTsJsFile, has_unsupported_cfg: bool) -> bool {
    let has_wildcard = pf.reexports.iter().any(|r| r.is_wildcard);
    pf.extraction.parse_error_count > 0
        || has_wildcard
        || pf.has_unannotated_factory
        || pf.has_exported_alias
        || has_unsupported_cfg
}

enum ExportLookup {
    Found(String),
    Ambiguous(Vec<String>),
    UnknownWildcard,
    Cycle,
    NotFound,
}

#[allow(clippy::too_many_arguments)]
fn resolve_export_symbol(
    file: &str,
    sym_name: &str,
    parsed_by_file: &BTreeMap<String, ParsedTsJsFile>,
    configs: &BTreeMap<String, TsJsConfig>,
    source_set: &BTreeSet<String>,
    depth: usize,
    visiting: &mut BTreeSet<(String, String)>,
    traversed_files: &mut BTreeSet<String>,
    probes: &mut BTreeSet<ProbedTarget>,
) -> ExportLookup {
    let key = (file.to_string(), sym_name.to_string());
    if depth > MAX_EXPORT_DEPTH {
        return ExportLookup::NotFound;
    }
    if !visiting.insert(key.clone()) {
        return ExportLookup::Cycle;
    }
    let out = resolve_export_symbol_inner(
        file,
        sym_name,
        parsed_by_file,
        configs,
        source_set,
        depth,
        visiting,
        traversed_files,
        probes,
    );
    visiting.remove(&key);
    out
}

#[allow(clippy::too_many_arguments)]
fn resolve_export_symbol_inner(
    file: &str,
    sym_name: &str,
    parsed_by_file: &BTreeMap<String, ParsedTsJsFile>,
    configs: &BTreeMap<String, TsJsConfig>,
    source_set: &BTreeSet<String>,
    depth: usize,
    visiting: &mut BTreeSet<(String, String)>,
    traversed_files: &mut BTreeSet<String>,
    probes: &mut BTreeSet<ProbedTarget>,
) -> ExportLookup {
    traversed_files.insert(file.to_string());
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
                    if let SpecResolveResult::Resolved(target_file) = resolve_module_specifier(
                        file,
                        &re.specifier,
                        false,
                        source_set,
                        &configs[file],
                        probes,
                    ) {
                        traversed_files.insert(target_file.clone());
                        return resolve_export_symbol(
                            &target_file,
                            orig,
                            parsed_by_file,
                            configs,
                            source_set,
                            depth + 1,
                            visiting,
                            traversed_files,
                            probes,
                        );
                    }
                }
            }
        }
    }
    let mut found_targets = Vec::new();
    let mut saw_unknown_wildcard = false;
    let mut saw_cycle = false;
    for re in &pf.reexports {
        if re.is_wildcard {
            match resolve_module_specifier(
                file,
                &re.specifier,
                false,
                source_set,
                &configs[file],
                probes,
            ) {
                SpecResolveResult::Resolved(target_file) => {
                    traversed_files.insert(target_file.clone());
                    match resolve_export_symbol(
                        &target_file,
                        sym_name,
                        parsed_by_file,
                        configs,
                        source_set,
                        depth + 1,
                        visiting,
                        traversed_files,
                        probes,
                    ) {
                        ExportLookup::Found(ck) => {
                            if !found_targets.contains(&ck) {
                                found_targets.push(ck);
                            }
                        }
                        ExportLookup::Ambiguous(cands) => return ExportLookup::Ambiguous(cands),
                        ExportLookup::UnknownWildcard => saw_unknown_wildcard = true,
                        ExportLookup::Cycle => saw_cycle = true,
                        ExportLookup::NotFound => {}
                    }
                }
                SpecResolveResult::Unresolved(_) => {
                    saw_unknown_wildcard = true;
                }
            }
        }
    }
    if found_targets.len() > 1 {
        ExportLookup::Ambiguous(found_targets)
    } else if saw_unknown_wildcard {
        ExportLookup::UnknownWildcard
    } else if found_targets.len() == 1 {
        ExportLookup::Found(found_targets.into_iter().next().unwrap())
    } else if saw_cycle {
        ExportLookup::Cycle
    } else {
        ExportLookup::NotFound
    }
}

fn tsjs_is_ordinal_target(
    target_ck: &str,
    pf: &ParsedTsJsFile,
    parsed_by_file: &BTreeMap<String, ParsedTsJsFile>,
) -> bool {
    let Some((target_file, _)) = target_ck.split_once("::") else {
        return false;
    };
    let symbols = if target_file == pf.extraction.rel_path {
        &pf.extraction.symbols
    } else if let Some(tpf) = parsed_by_file.get(target_file) {
        &tpf.extraction.symbols
    } else {
        return false;
    };
    symbols
        .iter()
        .find(|s| s.key.to_canonical_string() == target_ck)
        .is_some_and(|s| s.identity_stability == IrIdentityStability::SnapshotOrdinalOnly)
}

fn resolve_ts_js_file(
    rel: &str,
    pf: &ParsedTsJsFile,
    parsed_by_file: &BTreeMap<String, ParsedTsJsFile>,
    configs: &BTreeMap<String, TsJsConfig>,
    source_set: &BTreeSet<String>,
    effective_manifest_fp: &str,
) -> ResolvedTsJsFile {
    let resolution_fp = framed_blake3_128_pair(&pf.file_resolution_fp, effective_manifest_fp);
    let mod_ck = format!("{rel}::<module>#module");
    let mut nodes = Vec::new();
    nodes.push(IrNode {
        canonical_key: mod_ck.clone(),
        file_path: rel.to_string(),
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
        resolution_fp: resolution_fp.clone(),
        docstring: None,
    });
    for sym in &pf.extraction.symbols {
        let ck = sym.key.to_canonical_string();
        nodes.push(IrNode {
            canonical_key: ck,
            file_path: rel.to_string(),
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
            resolution_fp: resolution_fp.clone(),
            docstring: sym.docstring.clone(),
        });
    }

    let cfg = &configs[rel];
    let mut edges = BTreeSet::new();
    let mut unresolved_references = BTreeSet::new();
    let mut imported_symbols: BTreeMap<String, String> = BTreeMap::new();
    let mut imported_namespaces: BTreeMap<String, String> = BTreeMap::new();
    let mut fdeps = BTreeSet::new();
    let mut unresolved_waiters = BTreeSet::new();
    let mut probes = BTreeSet::new();

    for (spec, line) in &pf.side_effect_imports {
        match resolve_module_specifier(rel, spec, false, source_set, cfg, &mut probes) {
            SpecResolveResult::Resolved(target_file) => {
                fdeps.insert(target_file.clone());
                edges.insert(IrEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::EsSideEffectImport,
                    rel.to_string(),
                    *line,
                    vec![spec.clone()],
                ));
            }
            SpecResolveResult::Unresolved(reason) => {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: *line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: spec.clone(),
                    reason,
                });
                unresolved_waiters.insert(format!("tsjs:{spec}"));
            }
        }
    }

    for imp in &pf.imports {
        match resolve_module_specifier(
            rel,
            &imp.specifier,
            imp.is_require,
            source_set,
            cfg,
            &mut probes,
        ) {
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
                    let mut traversed = BTreeSet::new();
                    let lookup = resolve_export_symbol(
                        &target_file,
                        iname,
                        parsed_by_file,
                        configs,
                        source_set,
                        0,
                        &mut visiting,
                        &mut traversed,
                        &mut probes,
                    );
                    for tf in traversed {
                        fdeps.insert(tf);
                    }
                    match lookup {
                        ExportLookup::Found(target_ck) => {
                            if prov_kind.expected_confidence() == Confidence::Extracted
                                && tsjs_is_ordinal_target(&target_ck, pf, parsed_by_file)
                            {
                                unresolved_references.insert(UnresolvedReference {
                                    file: rel.to_string(),
                                    enclosing_symbol: Some(mod_ck.clone()),
                                    line: imp.line,
                                    kind: UnresolvedRefKind::Import,
                                    raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                        candidates: vec![target_ck],
                                    },
                                });
                            } else {
                                imported_symbols.insert(imp.local_name.clone(), target_ck.clone());
                                edges.insert(IrEdge::new(
                                    mod_ck.clone(),
                                    target_ck,
                                    rel_kind,
                                    prov_kind,
                                    rel.to_string(),
                                    imp.line,
                                    vec![imp.specifier.clone()],
                                ));
                            }
                        }
                        ExportLookup::Ambiguous(candidates) => {
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                            });
                        }
                        ExportLookup::UnknownWildcard => {
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::WildcardSourceUnavailable,
                            });
                        }
                        ExportLookup::Cycle => {
                            edges.insert(IrEdge::new(
                                mod_ck.clone(),
                                target_mod_ck,
                                rel_kind,
                                prov_kind,
                                rel.to_string(),
                                imp.line,
                                vec![imp.specifier.clone()],
                            ));
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::ReExportCycle,
                            });
                        }
                        ExportLookup::NotFound => {
                            edges.insert(IrEdge::new(
                                mod_ck.clone(),
                                target_mod_ck,
                                rel_kind,
                                prov_kind,
                                rel.to_string(),
                                imp.line,
                                vec![imp.specifier.clone()],
                            ));
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::SymbolNotFoundInModule,
                            });
                        }
                    }
                } else {
                    imported_namespaces.insert(imp.local_name.clone(), target_file.clone());
                    edges.insert(IrEdge::new(
                        mod_ck.clone(),
                        target_mod_ck,
                        rel_kind,
                        prov_kind,
                        rel.to_string(),
                        imp.line,
                        vec![imp.specifier.clone()],
                    ));
                }
            }
            SpecResolveResult::Unresolved(reason) => {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.specifier.clone(),
                    reason,
                });
                unresolved_waiters.insert(format!("tsjs:{}", imp.specifier));
            }
        }
    }

    for re in &pf.reexports {
        match resolve_module_specifier(rel, &re.specifier, false, source_set, cfg, &mut probes) {
            SpecResolveResult::Resolved(target_file) => {
                fdeps.insert(target_file.clone());
                edges.insert(IrEdge::new(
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
                    rel.to_string(),
                    re.line,
                    vec![re.specifier.clone()],
                ));
            }
            SpecResolveResult::Unresolved(reason) => {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: re.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: re.specifier.clone(),
                    reason,
                });
                unresolved_waiters.insert(format!("tsjs:{}", re.specifier));
            }
        }
    }

    for her in &pf.heritage {
        let local_matches: Vec<_> = pf
            .extraction
            .symbols
            .iter()
            .filter(|s| s.container.is_none() && s.name == her.target_name && s.kind != "overload_decl")
            .collect();
        let direct_target = if local_matches.len() > 1 {
            unresolved_references.insert(UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(her.sub_key.clone()),
                line: her.line,
                kind: UnresolvedRefKind::Inheritance,
                raw_target: her.target_name.clone(),
                reason: UnresolvedRefReason::AmbiguousTarget {
                    candidates: local_matches
                        .iter()
                        .map(|s| s.key.to_canonical_string())
                        .collect(),
                },
            });
            None
        } else if let Some(s) = local_matches.first() {
            Some(s.key.to_canonical_string())
        } else {
            imported_symbols.get(&her.target_name).cloned()
        };

        let local_target = if local_matches.len() > 1 {
            None
        } else if direct_target.is_some() {
            direct_target
        } else if let Some((ns, prop)) = her.target_name.split_once('.') {
            if let Some(target_file) = imported_namespaces.get(ns) {
                if target_file != rel {
                    fdeps.insert(target_file.clone());
                }
                let mut visiting = BTreeSet::new();
                let mut traversed = BTreeSet::new();
                let lookup = resolve_export_symbol(
                    target_file,
                    prop,
                    parsed_by_file,
                    configs,
                    source_set,
                    0,
                    &mut visiting,
                    &mut traversed,
                    &mut probes,
                );
                for tf in traversed {
                    if tf != rel {
                        fdeps.insert(tf);
                    }
                }
                match lookup {
                    ExportLookup::Found(tck) => Some(tck),
                    ExportLookup::Ambiguous(candidates) => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        });
                        None
                    }
                    ExportLookup::UnknownWildcard => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::WildcardSourceUnavailable,
                        });
                        None
                    }
                    ExportLookup::Cycle => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::ReExportCycle,
                        });
                        None
                    }
                    ExportLookup::NotFound => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::SymbolNotFoundInModule,
                        });
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(tkey) = local_target {
            if tsjs_is_ordinal_target(&tkey, pf, parsed_by_file) {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(her.sub_key.clone()),
                    line: her.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: her.target_name.clone(),
                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![tkey],
                    },
                });
            } else {
                if let Some((tf, _)) = tkey.split_once("::") {
                    if tf != rel {
                        fdeps.insert(tf.to_string());
                    }
                }
                let prov = if her.is_implements {
                    EdgeProvenanceKind::ImplementsInterface
                } else if her.is_interface_extends {
                    EdgeProvenanceKind::InterfaceExtends
                } else {
                    EdgeProvenanceKind::ExplicitClassBase
                };
                edges.insert(IrEdge::new(
                    her.sub_key.clone(),
                    tkey,
                    RelationKind::Inherits,
                    prov,
                    rel.to_string(),
                    her.line,
                    vec![her.target_name.clone()],
                ));
            }
        }
    }

    for dyn_site in &pf.dynamics {
        unresolved_references.insert(UnresolvedReference {
            file: rel.to_string(),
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
                let mut traversed = BTreeSet::new();
                let lookup = resolve_export_symbol(
                    ns_file,
                    meth,
                    parsed_by_file,
                    configs,
                    source_set,
                    0,
                    &mut visiting,
                    &mut traversed,
                    &mut probes,
                );
                for tf in traversed {
                    fdeps.insert(tf);
                }
                match lookup {
                    ExportLookup::Found(tkey) => {
                        if let Some((tf, _)) = tkey.split_once("::") {
                            fdeps.insert(tf.to_string());
                        }
                        if tsjs_is_ordinal_target(&tkey, pf, parsed_by_file) {
                            unresolved_references.insert(UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(call.enclosing_key.clone()),
                                line: call.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: call.callee_expr.clone(),
                                reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                    candidates: vec![tkey],
                                },
                            });
                        } else {
                            edges.insert(IrEdge::new(
                                call.enclosing_key.clone(),
                                tkey,
                                RelationKind::Calls,
                                EdgeProvenanceKind::ModuleQualifiedCall,
                                rel.to_string(),
                                call.line,
                                vec![call.callee_expr.clone()],
                            ));
                        }
                    }
                    ExportLookup::Ambiguous(candidates) => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        });
                    }
                    ExportLookup::UnknownWildcard => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::WildcardSourceUnavailable,
                        });
                    }
                    ExportLookup::Cycle => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::ReExportCycle,
                        });
                    }
                    ExportLookup::NotFound => {
                        unresolved_references.insert(UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::SymbolNotFoundInModule,
                        });
                    }
                }
                continue;
            }
            if let Some(ty_hint) = call.local_types.get(recv) {
                let is_type_ann = ty_hint.starts_with("@type:");
                let resolved_ty = if let Some(fn_call) = ty_hint.strip_prefix("@call:") {
                    let mut found_ret = None;
                    if let Some(rt) = pf.inferred_returns.get(fn_call) {
                        found_ret = Some((rel.to_string(), rt.clone()));
                    } else if let Some(imp_ck) = imported_symbols.get(fn_call) {
                        if let Some((imp_file, sym_part)) = imp_ck.split_once("::") {
                            fdeps.insert(imp_file.to_string());
                            if let Some(ipf) = parsed_by_file.get(imp_file) {
                                let target_sym_name = ipf
                                    .extraction
                                    .symbols
                                    .iter()
                                    .find(|s| s.key.to_canonical_string() == *imp_ck)
                                    .map(|s| s.name.as_str())
                                    .unwrap_or_else(|| sym_part.split('#').next().unwrap_or(fn_call));
                                if let Some(rt) = ipf.inferred_returns.get(target_sym_name) {
                                    found_ret = Some((imp_file.to_string(), rt.clone()));
                                }
                            }
                        }
                    }
                    found_ret
                } else {
                    Some((
                        rel.to_string(),
                        ty_hint.strip_prefix("@type:").unwrap_or(ty_hint).to_string(),
                    ))
                };
                if let Some((hint_file, mut ty_name)) = resolved_ty {
                    if hint_file != rel {
                        fdeps.insert(hint_file.clone());
                    }
                    let mut class_file = hint_file.clone();
                    if let Some(inner_fn) = ty_name.strip_prefix("@call:") {
                        if let Some(ipf) = parsed_by_file.get(&hint_file) {
                            if let Some(rt2) = ipf.inferred_returns.get(inner_fn) {
                                ty_name = rt2.clone();
                            } else if let Some(imp) =
                                ipf.imports.iter().find(|i| i.local_name == inner_fn)
                            {
                                if let SpecResolveResult::Resolved(tf) = resolve_module_specifier(
                                    &hint_file,
                                    &imp.specifier,
                                    imp.is_require,
                                    source_set,
                                    &configs[&hint_file],
                                    &mut probes,
                                ) {
                                    fdeps.insert(tf.clone());
                                    if let Some(iname) = imp.imported_name.as_deref() {
                                        let mut visiting = BTreeSet::new();
                                        let mut traversed = BTreeSet::new();
                                        if let ExportLookup::Found(target_ck) = resolve_export_symbol(
                                            &tf,
                                            iname,
                                            parsed_by_file,
                                            configs,
                                            source_set,
                                            0,
                                            &mut visiting,
                                            &mut traversed,
                                            &mut probes,
                                        ) {
                                            for trf in traversed {
                                                fdeps.insert(trf);
                                            }
                                            if let Some((cfile, sym_part)) = target_ck.split_once("::") {
                                                fdeps.insert(cfile.to_string());
                                                if let Some(tpf) = parsed_by_file.get(cfile) {
                                                    let tname = tpf
                                                        .extraction
                                                        .symbols
                                                        .iter()
                                                        .find(|s| s.key.to_canonical_string() == target_ck)
                                                        .map(|s| s.name.as_str())
                                                        .unwrap_or_else(|| {
                                                            sym_part.split('#').next().unwrap_or(iname)
                                                        });
                                                    if let Some(rt2) = tpf.inferred_returns.get(tname) {
                                                        ty_name = rt2.clone();
                                                        class_file = cfile.to_string();
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if class_file != rel {
                        fdeps.insert(class_file.clone());
                    }
                    let target_class_ck = parsed_by_file
                        .get(&class_file)
                        .and_then(|cpf| {
                            cpf.extraction
                                .symbols
                                .iter()
                                .find(|s| {
                                    s.container.is_none()
                                        && s.name == ty_name
                                        && s.kind != "overload_decl"
                                })
                                .map(|s| s.key.to_canonical_string())
                        })
                        .or_else(|| imported_symbols.get(&ty_name).cloned());
                    if let Some(cck) = target_class_ck {
                        if let Some((cfile, _)) = cck.split_once("::") {
                            if cfile != rel {
                                fdeps.insert(cfile.to_string());
                            }
                            if let Some(cpf) = parsed_by_file.get(cfile) {
                                let method_matches: Vec<_> = cpf
                                    .extraction
                                    .symbols
                                    .iter()
                                    .filter(|s| {
                                        s.container.as_deref() == Some(ty_name.as_str())
                                            && s.name == meth
                                            && s.kind != "overload_decl"
                                    })
                                    .collect();
                                if method_matches.len() > 1 {
                                    unresolved_references.insert(UnresolvedReference {
                                        file: rel.to_string(),
                                        enclosing_symbol: Some(call.enclosing_key.clone()),
                                        line: call.line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: call.callee_expr.clone(),
                                        reason: UnresolvedRefReason::AmbiguousTarget {
                                            candidates: method_matches
                                                .iter()
                                                .map(|s| s.key.to_canonical_string())
                                                .collect(),
                                        },
                                    });
                                    continue;
                                } else if let Some(msym) = method_matches.first() {
                                    let prov = if recv == "this" {
                                        EdgeProvenanceKind::SelfDirectMethodCall
                                    } else if is_type_ann {
                                        EdgeProvenanceKind::TypeAnnotationMethodDispatch
                                    } else if ty_hint.starts_with("@call:") {
                                        EdgeProvenanceKind::InferredReturnCalleeMethodDispatch
                                    } else {
                                        EdgeProvenanceKind::ConstructorBindingMethodDispatch
                                    };
                                    if prov.expected_confidence() == Confidence::Extracted
                                        && msym.identity_stability
                                            == IrIdentityStability::SnapshotOrdinalOnly
                                    {
                                        unresolved_references.insert(UnresolvedReference {
                                            file: rel.to_string(),
                                            enclosing_symbol: Some(call.enclosing_key.clone()),
                                            line: call.line,
                                            kind: UnresolvedRefKind::Call,
                                            raw_target: call.callee_expr.clone(),
                                            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                                candidates: vec![msym.key.to_canonical_string()],
                                            },
                                        });
                                    } else {
                                        edges.insert(IrEdge::new(
                                            call.enclosing_key.clone(),
                                            msym.key.to_canonical_string(),
                                            RelationKind::Calls,
                                            prov,
                                            rel.to_string(),
                                            call.line,
                                            vec![call.callee_expr.clone()],
                                        ));
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let local_matches: Vec<_> = pf
                .extraction
                .symbols
                .iter()
                .filter(|s| {
                    s.container.is_none() && s.name == call.callee_expr && s.kind != "overload_decl"
                })
                .collect();
            if local_matches.len() > 1 {
                unresolved_references.insert(UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(call.enclosing_key.clone()),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.callee_expr.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget {
                        candidates: local_matches
                            .iter()
                            .map(|s| s.key.to_canonical_string())
                            .collect(),
                    },
                });
            } else if let Some(lsym) = local_matches.first() {
                if lsym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.clone()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.callee_expr.clone(),
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![lsym.key.to_canonical_string()],
                        },
                    });
                } else {
                    edges.insert(IrEdge::new(
                        call.enclosing_key.clone(),
                        lsym.key.to_canonical_string(),
                        RelationKind::Calls,
                        EdgeProvenanceKind::LexicalDirectCall,
                        rel.to_string(),
                        call.line,
                        vec![call.callee_expr.clone()],
                    ));
                }
            } else if let Some(tck) = imported_symbols.get(&call.callee_expr) {
                if let Some((tf, _)) = tck.split_once("::") {
                    if tf != rel {
                        fdeps.insert(tf.to_string());
                    }
                }
                if tsjs_is_ordinal_target(tck, pf, parsed_by_file) {
                    unresolved_references.insert(UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.clone()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.callee_expr.clone(),
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![tck.clone()],
                        },
                    });
                } else {
                    edges.insert(IrEdge::new(
                        call.enclosing_key.clone(),
                        tck.clone(),
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        rel.to_string(),
                        call.line,
                        vec![call.callee_expr.clone()],
                    ));
                }
            }
        }
    }

    fdeps.remove(rel);

    let mut cap = pf.extraction.capability.clone();
    cap.unresolved_references = unresolved_references.len() as u32;
    let has_wildcard = pf.reexports.iter().any(|r| r.is_wildcard);
    let has_unsupported_config = cfg.unsupported_error.is_some();
    let completeness = if ts_js_is_approx(pf, has_unsupported_config) {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    let summary = FileIrSummary {
        rel_path: rel.to_string(),
        module_name: pf.extraction.module_name.clone(),
        content_blake3: pf.content_blake3.clone(),
        body_fp: pf.body_fp.clone(),
        resolution_fp,
        resolution_completeness: completeness,
        has_wildcard_import: has_wildcard,
        parse_error_count: pf.extraction.parse_error_count,
        capability: cap,
    };

    ResolvedTsJsFile {
        summary,
        nodes,
        edges,
        unresolved_references,
        forward_file_deps: fdeps,
        unresolved_waiters,
        probed_targets: probes,
        has_unsupported_config,
    }
}

fn assemble_ts_js_graph(files: &BTreeMap<String, TsJsFileCacheEntry>) -> GraphIr {
    let mut ir = GraphIr::default();
    for (rel, entry) in files {
        ir.files.insert(rel.clone(), entry.resolved.summary.clone());
        for node in &entry.resolved.nodes {
            ir.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.clone()));
        }
        ir.edges.extend(entry.resolved.edges.iter().cloned().map(std::sync::Arc::new));
        ir.unresolved_references
            .extend(entry.resolved.unresolved_references.iter().cloned().map(std::sync::Arc::new));
        ir.dependencies
            .forward_deps
            .insert(rel.clone(), entry.resolved.forward_file_deps.clone());
        for w in &entry.resolved.unresolved_waiters {
            ir.dependencies
                .unresolved_module_waiters
                .entry(w.clone())
                .or_default()
                .insert(rel.clone());
        }
    }
    ir.dependencies.rebuild_from_forward();
    ir
}

mod cache_codec {
    use super::*;
    use crate::ir_cache::{
        completeness_str, decode_rkyv, encode_rkyv, ExportedPartitionFile, FileCapabilityDto,
        FileIrSummaryDto, FingerprintDto, HydratedPartitionFile, IrCacheError, IrEdgeDto,
        IrIdentityStabilityDto, IrNodeDto, ProbedTargetDto, SymbolKeyDto, UnresolvedReferenceDto,
    };
    use crate::ts_js::{TsJsParseStatus, TsJsSymbol, UnrepresentableTsJsSymbol};

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ImportBindingDto {
        local_name: String,
        specifier: String,
        imported_name: Option<String>,
        is_type_only: bool,
        is_require: bool,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ReExportDeclDto {
        specifier: String,
        items: Vec<(String, String)>,
        is_wildcard: bool,
        is_type_only: bool,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct CallSiteDto {
        enclosing_key: String,
        callee_expr: String,
        line: u32,
        local_types: BTreeMap<String, String>,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct DynamicSiteDto {
        enclosing_key: String,
        raw_target: String,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct HeritageSiteDto {
        sub_key: String,
        target_name: String,
        is_implements: bool,
        is_interface_extends: bool,
        line: u32,
    }

    #[derive(Copy, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    enum TsJsParseStatusDto {
        Ok,
        PartialError,
        Failed,
        UnsupportedLanguage,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct TsJsSymbolDto {
        key: SymbolKeyDto,
        name: String,
        container: Option<String>,
        qualified_name: String,
        kind: String,
        start_line: u32,
        end_line: u32,
        header_start_byte: u64,
        decl_start_byte: u64,
        decl_end_byte: u64,
        stmt_end_byte: u64,
        name_start_byte: u64,
        name_end_byte: u64,
        identity_stability: IrIdentityStabilityDto,
        has_parse_error: bool,
        fingerprint: Option<FingerprintDto>,
        docstring: Option<String>,
        is_exported: bool,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct UnrepresentableTsJsSymbolDto {
        raw_name: String,
        container: Option<String>,
        kind: String,
        line: u32,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct TsJsFileExtractionDto {
        rel_path: String,
        module_name: String,
        language: String,
        parse_status: TsJsParseStatusDto,
        parse_error_count: u32,
        symbols: Vec<TsJsSymbolDto>,
        unrepresentable_symbols: Vec<UnrepresentableTsJsSymbolDto>,
        capability: FileCapabilityDto,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ParsedTsJsFileDto {
        extraction: TsJsFileExtractionDto,
        imports: Vec<ImportBindingDto>,
        side_effect_imports: Vec<(String, u32)>,
        reexports: Vec<ReExportDeclDto>,
        exported_names: BTreeMap<String, String>,
        calls: Vec<CallSiteDto>,
        dynamics: Vec<DynamicSiteDto>,
        heritage: Vec<HeritageSiteDto>,
        inferred_returns: BTreeMap<String, String>,
        has_unannotated_factory: bool,
        has_exported_alias: bool,
        content_blake3: String,
        body_fp: String,
        file_resolution_fp: String,
    }

    #[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
    struct ResolvedTsJsFileDto {
        summary: FileIrSummaryDto,
        nodes: Vec<IrNodeDto>,
        edges: Vec<IrEdgeDto>,
        unresolved_references: Vec<UnresolvedReferenceDto>,
        forward_file_deps: Vec<String>,
        unresolved_waiters: Vec<String>,
        probed_targets: Vec<ProbedTargetDto>,
        has_unsupported_config: bool,
    }

    fn encode_parsed(p: &ParsedTsJsFile) -> Result<Vec<u8>, IrCacheError> {
        let dto = ParsedTsJsFileDto {
            extraction: TsJsFileExtractionDto {
                rel_path: p.extraction.rel_path.clone(),
                module_name: p.extraction.module_name.clone(),
                language: p.extraction.language.to_string(),
                parse_status: match p.extraction.parse_status {
                    TsJsParseStatus::Ok => TsJsParseStatusDto::Ok,
                    TsJsParseStatus::PartialError => TsJsParseStatusDto::PartialError,
                    TsJsParseStatus::Failed => TsJsParseStatusDto::Failed,
                    TsJsParseStatus::UnsupportedLanguage => TsJsParseStatusDto::UnsupportedLanguage,
                },
                parse_error_count: p.extraction.parse_error_count,
                symbols: p
                    .extraction
                    .symbols
                    .iter()
                    .map(|s| TsJsSymbolDto {
                        key: (&s.key).into(),
                        name: s.name.clone(),
                        container: s.container.clone(),
                        qualified_name: s.qualified_name.clone(),
                        kind: s.kind.clone(),
                        start_line: s.start_line,
                        end_line: s.end_line,
                        header_start_byte: s.header_start_byte as u64,
                        decl_start_byte: s.decl_start_byte as u64,
                        decl_end_byte: s.decl_end_byte as u64,
                        stmt_end_byte: s.stmt_end_byte as u64,
                        name_start_byte: s.name_start_byte as u64,
                        name_end_byte: s.name_end_byte as u64,
                        identity_stability: s.identity_stability.into(),
                        has_parse_error: s.has_parse_error,
                        fingerprint: s.fingerprint.as_ref().map(Into::into),
                        docstring: s.docstring.clone(),
                        is_exported: s.is_exported,
                    })
                    .collect(),
                unrepresentable_symbols: p
                    .extraction
                    .unrepresentable_symbols
                    .iter()
                    .map(|u| UnrepresentableTsJsSymbolDto {
                        raw_name: u.raw_name.clone(),
                        container: u.container.clone(),
                        kind: u.kind.clone(),
                        line: u.line,
                    })
                    .collect(),
                capability: (&p.extraction.capability).into(),
            },
            imports: p
                .imports
                .iter()
                .map(|i| ImportBindingDto {
                    local_name: i.local_name.clone(),
                    specifier: i.specifier.clone(),
                    imported_name: i.imported_name.clone(),
                    is_type_only: i.is_type_only,
                    is_require: i.is_require,
                    line: i.line,
                })
                .collect(),
            side_effect_imports: p.side_effect_imports.clone(),
            reexports: p
                .reexports
                .iter()
                .map(|r| ReExportDeclDto {
                    specifier: r.specifier.clone(),
                    items: r.items.clone(),
                    is_wildcard: r.is_wildcard,
                    is_type_only: r.is_type_only,
                    line: r.line,
                })
                .collect(),
            exported_names: p.exported_names.clone(),
            calls: p
                .calls
                .iter()
                .map(|c| CallSiteDto {
                    enclosing_key: c.enclosing_key.clone(),
                    callee_expr: c.callee_expr.clone(),
                    line: c.line,
                    local_types: c.local_types.clone(),
                })
                .collect(),
            dynamics: p
                .dynamics
                .iter()
                .map(|d| DynamicSiteDto {
                    enclosing_key: d.enclosing_key.clone(),
                    raw_target: d.raw_target.clone(),
                    line: d.line,
                })
                .collect(),
            heritage: p
                .heritage
                .iter()
                .map(|h| HeritageSiteDto {
                    sub_key: h.sub_key.clone(),
                    target_name: h.target_name.clone(),
                    is_implements: h.is_implements,
                    is_interface_extends: h.is_interface_extends,
                    line: h.line,
                })
                .collect(),
            inferred_returns: p.inferred_returns.clone(),
            has_unannotated_factory: p.has_unannotated_factory,
            has_exported_alias: p.has_exported_alias,
            content_blake3: p.content_blake3.clone(),
            body_fp: p.body_fp.clone(),
            file_resolution_fp: p.file_resolution_fp.clone(),
        };
        encode_rkyv(&dto)
    }

    fn decode_parsed(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ParsedTsJsFile, IrCacheError> {
        let d: ParsedTsJsFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
        let lang_static: &'static str = match d.extraction.language.as_str() {
            "typescript" => "typescript",
            "tsx" => "tsx",
            "javascript" => "javascript",
            "jsx" => "jsx",
            other => {
                return Err(IrCacheError::Integrity(format!(
                    "unknown TS/JS language '{other}'"
                )));
            }
        };
        Ok(ParsedTsJsFile {
            extraction: TsJsFileExtraction {
                rel_path: d.extraction.rel_path,
                module_name: d.extraction.module_name,
                language: lang_static,
                parse_status: match d.extraction.parse_status {
                    TsJsParseStatusDto::Ok => TsJsParseStatus::Ok,
                    TsJsParseStatusDto::PartialError => TsJsParseStatus::PartialError,
                    TsJsParseStatusDto::Failed => TsJsParseStatus::Failed,
                    TsJsParseStatusDto::UnsupportedLanguage => TsJsParseStatus::UnsupportedLanguage,
                },
                parse_error_count: d.extraction.parse_error_count,
                symbols: d
                    .extraction
                    .symbols
                    .into_iter()
                    .map(|s| TsJsSymbol {
                        key: s.key.into(),
                        name: s.name,
                        container: s.container,
                        qualified_name: s.qualified_name,
                        kind: s.kind,
                        start_line: s.start_line,
                        end_line: s.end_line,
                        header_start_byte: s.header_start_byte as usize,
                        decl_start_byte: s.decl_start_byte as usize,
                        decl_end_byte: s.decl_end_byte as usize,
                        stmt_end_byte: s.stmt_end_byte as usize,
                        name_start_byte: s.name_start_byte as usize,
                        name_end_byte: s.name_end_byte as usize,
                        identity_stability: s.identity_stability.into(),
                        has_parse_error: s.has_parse_error,
                        fingerprint: s.fingerprint.map(Into::into),
                        docstring: s.docstring,
                        is_exported: s.is_exported,
                    })
                    .collect(),
                unrepresentable_symbols: d
                    .extraction
                    .unrepresentable_symbols
                    .into_iter()
                    .map(|u| UnrepresentableTsJsSymbol {
                        raw_name: u.raw_name,
                        container: u.container,
                        kind: u.kind,
                        line: u.line,
                    })
                    .collect(),
                capability: d.extraction.capability.into(),
            },
            imports: d
                .imports
                .into_iter()
                .map(|i| ImportBinding {
                    local_name: i.local_name,
                    specifier: i.specifier,
                    imported_name: i.imported_name,
                    is_type_only: i.is_type_only,
                    is_require: i.is_require,
                    line: i.line,
                })
                .collect(),
            side_effect_imports: d.side_effect_imports,
            reexports: d
                .reexports
                .into_iter()
                .map(|r| ReExportDecl {
                    specifier: r.specifier,
                    items: r.items,
                    is_wildcard: r.is_wildcard,
                    is_type_only: r.is_type_only,
                    line: r.line,
                })
                .collect(),
            exported_names: d.exported_names,
            calls: d
                .calls
                .into_iter()
                .map(|c| CallSite {
                    enclosing_key: c.enclosing_key,
                    callee_expr: c.callee_expr,
                    line: c.line,
                    local_types: c.local_types,
                })
                .collect(),
            dynamics: d
                .dynamics
                .into_iter()
                .map(|x| DynamicSite {
                    enclosing_key: x.enclosing_key,
                    raw_target: x.raw_target,
                    line: x.line,
                })
                .collect(),
            heritage: d
                .heritage
                .into_iter()
                .map(|h| HeritageSite {
                    sub_key: h.sub_key,
                    target_name: h.target_name,
                    is_implements: h.is_implements,
                    is_interface_extends: h.is_interface_extends,
                    line: h.line,
                })
                .collect(),
            inferred_returns: d.inferred_returns,
            has_unannotated_factory: d.has_unannotated_factory,
            has_exported_alias: d.has_exported_alias,
            content_blake3: d.content_blake3,
            body_fp: d.body_fp,
            file_resolution_fp: d.file_resolution_fp,
        })
    }

    fn encode_resolved(r: &ResolvedTsJsFile) -> Result<Vec<u8>, IrCacheError> {
        let dto = ResolvedTsJsFileDto {
            summary: (&r.summary).into(),
            nodes: r.nodes.iter().map(Into::into).collect(),
            edges: r.edges.iter().map(Into::into).collect(),
            unresolved_references: r.unresolved_references.iter().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter().cloned().collect(),
            unresolved_waiters: r.unresolved_waiters.iter().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
            has_unsupported_config: r.has_unsupported_config,
        };
        encode_rkyv(&dto)
    }

    fn decode_resolved(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ResolvedTsJsFile, IrCacheError> {
        let d: ResolvedTsJsFileDto = decode_rkyv(bytes, max_blob, max_total, acc)?;
        Ok(ResolvedTsJsFile {
            summary: d.summary.into(),
            nodes: d.nodes.into_iter().map(Into::into).collect(),
            edges: d.edges.into_iter().map(Into::into).collect(),
            unresolved_references: d.unresolved_references.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
            has_unsupported_config: d.has_unsupported_config,
        })
    }

    impl TsJsGraphBuilder {
        pub(crate) fn export_cache_entries(
            &self,
        ) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
            let mut out = Vec::with_capacity(self.files.len());
            for (rel_path, entry) in &self.files {
                let p = &entry.parsed;
                let r = &entry.resolved;
                let has_wildcard = p.reexports.iter().any(|re| re.is_wildcard);
                out.push(ExportedPartitionFile {
                    rel_path: rel_path.clone(),
                    partition: "ts_js",
                    content_blake3: p.content_blake3.clone(),
                    body_fp: p.body_fp.clone(),
                    file_resolution_fp: p.file_resolution_fp.clone(),
                    resolution_fp: r.summary.resolution_fp.clone(),
                    resolution_completeness: completeness_str(r.summary.resolution_completeness),
                    parse_status: p.extraction.parse_status.as_str().to_string(),
                    parse_error_count: p.extraction.parse_error_count,
                    has_wildcard_import: has_wildcard,
                    parsed_payload: encode_parsed(p)?,
                    resolved_payload: encode_resolved(r)?,
                    forward_file_deps: r.forward_file_deps.clone(),
                    unresolved_waiter_keys: r.unresolved_waiters.clone(),
                });
            }
            Ok(out)
        }

        pub(crate) fn from_hydrated_entries(
            entries: &[&HydratedPartitionFile],
            manifests: BTreeMap<String, Vec<u8>>,
            max_blob: usize,
            max_total: usize,
            decoded_acc: &mut usize,
        ) -> Result<Self, IrCacheError> {
            let mut norm_manifests = BTreeMap::new();
            for (p, b) in manifests {
                let np = normalize_ts_js_rel_path(&p);
                if is_ts_js_manifest(&np) {
                    norm_manifests.insert(np, b);
                }
            }
            let effective_manifest_fp = compute_effective_ts_js_manifest_fp(&norm_manifests);
            let mut files = BTreeMap::new();
            for h in entries {
                if h.partition != "ts_js" {
                    return Err(IrCacheError::IncompatiblePartition(format!(
                        "hydrated ts_js entry '{}' has partition '{}'",
                        h.rel_path, h.partition
                    )));
                }
                let parsed = decode_parsed(&h.parsed_payload, max_blob, max_total, decoded_acc)?;
                let resolved =
                    decode_resolved(&h.resolved_payload, max_blob, max_total, decoded_acc)?;
                let dialect = crate::ts_js::TsJsDialect::from_rel_path(&h.rel_path);
                let expected_file_res_fp = compute_ts_js_file_resolution_fp(
                    &parsed.extraction,
                    &parsed.exported_names,
                    &parsed.inferred_returns,
                    &parsed.imports,
                    &parsed.side_effect_imports,
                    &parsed.reexports,
                    &parsed.heritage,
                    parsed.has_unannotated_factory,
                    parsed.has_exported_alias,
                );
                let expected_res_fp =
                    framed_blake3_128_pair(&expected_file_res_fp, &effective_manifest_fp);
                if parsed.file_resolution_fp != expected_file_res_fp
                    || h.file_resolution_fp != expected_file_res_fp
                    || resolved.summary.resolution_fp != expected_res_fp
                    || h.resolution_fp != expected_res_fp
                {
                    return Err(IrCacheError::IncompatiblePartition(format!(
                        "stale or mismatched ts_js cache fingerprint for '{}'",
                        h.rel_path
                    )));
                }
                let Some(dialect) = dialect else {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated ts_js path '{}' has unsupported dialect",
                        h.rel_path
                    )));
                };
                if h.rel_path != normalize_ts_js_rel_path(&h.rel_path)
                    || parsed.extraction.language != dialect.language_name()
                    || parsed.extraction.rel_path != h.rel_path
                    || resolved.summary.rel_path != h.rel_path
                    || parsed.content_blake3 != h.content_blake3
                    || resolved.summary.content_blake3 != h.content_blake3
                    || parsed.body_fp != h.body_fp
                    || resolved.summary.body_fp != h.body_fp
                    || parsed.extraction.parse_status.as_str() != h.parse_status
                    || parsed.extraction.parse_error_count != h.parse_error_count
                    || resolved.forward_file_deps != h.expected_file_deps
                    || resolved.unresolved_waiters != h.expected_waiter_keys
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated ts_js metadata mismatch for '{}'",
                        h.rel_path
                    )));
                }
                let expected_wildcard = parsed.reexports.iter().any(|r| r.is_wildcard);
                let expected_completeness =
                    if ts_js_is_approx(&parsed, resolved.has_unsupported_config) {
                        IrResolutionCompleteness::ConservativeApproximate
                    } else {
                        IrResolutionCompleteness::Complete
                    };
                if h.has_wildcard_import != expected_wildcard
                    || resolved.summary.has_wildcard_import != expected_wildcard
                    || resolved.summary.resolution_completeness != expected_completeness
                    || completeness_str(resolved.summary.resolution_completeness)
                        != h.resolution_completeness
                    || resolved.summary.module_name != parsed.extraction.module_name
                    || resolved.summary.parse_error_count != parsed.extraction.parse_error_count
                    || resolved.summary.capability.language != parsed.extraction.capability.language
                    || resolved.summary.capability.analysis_tier
                        != parsed.extraction.capability.analysis_tier
                    || resolved.summary.capability.parse_status
                        != parsed.extraction.capability.parse_status
                    || resolved.summary.capability.symbol_resolution
                        != parsed.extraction.capability.symbol_resolution
                    || resolved.summary.capability.call_graph
                        != parsed.extraction.capability.call_graph
                    || resolved.summary.capability.unresolved_references as usize
                        != resolved.unresolved_references.len()
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated ts_js summary/completeness mismatch for '{}'",
                        h.rel_path
                    )));
                }
                let expected_prefix = format!("{}::", h.rel_path);
                for n in &resolved.nodes {
                    if n.file_path != h.rel_path || !n.canonical_key.starts_with(&expected_prefix) {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated ts_js node ownership mismatch for '{}': '{}'",
                            h.rel_path, n.canonical_key
                        )));
                    }
                }
                for e in &resolved.edges {
                    if e.provenance.site_file != h.rel_path || !e.src.starts_with(&expected_prefix)
                    {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated ts_js edge ownership mismatch for '{}': '{}' -> '{}'",
                            h.rel_path, e.src, e.dst
                        )));
                    }
                }
                for u in &resolved.unresolved_references {
                    if u.file != h.rel_path {
                        return Err(IrCacheError::Integrity(format!(
                            "hydrated ts_js unresolved ownership mismatch for '{}': '{}'",
                            h.rel_path, u.file
                        )));
                    }
                }
                files.insert(
                    h.rel_path.clone(),
                    TsJsFileCacheEntry { parsed, resolved },
                );
            }
            let graph = assemble_ts_js_graph(&files);
            graph.validate_invariants()?;
            Ok(Self {
                files,
                manifests: norm_manifests,
                graph,
            })
        }
    }
}
