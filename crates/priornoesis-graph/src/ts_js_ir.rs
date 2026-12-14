use crate::compact_ir::PartitionEdge;
use crate::export_index::{FileExportSummaries, SummaryLookup};
use crate::partition_driver::{CompactResolverRows, ResolverKeys, ResolverOutputAdmission, ResolverRows};
use crate::resource::{
    allocate_admitted_vec, AdmissionGuard, BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    framed_blake3_128_pair, hash_frame, union_dependency_index, verify_p1_ir_01_postcondition,
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, IncrementalUpdateReport,
    InvalidationReason, IrInvariantError, IrResolutionCompleteness,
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

enum JsonVal {
    Null,
    Bool(bool),
    Num,
    Str(JsonText),
    Arr(JsonRows<JsonVal>),
    Obj(JsonRows<(JsonText, JsonVal)>),
}

struct JsonText {
    value: String,
    _admission: Option<AdmissionGuard>,
}

impl JsonText {
    fn move_value(&mut self, owner: &mut ConfigStorage<'_>) -> String {
        owner.retain(self._admission.take());
        std::mem::take(&mut self.value)
    }
}

enum JsonRows<T> {
    Ordinary(Vec<T>),
    Admitted(BudgetedVec<T>),
}

impl<T> JsonRows<T> {
    fn new(governor: Option<&ResourceGovernor>, resource: &'static str) -> Result<Self, ResourceBudgetError> {
        if let Some(governor) = governor {
            return Ok(Self::Admitted(governor.budgeted_vec(
                CapacityClass::TransientWorking, "compact-builder", resource,
            )?));
        }
        Ok(Self::Ordinary(Vec::new()))
    }

    fn as_slice(&self) -> &[T] {
        match self {
            Self::Ordinary(rows) => rows,
            Self::Admitted(rows) => rows.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Ordinary(rows) => rows,
            Self::Admitted(rows) => rows.as_mut_slice(),
        }
    }

    fn insert(&mut self, index: usize, row: T) -> Result<(), ResourceBudgetError> {
        match self {
            Self::Ordinary(rows) => {
                rows.insert(index, row);
                Ok(())
            }
            Self::Admitted(rows) => rows.try_insert(index, row),
        }
    }
}

impl JsonRows<(JsonText, JsonVal)> {
    fn position(&self, key: &str) -> Result<usize, usize> {
        self.as_slice().binary_search_by(|(name, _)| name.value.as_str().cmp(key))
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.position(key).ok().map(|index| &self.as_slice()[index].1)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut JsonVal> {
        self.position(key).ok().map(|index| &mut self.as_mut_slice()[index].1)
    }

    fn put(&mut self, key: JsonText, value: JsonVal) -> Result<(), ResourceBudgetError> {
        match self.position(&key.value) {
            Ok(index) => {
                self.as_mut_slice()[index].1 = value;
                Ok(())
            }
            Err(index) => self.insert(index, (key, value)),
        }
    }
}

enum JsonConfigError {
    Syntax(String),
    Resource(ResourceBudgetError),
}

impl From<String> for JsonConfigError {
    fn from(error: String) -> Self {
        Self::Syntax(error)
    }
}

impl From<ResourceBudgetError> for JsonConfigError {
    fn from(error: ResourceBudgetError) -> Self {
        Self::Resource(error)
    }
}

fn json_bytes(
    governor: Option<&ResourceGovernor>, capacity: usize, resource: &'static str,
) -> Result<(Vec<u8>, Option<AdmissionGuard>), ResourceBudgetError> {
    const PHASE: &str = "compact-builder";
    if let Some(governor) = governor {
        let reservation = governor.clone().try_admit_guard(
            CapacityClass::TransientWorking, PHASE, resource, capacity as u64,
        )?;
        let bytes = allocate_admitted_vec(capacity, PHASE, resource)?;
        return Ok((bytes, Some(reservation)));
    }
    Ok((Vec::with_capacity(capacity), None))
}

fn parse_jsonc(
    input: &str, allow_comments: bool, allow_trailing_commas: bool,
    governor: Option<&ResourceGovernor>,
) -> Result<JsonVal, JsonConfigError> {
    let bytes = input.as_bytes();
    let (mut cleaned, _admission) = if allow_comments {
        json_bytes(governor, bytes.len(), "ts-js-json-comments")?
    } else {
        (Vec::new(), None)
    };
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
                    return Err(JsonConfigError::Syntax("unterminated block comment".to_string()));
                }
                i += 2;
                cleaned.push(b' ');
            } else {
                cleaned.push(bytes[i]);
                i += 1;
            }
        }
    }

    let parsed = if allow_comments { cleaned.as_slice() } else { bytes };
    let parsed = std::str::from_utf8(parsed).map_err(|_| "invalid utf-8 in json".to_string())?;
    let mut p = JsonParser {
        b: parsed.as_bytes(),
        pos: 0,
        allow_trailing_commas,
        governor,
    };
    p.skip_ws();
    let val = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err(JsonConfigError::Syntax("trailing characters after json".to_string()));
    }
    Ok(val)
}

struct JsonParser<'a, 'g> {
    b: &'a [u8],
    pos: usize,
    allow_trailing_commas: bool,
    governor: Option<&'g ResourceGovernor>,
}

impl JsonParser<'_, '_> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, JsonConfigError> {
        if depth > 64 {
            return Err(JsonConfigError::Syntax("json nesting depth exceeded".to_string()));
        }
        self.skip_ws();
        let Some(&ch) = self.b.get(self.pos) else {
            return Err(JsonConfigError::Syntax("unexpected EOF".to_string()));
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
                    return Err(JsonConfigError::Syntax("invalid number".to_string()));
                }
                Ok(JsonVal::Num)
            }
            _ => Err(JsonConfigError::Syntax(format!("unexpected byte '{}' at {}", ch as char, self.pos))),
        }
    }

    fn parse_str(&mut self) -> Result<JsonText, JsonConfigError> {
        let Some(governor) = self.governor else {
            let mut value = String::new();
            self.scan_str(|character| {
                value.push(character);
                Ok(())
            })?;
            return Ok(JsonText { value, _admission: None });
        };
        let start = self.pos;
        let mut width = 0usize;
        self.scan_str(|character| {
            width = crate::partition_driver::add_work(width, character.len_utf8(), "ts-js-json-text")?;
            Ok(())
        })?;
        let (bytes, admission) = json_bytes(Some(governor), width, "ts-js-json-text")?;
        let mut value = String::from_utf8(bytes).expect("empty admitted JSON string");
        self.pos = start;
        self.scan_str(|character| {
            value.push(character);
            Ok(())
        })?;
        Ok(JsonText { value, _admission: admission })
    }

    fn scan_str(
        &mut self, mut emit: impl FnMut(char) -> Result<(), ResourceBudgetError>,
    ) -> Result<(), JsonConfigError> {
        self.pos += 1; // Opening quote.
        while self.pos < self.b.len() {
            let ch = self.b[self.pos];
            if ch == b'"' {
                self.pos += 1;
                return Ok(());
            }
            if ch == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.b.get(self.pos) else {
                    return Err(JsonConfigError::Syntax("unterminated escape".to_string()));
                };
                match esc {
                    b'"' => emit('"')?,
                    b'\\' => emit('\\')?,
                    b'/' => emit('/')?,
                    b'n' => emit('\n')?,
                    b'r' => emit('\r')?,
                    b't' => emit('\t')?,
                    _ => emit(esc as char)?,
                }
                self.pos += 1;
            } else {
                let s = std::str::from_utf8(&self.b[self.pos..])
                    .map_err(|_| "invalid utf8 in string".to_string())?;
                let c = s.chars().next().ok_or_else(|| JsonConfigError::Syntax("eof".to_string()))?;
                emit(c)?;
                self.pos += c.len_utf8();
            }
        }
        Err(JsonConfigError::Syntax("unterminated string".to_string()))
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, JsonConfigError> {
        self.pos += 1; // '['
        let mut items = JsonRows::new(self.governor, "ts-js-json-array-rows")?;
        loop {
            self.skip_ws();
            if self.b.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(JsonVal::Arr(items));
            }
            items.insert(items.as_slice().len(), self.parse_val(depth)?)?;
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
                _ => return Err(JsonConfigError::Syntax("expected ',' or ']'".to_string())),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, JsonConfigError> {
        self.pos += 1; // '{'
        let mut map = JsonRows::new(self.governor, "ts-js-json-object-rows")?;
        loop {
            self.skip_ws();
            if self.b.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(JsonVal::Obj(map));
            }
            if self.b.get(self.pos) != Some(&b'"') {
                return Err(JsonConfigError::Syntax("expected string key".to_string()));
            }
            let k = self.parse_str()?;
            self.skip_ws();
            if self.b.get(self.pos) != Some(&b':') {
                return Err(JsonConfigError::Syntax("expected ':'".to_string()));
            }
            self.pos += 1;
            let v = self.parse_val(depth)?;
            map.put(k, v)?;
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
                _ => return Err(JsonConfigError::Syntax("expected ',' or '}'".to_string())),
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

struct BuiltConfig {
    value: TsJsConfig,
    staged: Option<AdmissionGuard>,
}

struct ConfigStorage<'a> {
    governor: Option<&'a ResourceGovernor>,
    staged: Option<AdmissionGuard>,
}

impl ConfigStorage<'_> {
    fn retain(&mut self, pending: Option<AdmissionGuard>) {
        if let Some(pending) = pending {
            match &mut self.staged {
                Some(owner) => owner.absorb(pending),
                None => self.staged = Some(pending),
            }
        }
    }

    fn rows<T>(&mut self, count: usize, resource: &'static str) -> Result<Vec<T>, ResourceBudgetError> {
        let (rows, reservation) = config_rows(self.governor, count, resource)?;
        self.retain(reservation);
        Ok(rows)
    }
}

fn config_rows<T>(
    governor: Option<&ResourceGovernor>, count: usize, resource: &'static str,
) -> Result<(Vec<T>, Option<AdmissionGuard>), ResourceBudgetError> {
    let Some(governor) = governor else { return Ok((Vec::new(), None)) };
    let reservation = crate::partition_driver::admit_working_set(
        &mut governor.clone(), resource, &[(count, std::mem::size_of::<T>())],
    )?;
    let rows = allocate_admitted_vec(count, "compact-builder", resource)?;
    Ok((rows, Some(reservation)))
}

fn config_text<'a>(
    governor: Option<&ResourceGovernor>, parts: impl Iterator<Item = &'a str> + Clone, resource: &'static str,
) -> Result<JsonText, ResourceBudgetError> {
    let width = parts.clone().try_fold(0, |len, part| {
        crate::partition_driver::add_work(len, part.len(), resource)
    })?;
    let (mut bytes, admission) = json_bytes(governor, width, resource)?;
    for part in parts {
        bytes.extend_from_slice(part.as_bytes());
    }
    Ok(JsonText { value: String::from_utf8(bytes).expect("copied UTF-8 configuration text"), _admission: admission })
}

trait TsJsSourcePaths {
    fn path_parts(&self, parts: &[&str]) -> Option<&str>;

    fn contains(&self, path: &str) -> bool {
        self.path_parts(&[path]).is_some()
    }
}

impl TsJsSourcePaths for BTreeSet<String> {
    fn path_parts(&self, parts: &[&str]) -> Option<&str> {
        match parts {
            [path] => self.get(*path).map(String::as_str),
            _ => self.get(&parts.concat()).map(String::as_str),
        }
    }
}

impl TsJsSourcePaths for FileExportSummaries<TsJsConfig> {
    fn path_parts(&self, parts: &[&str]) -> Option<&str> {
        self.get_path_parts(parts)
    }
}

fn normalized_rel_segments<'a>(
    mut parts: Vec<&'a str>, base: impl Iterator<Item = &'a str>, relative: impl Iterator<Item = &'a str>,
) -> Option<Vec<&'a str>> {
    parts.extend(base);
    for segment in relative {
        match segment {
            "" | "." => {},
            ".." => { parts.pop()?; }
            _ => parts.push(segment),
        }
    }
    Some(parts)
}

fn joined_path(
    dir: &str, spec: &str, governor: Option<&ResourceGovernor>,
    segment_resource: &'static str, text_resource: &'static str,
) -> Result<Option<JsonText>, ResourceBudgetError> {
    let base = dir.split('/').filter(|segment| !segment.is_empty());
    let relative = spec.split(['/', '\\']);
    let capacity = crate::partition_driver::add_work(base.clone().count(), relative.clone().count(), segment_resource)?;
    let (storage, admission) = config_rows(governor, capacity, segment_resource)?;
    let text = if let Some(segments) = normalized_rel_segments(storage, base, relative) {
        let parts = segments.iter().enumerate().flat_map(|(index, &segment)| {
            [if index == 0 { "" } else { "/" }, segment]
        });
        Some(config_text(governor, parts, text_resource)?)
    } else {
        None
    };
    drop(admission);
    Ok(text)
}

fn build_config_for_file(rel_path: &str, manifests: &BTreeMap<String, Vec<u8>>) -> TsJsConfig {
    build_config_for_file_with(rel_path, |path| manifests.get(path).map(Vec::as_slice), None)
        .expect("ordinary TS/JS configuration has no resource governor")
        .value
}

fn build_config_for_file_with<'a>(
    rel_path: &str,
    manifest: impl Fn(&str) -> Option<&'a [u8]>,
    governor: Option<&ResourceGovernor>,
) -> Result<BuiltConfig, ResourceBudgetError> {
    let governor = governor.filter(|governor| governor.uses_exact_vec_layouts());
    let mut storage = ConfigStorage { governor, staged: None };
    let mut cur_dir = rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut ts_path = None;
    let mut ts_dir = "";
    let mut pkg_path = None;
    let mut unsupported = None;
    const DIAGNOSTIC: &str = "ts-js-config-diagnostic";
    let diagnostic = |parts: &[&str]| config_text(governor, parts.iter().copied(), DIAGNOSTIC).map(Some);

    loop {
        let separator = if cur_dir.is_empty() { "" } else { "/" };
        let candidate = |name| config_text(
            governor, [cur_dir, separator, name].into_iter(), "ts-js-config-lookup-path",
        );
        if ts_path.is_none() {
            let ts_cand = candidate("tsconfig.json")?;
            let js_cand = candidate("jsconfig.json")?;
            let has_ts = manifest(&ts_cand.value).is_some();
            let has_js = manifest(&js_cand.value).is_some();
            if has_ts && has_js {
                unsupported = diagnostic(&["conflicting tsconfig.json and jsconfig.json in '", cur_dir, "'"])?;
                break;
            } else if has_ts || has_js {
                ts_dir = cur_dir;
                ts_path = Some(if has_ts { ts_cand } else { js_cand });
            }
        }
        if pkg_path.is_none() {
            let pkg_cand = candidate("package.json")?;
            if manifest(&pkg_cand.value).is_some() {
                pkg_path = Some(pkg_cand);
            }
        }
        if cur_dir.is_empty() {
            break;
        }
        cur_dir = cur_dir.rsplit_once('/').map_or("", |(dir, _)| dir);
    }

    let mut cfg = TsJsConfig {
        module_resolution: None,
        base_url: None,
        config_dir: config_text(governor, [ts_dir].into_iter(), "ts-js-config-retained-path")?
            .move_value(&mut storage),
        paths: Vec::new(),
        package_type_module: false,
        has_package_exports_or_imports: false,
        unsupported_error: None,
    };

    if let Some(pk) = pkg_path.as_ref().map(|path| path.value.as_str()) {
        if let Some(bytes) = manifest(pk) {
            match std::str::from_utf8(bytes)
                .map_err(|_| JsonConfigError::Syntax("non-utf8 package.json".to_string()))
                .and_then(|s| parse_jsonc(s, false, false, governor))
            {
                Ok(JsonVal::Obj(obj)) => {
                    if let Some(JsonVal::Str(t)) = obj.get("type") {
                        if t.value == "module" {
                            cfg.package_type_module = true;
                        }
                    }
                    if obj.get("exports").is_some() || obj.get("imports").is_some() {
                        cfg.has_package_exports_or_imports = true;
                    }
                }
                Ok(_) => {
                    unsupported = diagnostic(&["invalid package.json object in ", pk])?;
                }
                Err(JsonConfigError::Resource(error)) => return Err(error),
                Err(JsonConfigError::Syntax(e)) => {
                    unsupported = diagnostic(&["invalid package.json in ", pk, ": ", &e])?;
                }
            }
        }
    }

    if let Some(tp) = ts_path.as_ref().map(|path| path.value.as_str()) {
        if let Some(bytes) = manifest(tp) {
            match std::str::from_utf8(bytes)
                .map_err(|_| JsonConfigError::Syntax("non-utf8 tsconfig".to_string()))
                .and_then(|s| parse_jsonc(s, true, true, governor))
            {
                Ok(JsonVal::Obj(mut obj)) => {
                    if obj.get("extends").is_some() {
                        unsupported = diagnostic(&["unsupported tsconfig extends in ", tp])?;
                    }
                    if let Some(JsonVal::Obj(co)) = obj.get_mut("compilerOptions") {
                        if let Some(JsonVal::Str(mr)) = co.get_mut("moduleResolution") {
                            if ["nodenext", "node16", "bundler", "node", "node10"]
                                .iter().any(|supported| supported.eq_ignore_ascii_case(&mr.value))
                            {
                                mr.value.make_ascii_lowercase();
                                cfg.module_resolution = Some(mr.move_value(&mut storage));
                            } else {
                                unsupported = diagnostic(&["unsupported moduleResolution '", &mr.value, "'"])?;
                            }
                        }
                        if let Some(JsonVal::Str(bu)) = co.get("baseUrl") {
                            cfg.base_url = joined_path(&cfg.config_dir, &bu.value, governor,
                                "ts-js-config-base-url-segments", "ts-js-config-retained-path",
                            )?.map(|mut path| path.move_value(&mut storage));
                        }
                        if let Some(JsonVal::Obj(paths_obj)) = co.get_mut("paths") {
                            cfg.paths = storage.rows(paths_obj.as_slice().len(), "ts-js-config-pattern-rows")?;
                            for (pat, target_val) in paths_obj.as_mut_slice() {
                                if pat.value.matches('*').count() > 1 {
                                    unsupported = diagnostic(&["multi-wildcard tsconfig path '", &pat.value, "'"])?;
                                    break;
                                }
                                if let JsonVal::Arr(arr) = target_val {
                                    let mut targets = storage.rows(arr.as_slice().len(), "ts-js-config-target-rows")?;
                                    for item in arr.as_mut_slice() {
                                        if let JsonVal::Str(ts) = item {
                                            if ts.value.matches('*').count() > 1 {
                                                unsupported = diagnostic(&["multi-wildcard tsconfig path target '", &ts.value, "'"])?;
                                                break;
                                            }
                                            targets.push(ts.move_value(&mut storage));
                                        }
                                    }
                                    cfg.paths.push((pat.move_value(&mut storage), targets));
                                }
                            }
                        }
                    }
                }
                Ok(_) => {
                    unsupported = diagnostic(&["invalid tsconfig object in ", tp])?;
                }
                Err(JsonConfigError::Resource(error)) => return Err(error),
                Err(JsonConfigError::Syntax(e)) => {
                    unsupported = diagnostic(&["invalid tsconfig in ", tp, ": ", &e])?;
                }
            }
        }
    }

    cfg.unsupported_error = unsupported.map(|mut error| error.move_value(&mut storage));
    Ok(BuiltConfig { value: cfg, staged: storage.staged })
}

fn determine_profile(rel_path: &str, cfg: &TsJsConfig, is_require: bool) -> TsJsResolutionProfile {
    if is_require {
        return TsJsResolutionProfile::CommonJs;
    }
    let extension = rel_path.rsplit_once('.').map_or("", |(_, extension)| extension);
    if extension.eq_ignore_ascii_case("mts") || extension.eq_ignore_ascii_case("mjs") {
        return TsJsResolutionProfile::NodeNextEsm;
    }
    if extension.eq_ignore_ascii_case("cts") || extension.eq_ignore_ascii_case("cjs") {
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
    probes: &mut Option<BTreeSet<ProbedTarget>>,
    specifier: &str,
    path: &str,
    outcome: ProbeOutcome,
) {
    if let Some(probes) = probes {
        probes.insert(ProbedTarget {
            specifier: specifier.to_string(),
            probed_rel_path: path.to_string(),
            outcome,
        });
    }
}

struct StemHits<'a> {
    paths: [&'a str; 9],
    len: usize,
}

impl<'a> StemHits<'a> {
    fn new() -> Self { Self { paths: [""; 9], len: 0 } }

    fn push(&mut self, path: &'a str) {
        self.paths[self.len] = path;
        self.len += 1;
    }

    fn as_slice(&self) -> &[&'a str] { &self.paths[..self.len] }

    fn sort(&mut self) { self.paths[..self.len].sort_unstable(); }
}

fn probe_extension<'a>(
    specifier: &str, parts: &[&str], source_set: &'a dyn TsJsSourcePaths,
    probes: &mut Option<BTreeSet<ProbedTarget>>,
) -> Option<&'a str> {
    let path = source_set.path_parts(parts);
    if path.is_none() {
        if let Some(probes) = probes {
            probes.insert(ProbedTarget {
                specifier: specifier.to_owned(),
                probed_rel_path: parts.concat(),
                outcome: ProbeOutcome::Negative,
            });
        }
    }
    path
}

fn probe_bundler_stem<'a>(
    specifier: &str, stem: &str, source_set: &'a dyn TsJsSourcePaths,
    probes: &mut Option<BTreeSet<ProbedTarget>>,
) -> StemHits<'a> {
    const TS_EXTS: [&str; 5] = [".ts", ".tsx", ".d.ts", ".mts", ".cts"];
    const JS_EXTS: [&str; 4] = [".js", ".jsx", ".mjs", ".cjs"];

    let mut hits = StemHits::new();
    if let Some(path) = probe_extension(specifier, &[stem], source_set, probes) {
        hits.push(path);
        record_probe(probes, specifier, path, ProbeOutcome::Positive);
        return hits;
    }
    for middle in ["", "/index"] {
        for extension in TS_EXTS {
            if let Some(path) = probe_extension(specifier, &[stem, middle, extension], source_set, probes) {
                hits.push(path);
            }
        }
        let ts_count = hits.len;
        for extension in JS_EXTS {
            if let Some(path) = probe_extension(specifier, &[stem, middle, extension], source_set, probes) {
                hits.push(path);
            }
        }
        if hits.len != 0 {
            if ts_count > 0 && ts_count < hits.len {
                hits.sort();
            }
            record_hits(probes, specifier, hits.as_slice());
            break;
        }
    }
    hits
}

fn record_hits(probes: &mut Option<BTreeSet<ProbedTarget>>, specifier: &str, hits: &[&str]) {
    for path in hits {
        let outcome = if hits.len() == 1 { ProbeOutcome::Positive } else { ProbeOutcome::Rejected };
        record_probe(probes, specifier, path, outcome);
    }
}

struct ResolvedSpecifier {
    value: SpecResolveResult,
    _admission: Option<AdmissionGuard>,
}

impl ConfigStorage<'_> {
    fn specifier_result(&mut self, hits: &[&str]) -> Result<SpecResolveResult, ResourceBudgetError> {
        const TEXT: &str = "ts-js-specifier-candidate-text";
        Ok(match hits {
            [] => SpecResolveResult::Unresolved(UnresolvedRefReason::ExternalOrMissingModule),
            [path] => SpecResolveResult::Resolved(
                config_text(self.governor, [*path].into_iter(), TEXT)?.move_value(self),
            ),
            _ => {
                let mut candidates = self.rows(hits.len(), "ts-js-specifier-candidate-rows")?;
                for &path in hits {
                    candidates.push(config_text(self.governor, [path].into_iter(), TEXT)?.move_value(self));
                }
                SpecResolveResult::Unresolved(UnresolvedRefReason::AmbiguousTarget { candidates })
            }
        })
    }

    fn unsupported_specifier(&mut self, parts: &[&str]) -> Result<SpecResolveResult, ResourceBudgetError> {
        let mut text = config_text(self.governor, parts.iter().copied(), "ts-js-specifier-diagnostic")?;
        Ok(SpecResolveResult::Unresolved(UnresolvedRefReason::UnsupportedBuildConfig {
            detail: text.move_value(self),
        }))
    }
}

fn resolve_module_specifier(
    importer_path: &str,
    specifier: &str,
    is_require: bool,
    source_set: &dyn TsJsSourcePaths,
    cfg: &TsJsConfig,
    probes: &mut Option<BTreeSet<ProbedTarget>>,
    governor: Option<&ResourceGovernor>,
) -> Result<ResolvedSpecifier, ResourceBudgetError> {
    let mut storage = ConfigStorage { governor, staged: None };
    let value = resolve_specifier_inner(importer_path, specifier, is_require, source_set, cfg, probes, &mut storage)?;
    Ok(ResolvedSpecifier { value, _admission: storage.staged })
}

fn resolve_specifier_inner(
    importer_path: &str,
    specifier: &str,
    is_require: bool,
    source_set: &dyn TsJsSourcePaths,
    cfg: &TsJsConfig,
    probes: &mut Option<BTreeSet<ProbedTarget>>,
    storage: &mut ConfigStorage<'_>,
) -> Result<SpecResolveResult, ResourceBudgetError> {
    if let Some(ref detail) = cfg.unsupported_error {
        return storage.unsupported_specifier(&[detail]);
    }
    let profile = determine_profile(importer_path, cfg, is_require);
    let is_ts_importer = TsJsDialect::from_rel_path(importer_path)
        .is_some_and(|d| d != TsJsDialect::JavaScript);
    let governor = storage.governor;
    const SEGMENTS: &str = "ts-js-specifier-path-segments";
    const TEXT: &str = "ts-js-specifier-lookup-text";

    if specifier.starts_with("./") || specifier.starts_with("../") || specifier == "." || specifier == ".." {
        let directory = importer_path.rsplit_once('/').map_or("", |(dir, _)| dir);
        let Some(joined) = joined_path(directory, specifier, governor, SEGMENTS, TEXT)? else {
            return storage.specifier_result(&[]);
        };
        let joined = joined.value.as_str();
        if profile == TsJsResolutionProfile::CommonJs {
            if joined.ends_with(".mjs") || joined.ends_with(".mts") {
                return storage.unsupported_specifier(&["CJS require cannot resolve ESM .mjs/.mts"]);
            }
            if let Some(path) = probe_extension(specifier, &[joined], source_set, probes) {
                record_hits(probes, specifier, &[path]);
                return storage.specifier_result(&[path]);
            }
            if !joined.rsplit('/').next().unwrap_or("").contains('.') {
                const CJS_PROBES: &[&str] = &[
                    ".cjs", ".js", ".cts", ".ts", "/index.cjs", "/index.js", "/index.cts", "/index.ts",
                ];
                for extension in CJS_PROBES {
                    if let Some(path) = probe_extension(specifier, &[joined, extension], source_set, probes) {
                        record_hits(probes, specifier, &[path]);
                        return storage.specifier_result(&[path]);
                    }
                }
            }
            return storage.specifier_result(&[]);
        }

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

        if let Some((stem, ts_extensions)) = js_sub_exts {
            let js_path = probe_extension(specifier, &[joined], source_set, probes);
            let mut hits = StemHits::new();
            if is_ts_importer {
                for extension in ts_extensions {
                    if let Some(path) = probe_extension(specifier, &[stem, extension], source_set, probes) {
                        hits.push(path);
                    }
                }
            }
            if let Some(path) = js_path {
                hits.push(path);
                if hits.len > 1 {
                    hits.sort();
                }
            }
            record_hits(probes, specifier, hits.as_slice());
            return storage.specifier_result(hits.as_slice());
        }

        if [".ts", ".tsx", ".d.ts", ".mts", ".cts", ".d.mts", ".d.cts"].iter().any(|ext| joined.ends_with(ext)) {
            if let Some(path) = probe_extension(specifier, &[joined], source_set, probes) {
                record_hits(probes, specifier, &[path]);
                return storage.specifier_result(&[path]);
            }
            return storage.specifier_result(&[]);
        }

        if profile == TsJsResolutionProfile::NodeNextEsm {
            return storage.unsupported_specifier(&[
                "extensionless relative import '", specifier, "' forbidden in NodeNext ESM",
            ]);
        }
        let hits = probe_bundler_stem(specifier, joined, source_set, probes);
        return storage.specifier_result(hits.as_slice());
    }

    if cfg.has_package_exports_or_imports {
        return storage.unsupported_specifier(&[
            "package.json exports/imports conditional map unsupported for '", specifier, "'",
        ]);
    }

    let base_dir = cfg.base_url.as_deref().unwrap_or(&cfg.config_dir);
    let mut path_hits = JsonRows::new(governor, "ts-js-specifier-alias-hits")?;
    for (pattern, targets) in &cfg.paths {
        let matched_star = if let Some((prefix, suffix)) = pattern.split_once('*') {
            specifier.strip_prefix(prefix).and_then(|rest| rest.strip_suffix(suffix))
        } else if pattern == specifier {
            Some("")
        } else {
            None
        };
        if let Some(star) = matched_star {
            for target in targets {
                let replaced = if let Some((prefix, suffix)) = target.split_once('*') {
                    config_text(governor, [prefix, star, suffix].into_iter(), TEXT)?
                } else {
                    config_text(governor, [target.as_str()].into_iter(), TEXT)?
                };
                if let Some(joined) = joined_path(base_dir, &replaced.value, governor, SEGMENTS, TEXT)? {
                    let hits = probe_bundler_stem(specifier, &joined.value, source_set, probes);
                    if let [path] = hits.as_slice() {
                        if !path_hits.as_slice().contains(path) {
                            path_hits.insert(path_hits.as_slice().len(), *path)?;
                        }
                    }
                }
            }
        }
    }
    if path_hits.as_slice().len() > 1 {
        path_hits.as_mut_slice().sort_unstable();
        record_hits(probes, specifier, path_hits.as_slice());
    }
    storage.specifier_result(path_hits.as_slice())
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

fn checked_vec_growth_plan<T>(vec: &Vec<T>) -> Result<(usize, usize), ResourceBudgetError> {
    if vec.len() < vec.capacity() {
        return Ok((0, 0));
    }
    let old_cap = vec.capacity();
    let next_cap = if old_cap == 0 {
        4
    } else {
        old_cap.checked_mul(2).ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
            phase: "compact-builder",
            resource: "parser-collections",
        })?
    };
    Ok((old_cap, next_cap - old_cap))
}

fn min_string_heap_bytes(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.len().max(16)
    }
}

fn push_call_site(
    calls: &mut Vec<CallSite>,
    scratch: &mut Option<&mut crate::partition_driver::RustBatchScratch>,
    enclosing_key: &str,
    callee_expr: &str,
    line: u32,
    local_types: &BTreeMap<String, String>,
    project_receiver: bool,
) -> Result<(), ResourceBudgetError> {
    use crate::partition_driver::add_work;
    const RESOURCE: &str = "parser-collections";
    // Non-empty `BTreeMap<String, String>` allocates at least one heap `LeafNode` (~544B + malloc quantum).
    const BTREE_LEAF_FLOOR_BYTES: usize = 640;

    let mut receiver_map_bytes = 0usize;
    let projected_entry = if project_receiver {
        callee_expr.rsplit_once('.').and_then(|(receiver, _)| {
            local_types.get_key_value(receiver)
        })
    } else {
        None
    };
    if project_receiver {
        if let Some((name, hint)) = projected_entry {
            let text_bytes = add_work(min_string_heap_bytes(name), min_string_heap_bytes(hint), RESOURCE)?;
            receiver_map_bytes = add_work(BTREE_LEAF_FLOOR_BYTES, text_bytes, RESOURCE)?;
        }
    } else if !local_types.is_empty() {
        receiver_map_bytes = BTREE_LEAF_FLOOR_BYTES;
        for (name, hint) in local_types {
            let text_bytes = add_work(min_string_heap_bytes(name), min_string_heap_bytes(hint), RESOURCE)?;
            let row_bytes = add_work(2 * std::mem::size_of::<(String, String)>() + 64, text_bytes, RESOURCE)?;
            receiver_map_bytes = add_work(receiver_map_bytes, row_bytes, RESOURCE)?;
        }
    }

    let (old_cap, cap_delta_elems) = checked_vec_growth_plan(calls)?;
    let owned_strings = add_work(min_string_heap_bytes(enclosing_key), min_string_heap_bytes(callee_expr), RESOURCE)?;
    let payload_bytes = add_work(owned_strings, receiver_map_bytes, RESOURCE)?;
    let mut _overlap_guard = None;
    if let Some(scratch) = scratch.as_deref_mut() {
        scratch.admit_extraction_payload(
            "parser-collections",
            &[
                (cap_delta_elems, std::mem::size_of::<CallSite>()),
                (1, payload_bytes),
            ],
        )?;
        if old_cap > 0 && cap_delta_elems > 0 {
            _overlap_guard = Some(scratch.admit_transient_guard(
                "parser-collections",
                &[(old_cap, std::mem::size_of::<CallSite>())],
            )?);
        }
    }
    if cap_delta_elems > 0 {
        calls.try_reserve_exact(cap_delta_elems).map_err(|_| {
            ResourceBudgetError::AllocatorReserveFailed {
                phase: "compact-builder",
                resource: "parser-collections",
                requested_bytes: (cap_delta_elems as u64).saturating_mul(std::mem::size_of::<CallSite>() as u64),
            }
        })?;
    }
    drop(_overlap_guard);

    let receiver_types = if project_receiver {
        if let Some((name, hint)) = projected_entry {
            let mut map = BTreeMap::new();
            map.insert(name.clone(), hint.clone());
            map
        } else {
            BTreeMap::new()
        }
    } else {
        local_types.clone()
    };
    calls.push(CallSite {
        enclosing_key: enclosing_key.to_string(),
        callee_expr: callee_expr.to_string(),
        line,
        local_types: receiver_types,
    });
    Ok(())
}

fn push_dynamic_site(
    dynamics: &mut Vec<DynamicSite>,
    scratch: &mut Option<&mut crate::partition_driver::RustBatchScratch>,
    enclosing_key: &str,
    raw_target: &str,
    line: u32,
) -> Result<(), ResourceBudgetError> {
    use crate::partition_driver::add_work;
    const RESOURCE: &str = "parser-collections";
    let (old_cap, cap_delta_elems) = checked_vec_growth_plan(dynamics)?;
    let owned_strings = add_work(min_string_heap_bytes(enclosing_key), min_string_heap_bytes(raw_target), RESOURCE)?;
    let mut _overlap_guard = None;
    if let Some(scratch) = scratch.as_deref_mut() {
        scratch.admit_extraction_payload(
            "parser-collections",
            &[
                (cap_delta_elems, std::mem::size_of::<DynamicSite>()),
                (1, owned_strings),
            ],
        )?;
        if old_cap > 0 && cap_delta_elems > 0 {
            _overlap_guard = Some(scratch.admit_transient_guard(
                "parser-collections",
                &[(old_cap, std::mem::size_of::<DynamicSite>())],
            )?);
        }
    }
    if cap_delta_elems > 0 {
        dynamics.try_reserve_exact(cap_delta_elems).map_err(|_| {
            ResourceBudgetError::AllocatorReserveFailed {
                phase: "compact-builder",
                resource: "parser-collections",
                requested_bytes: (cap_delta_elems as u64).saturating_mul(std::mem::size_of::<DynamicSite>() as u64),
            }
        })?;
    }
    drop(_overlap_guard);
    dynamics.push(DynamicSite {
        enclosing_key: enclosing_key.to_string(),
        raw_target: raw_target.to_string(),
        line,
    });
    Ok(())
}

fn collect_calls_in_subtree(
    node: Node<'_>,
    src: &[u8],
    enclosing_key: &str,
    local_types: &BTreeMap<String, String>,
    calls: &mut Vec<CallSite>,
    dynamics: &mut Vec<DynamicSite>,
    project_receiver: bool,
    scratch: &mut Option<&mut crate::partition_driver::RustBatchScratch>,
) -> Result<(), ResourceBudgetError> {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            let ftxt = node_str(func, src).trim();
            let line = node.start_position().row as u32 + 1;
            if func.kind() == "import" {
                push_dynamic_site(
                    dynamics,
                    scratch,
                    enclosing_key,
                    node_str(node, src).trim(),
                    line,
                )?;
            } else if ftxt == "require" {
                // Static require handled as import; dynamic require recorded if arg isn't string literal
                let mut is_static = false;
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut ac = args.walk();
                    let mut named_it = args.named_children(&mut ac);
                    if let Some(first) = named_it.next() {
                        if first.kind() == "string" && named_it.next().is_none() {
                            is_static = true;
                        }
                    }
                }
                if !is_static {
                    push_dynamic_site(
                        dynamics,
                        scratch,
                        enclosing_key,
                        node_str(node, src).trim(),
                        line,
                    )?;
                }
            } else {
                push_call_site(
                    calls,
                    scratch,
                    enclosing_key,
                    ftxt,
                    line,
                    local_types,
                    project_receiver,
                )?;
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
        collect_calls_in_subtree(ch, src, enclosing_key, local_types, calls, dynamics, project_receiver, scratch)?;
    }
    Ok(())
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
    parse_ts_js_file_with_syntax(rel_path, bytes, parser_cache, true, None, |_, _| Ok(()))
        .expect("unmetered TS/JS extraction")
}

fn parse_ts_js_file_with_syntax(
    rel_path: &str,
    bytes: &[u8],
    parser_cache: &mut crate::ts_js::TsJsParserCache,
    project_receiver: bool,
    mut scratch: Option<&mut crate::partition_driver::RustBatchScratch>,
    admit_syntax: impl FnOnce(&tree_sitter::Tree, &mut crate::partition_driver::RustBatchScratch)
        -> Result<(), ResourceBudgetError>,
) -> Result<ParsedTsJsFile, ResourceBudgetError> {
    let (extraction, tree) = crate::ts_js::extract_ts_js_file_with_syntax(
        rel_path,
        bytes,
        parser_cache,
        scratch.as_deref_mut(),
        admit_syntax,
    )?;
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
                                            let mut named_it = args.named_children(&mut ac);
                                            let first = named_it.next();
                                            if let (Some(arg0), true) = (first, named_it.next().is_none() && first.is_some_and(|n| n.kind() == "string")) {
                                                let spec = unquote_str(node_str(arg0, bytes));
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
                                                push_dynamic_site(
                                                    &mut dynamics,
                                                    &mut scratch,
                                                    &module_ck,
                                                    node_str(val, bytes).trim(),
                                                    line,
                                                )?;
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
                                             dynamics: &mut Vec<DynamicSite>,
                                             scratch: &mut Option<&mut crate::partition_driver::RustBatchScratch>|
                     -> Result<(), ResourceBudgetError> {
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
                                    project_receiver,
                                    scratch,
                                )?;
                                if fn_node.child_by_field_name("return_type").is_none() {
                                    let (ret, trans) = infer_return_type_for_body(body, bytes);
                                    if let Some(rt) = ret {
                                        inferred_returns.insert(sym.name.clone(), rt);
                                        has_unannotated_factory |= trans || sym.is_exported;
                                    }
                                }
                            }
                        }
                        Ok(())
                    };

                    let walk_class = |decl: Node<'_>,
                                      cname: &str,
                                      heritage: &mut Vec<HeritageSite>,
                                      calls: &mut Vec<CallSite>,
                                      dynamics: &mut Vec<DynamicSite>,
                                      scratch: &mut Option<&mut crate::partition_driver::RustBatchScratch>|
                     -> Result<(), ResourceBudgetError> {
                        let Some(csym) = extraction.symbols.iter().find(|s| {
                            s.container.is_none()
                                && s.kind != "overload_decl"
                                && s.decl_start_byte == decl.start_byte()
                        }) else {
                            return Ok(());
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
                                                project_receiver,
                                                scratch,
                                            )?;
                                        }
                                    }
                                }
                            }
                        }
                        Ok(())
                    };

                    if let Some(decl) = inner {
                        match decl.kind() {
                            "function_declaration"
                            | "generator_function_declaration"
                            | "function_expression" => {
                                walk_callable(decl, &mut calls, &mut dynamics, &mut scratch)?;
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
                                    &mut scratch,
                                )?;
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
                                        walk_callable(val, &mut calls, &mut dynamics, &mut scratch)?;
                                    } else if val.kind() == "class" {
                                        walk_class(
                                            val,
                                            &vname,
                                            &mut heritage,
                                            &mut calls,
                                            &mut dynamics,
                                            &mut scratch,
                                        )?;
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
                                            project_receiver,
                                            &mut scratch,
                                        )?;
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
                            project_receiver,
                            &mut scratch,
                        )?;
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

    Ok(ParsedTsJsFile {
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
    })
}

#[derive(Debug, Clone)]
struct ResolvedTsJsFile<E = BTreeSet<PartitionEdge>, U = BTreeSet<UnresolvedReference>, D = BTreeSet<String>> {
    summary: FileIrSummary,
    nodes: Vec<crate::ir_cache::IrNodeDto>,
    edges: E,
    unresolved_references: U,
    forward_file_deps: D,
    unresolved_waiters: D,
    probed_targets: BTreeSet<ProbedTarget>,
    has_unsupported_config: bool,
}

#[derive(Debug, Clone)]
struct TsJsFileCacheEntry {
    parsed: ParsedTsJsFile,
    resolved: ResolvedTsJsFile,
}

pub(crate) fn compute_effective_ts_js_manifest_fp<P: AsRef<str>, B: AsRef<[u8]>>(
    manifests: impl IntoIterator<Item = (P, B)>,
) -> String {
    let mut h = Hasher::new();
    for (mp, mbytes) in manifests {
        let mp = mp.as_ref();
        if is_ts_js_manifest(mp) {
            hash_frame(&mut h, b"MP", mp.as_bytes());
            hash_frame(&mut h, b"MB", blake3::hash(mbytes.as_ref()).as_bytes());
        }
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

#[derive(Debug, Clone)]
#[cfg(any(test, feature = "compact-test-support"))]
pub struct TsJsGraphBuilder {
    files: BTreeMap<String, TsJsFileCacheEntry>,
    manifests: BTreeMap<String, Vec<u8>>,
    graph: GraphIr,
}

#[cfg(any(test, feature = "compact-test-support"))]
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
    Found(JsonText),
    Ambiguous(JsonRows<JsonText>),
    UnknownWildcard,
    Cycle,
    NotFound,
}

struct ExportVisit<'a> {
    file: &'a str,
    symbol: &'a str,
    parent: Option<&'a ExportVisit<'a>>,
}

fn export_candidate_keys(
    mut keys: JsonRows<JsonText>, storage: &mut ConfigStorage<'_>,
) -> Result<Vec<String>, ResourceBudgetError> {
    let mut candidates = storage.rows(keys.as_slice().len(), "ts-js-export-candidate-output")?;
    for key in keys.as_mut_slice() {
        candidates.push(key.move_value(storage));
    }
    Ok(candidates)
}

#[allow(clippy::too_many_arguments)]
fn resolve_export_symbol(
    file: &str,
    sym_name: &str,
    parsed_by_file: &impl SummaryLookup<ParsedTsJsFile>,
    configs: &dyn SummaryLookup<TsJsConfig>,
    source_set: &dyn TsJsSourcePaths,
    depth: usize,
    visiting: Option<&ExportVisit<'_>>,
    traversed: &mut impl FnMut(&str) -> Result<(), ResourceBudgetError>,
    probes: &mut Option<BTreeSet<ProbedTarget>>,
    governor: Option<&ResourceGovernor>,
) -> Result<ExportLookup, ResourceBudgetError> {
    if depth > MAX_EXPORT_DEPTH {
        return Ok(ExportLookup::NotFound);
    }
    let mut current = visiting;
    while let Some(parent) = current {
        if parent.file == file && parent.symbol == sym_name {
            return Ok(ExportLookup::Cycle);
        }
        current = parent.parent;
    }
    let visit = ExportVisit { file, symbol: sym_name, parent: visiting };
    resolve_export_symbol_inner(
        file, sym_name, parsed_by_file, configs, source_set, depth,
        Some(&visit), traversed, probes, governor,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_export_symbol_inner(
    file: &str,
    sym_name: &str,
    parsed_by_file: &impl SummaryLookup<ParsedTsJsFile>,
    configs: &dyn SummaryLookup<TsJsConfig>,
    source_set: &dyn TsJsSourcePaths,
    depth: usize,
    visiting: Option<&ExportVisit<'_>>,
    traversed: &mut impl FnMut(&str) -> Result<(), ResourceBudgetError>,
    probes: &mut Option<BTreeSet<ProbedTarget>>,
    governor: Option<&ResourceGovernor>,
) -> Result<ExportLookup, ResourceBudgetError> {
    traversed(file)?;
    let Some(pf) = parsed_by_file.get(file) else {
        return Ok(ExportLookup::NotFound);
    };
    if let Some(ck) = pf.exported_names.get(sym_name) {
        let key = config_text(governor, [ck.as_str()].into_iter(), "ts-js-export-candidate-text")?;
        return Ok(ExportLookup::Found(key));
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
                        configs.get(file).expect("TS/JS source has a configuration"),
                        probes,
                        governor,
                    )?.value {
                        traversed(&target_file)?;
                        return resolve_export_symbol(
                            &target_file,
                            orig,
                            parsed_by_file,
                            configs,
                            source_set,
                            depth + 1,
                            visiting,
                            traversed,
                            probes,
                            governor,
                        );
                    }
                }
            }
        }
    }
    let mut found_targets: JsonRows<JsonText> = JsonRows::new(governor, "ts-js-export-candidate-rows")?;
    let mut saw_unknown_wildcard = false;
    let mut saw_cycle = false;
    for re in &pf.reexports {
        if re.is_wildcard {
            match resolve_module_specifier(
                file,
                &re.specifier,
                false,
                source_set,
                configs.get(file).expect("TS/JS source has a configuration"),
                probes,
                governor,
            )?.value {
                SpecResolveResult::Resolved(target_file) => {
                    traversed(&target_file)?;
                    match resolve_export_symbol(
                        &target_file,
                        sym_name,
                        parsed_by_file,
                        configs,
                        source_set,
                        depth + 1,
                        visiting,
                        traversed,
                        probes,
                        governor,
                    )? {
                        ExportLookup::Found(ck) => {
                            if !found_targets.as_slice().iter().any(|other| other.value == ck.value) {
                                found_targets.insert(found_targets.as_slice().len(), ck)?;
                            }
                        }
                        ExportLookup::Ambiguous(cands) => return Ok(ExportLookup::Ambiguous(cands)),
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
    Ok(if found_targets.as_slice().len() > 1 {
        ExportLookup::Ambiguous(found_targets)
    } else if saw_unknown_wildcard {
        ExportLookup::UnknownWildcard
    } else if let [target] = found_targets.as_mut_slice() {
        let target = std::mem::replace(target, JsonText { value: String::new(), _admission: None });
        ExportLookup::Found(target)
    } else if saw_cycle {
        ExportLookup::Cycle
    } else {
        ExportLookup::NotFound
    })
}

fn tsjs_is_ordinal_target(
    target_ck: &str,
    pf: &ParsedTsJsFile,
    parsed_by_file: &impl SummaryLookup<ParsedTsJsFile>,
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

fn declaration_fields<'a>(
    parsed: &'a ParsedTsJsFile,
    resolution_fp: &'a str,
    key: &'a str,
    symbol: Option<&'a crate::ts_js::TsJsSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
    let module_name = &parsed.extraction.module_name;
    if let Some(symbol) = symbol {
        CompactNodeFields {
            canonical_key: key,
            module_name,
            container: symbol.container.as_deref(),
            name: &symbol.name,
            qualified_name: &symbol.qualified_name,
            kind: &symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: symbol.identity_stability,
            has_parse_error: symbol.has_parse_error,
            ast_v2_fp: fingerprint,
            resolution_fp,
            docstring: symbol.docstring.as_deref(),
        }
    } else {
        CompactNodeFields {
            canonical_key: key,
            module_name,
            container: None,
            name: "<module>",
            qualified_name: module_name,
            kind: "module",
            start_line: 1,
            end_line: 1,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: crate::ir::IrIdentityStability::DurableCanonical,
            has_parse_error: parsed.extraction.parse_status == TsJsParseStatus::Failed,
            ast_v2_fp: None,
            resolution_fp,
            docstring: None,
        }
    }
}

fn ts_js_cache_declarations<'a>(
    rel: &'a str, parsed: &'a ParsedTsJsFile, resolution_fp: &'a str,
) -> impl Iterator<Item = crate::ir_cache::IrNodeDto> + 'a {
    std::iter::once(None)
        .chain(parsed.extraction.symbols.iter().map(Some))
        .map(move |symbol| {
            let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                .unwrap_or_else(|| format!("{rel}::<module>#module"));
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            crate::ir_cache::IrNodeDto::from_compact_fields(
                rel, declaration_fields(parsed, resolution_fp, &key, symbol, fingerprint.as_deref()),
            )
        })
}

fn resolve_ts_js_file(
    rel: &str,
    pf: &ParsedTsJsFile,
    parsed_by_file: &impl SummaryLookup<ParsedTsJsFile>,
    configs: &dyn SummaryLookup<TsJsConfig>,
    source_set: &dyn TsJsSourcePaths,
    effective_manifest_fp: &str,
) -> ResolvedTsJsFile {
    resolve_ts_js_file_with_output(
        rel, pf, parsed_by_file, configs, source_set, effective_manifest_fp, true, None,
    ).expect("ordinary TS/JS resolution has no budget admission")
}

fn local_candidate_keys<'a>(
    symbols: impl Iterator<Item = &'a crate::ts_js::TsJsSymbol> + Clone,
    storage: &mut ConfigStorage<'_>,
) -> Result<Vec<String>, ResourceBudgetError> {
    let mut keys = storage.rows(symbols.clone().count(), "ts-js-local-candidate-rows")?;
    for symbol in symbols {
        let mut key = config_text(
            storage.governor, symbol.key.canonical_parts().into_iter(), "ts-js-local-candidate-text",
        )?;
        keys.push(key.move_value(storage));
    }
    Ok(keys)
}

struct ResolvedImports<'a>(JsonRows<(&'a str, JsonText)>);

impl<'a> ResolvedImports<'a> {
    fn insert(&mut self, name: &'a str, target: JsonText) -> Result<(), ResourceBudgetError> {
        match self.0.as_slice().binary_search_by_key(&name, |(local, _)| *local) {
            Ok(index) => {
                self.0.as_mut_slice()[index].1 = target;
                Ok(())
            }
            Err(index) => self.0.insert(index, (name, target)),
        }
    }

    fn get(&self, name: &str) -> Option<&String> {
        self.0.as_slice().binary_search_by_key(&name, |(local, _)| *local)
            .ok().map(|index| &self.0.as_slice()[index].1.value)
    }
}

fn ts_js_cache_nodes_working_bytes(
    rel: &str,
    pf: &ParsedTsJsFile,
    resolution_fp: &str,
) -> Result<usize, ResourceBudgetError> {
    use crate::partition_driver::{add_work, mul_work};
    const RESOURCE: &str = "ts-js-cache-nodes";
    let count = add_work(pf.extraction.symbols.len(), 1, RESOURCE)?;
    let mut bytes = mul_work(count, std::mem::size_of::<crate::ir_cache::IrNodeDto>(), RESOURCE)?;
    let mod_bytes = rel.len()
        + "::<module>#module".len()
        + rel.len()
        + pf.extraction.module_name.len()
        + "<module>".len()
        + pf.extraction.module_name.len()
        + "module".len()
        + resolution_fp.len();
    bytes = add_work(bytes, mod_bytes, RESOURCE)?;
    for sym in &pf.extraction.symbols {
        let mut sym_bytes = 0usize;
        for part in sym.key.canonical_parts() {
            sym_bytes = add_work(sym_bytes, part.len(), RESOURCE)?;
        }
        sym_bytes = add_work(sym_bytes, min_string_heap_bytes(rel), RESOURCE)?;
        sym_bytes = add_work(sym_bytes, min_string_heap_bytes(&pf.extraction.module_name), RESOURCE)?;
        if let Some(c) = sym.container.as_deref() {
            sym_bytes = add_work(sym_bytes, min_string_heap_bytes(c), RESOURCE)?;
        }
        sym_bytes = add_work(sym_bytes, min_string_heap_bytes(&sym.name), RESOURCE)?;
        sym_bytes = add_work(sym_bytes, min_string_heap_bytes(&sym.qualified_name), RESOURCE)?;
        sym_bytes = add_work(sym_bytes, min_string_heap_bytes(&sym.kind), RESOURCE)?;
        if sym.fingerprint.is_some() {
            sym_bytes = add_work(sym_bytes, 48, RESOURCE)?;
        }
        sym_bytes = add_work(sym_bytes, min_string_heap_bytes(resolution_fp), RESOURCE)?;
        if let Some(doc) = sym.docstring.as_deref() {
            sym_bytes = add_work(sym_bytes, min_string_heap_bytes(doc), RESOURCE)?;
        }
        bytes = add_work(bytes, sym_bytes, RESOURCE)?;
    }
    Ok(bytes)
}

fn resolve_ts_js_file_with_output<E, U, D>(
    rel: &str,
    pf: &ParsedTsJsFile,
    parsed_by_file: &impl SummaryLookup<ParsedTsJsFile>,
    configs: &dyn SummaryLookup<TsJsConfig>,
    source_set: &dyn TsJsSourcePaths,
    effective_manifest_fp: &str,
    emit_cache_rows: bool,
    mut output: Option<&mut ResolverOutputAdmission>,
) -> Result<ResolvedTsJsFile<E, U, D>, ResourceBudgetError>
where
    E: ResolverRows<PartitionEdge>,
    U: ResolverRows<UnresolvedReference>,
    D: ResolverKeys,
{
    let resolution_fp = framed_blake3_128_pair(&pf.file_resolution_fp, effective_manifest_fp);
    let mod_ck = format!("{rel}::<module>#module");
    let nodes = if emit_cache_rows {
        if let Some(owner) = output.as_deref_mut() {
            let bytes = ts_js_cache_nodes_working_bytes(rel, pf, &resolution_fp)?;
            owner.admit_bytes("ts-js-cache-nodes", bytes)?;
        }
        ts_js_cache_declarations(rel, pf, &resolution_fp).collect()
    } else {
        Vec::new()
    };

    let cfg = configs.get(rel).expect("TS/JS source has a configuration");
    let mut edges = E::empty(output.as_deref(), "resolver-edges")?;
    let mut unresolved_references = U::empty(output.as_deref(), "resolver-unresolved")?;
    let mut fdeps = D::empty(output.as_deref(), "resolver-dependency-files")?;
    let mut unresolved_waiters = D::empty(output.as_deref(), "resolver-dependency-waiters")?;
    let mut probes = emit_cache_rows.then(BTreeSet::new);
    let spec_governor = output.as_deref().map(ResolverOutputAdmission::governor)
        .filter(|governor| governor.uses_exact_vec_layouts()).cloned();
    let spec_governor = spec_governor.as_ref();
    let mut imported_symbols = ResolvedImports(JsonRows::new(spec_governor, "ts-js-imported-symbols")?);
    let mut imported_namespaces = ResolvedImports(JsonRows::new(spec_governor, "ts-js-imported-namespaces")?);

    for (spec, line) in &pf.side_effect_imports {
        match resolve_module_specifier(rel, spec, false, source_set, cfg, &mut probes, spec_governor)?.value {
            SpecResolveResult::Resolved(target_file) => {
                fdeps.record("", &target_file, &mut output)?;
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                    mod_ck.clone(),
                    format!("{target_file}::<module>#module"),
                    RelationKind::ImportsFrom,
                    EdgeProvenanceKind::EsSideEffectImport,
                    rel.to_string(),
                    *line,
                    vec![spec.clone()],
                ))?;
            }
            SpecResolveResult::Unresolved(reason) => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: *line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: spec.clone(),
                    reason,
                })?;
                unresolved_waiters.record("tsjs:", spec, &mut output)?;
            }
        }
    }

    for imp in &pf.imports {
        let ResolvedSpecifier { value, mut _admission } = resolve_module_specifier(
            rel,
            &imp.specifier,
            imp.is_require,
            source_set,
            cfg,
            &mut probes,
            spec_governor,
        )?;
        match value {
            SpecResolveResult::Resolved(target_file) => {
                fdeps.record("", &target_file, &mut output)?;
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
                    let mut traversed = |tf: &str| fdeps.record("", tf, &mut output);
                    let lookup = resolve_export_symbol(
                        &target_file,
                        iname,
                        parsed_by_file,
                        configs,
                        source_set,
                        0,
                        None,
                        &mut traversed,
                        &mut probes,
                        spec_governor,
                    )?;
                    match lookup {
                        ExportLookup::Found(mut key) => {
                            if prov_kind.expected_confidence() == Confidence::Extracted
                                && tsjs_is_ordinal_target(&key.value, pf, parsed_by_file)
                            {
                                let target_ck = std::mem::take(&mut key.value);
                                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                    file: rel.to_string(),
                                    enclosing_symbol: Some(mod_ck.clone()),
                                    line: imp.line,
                                    kind: UnresolvedRefKind::Import,
                                    raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                        candidates: vec![target_ck],
                                    },
                                })?;
                            } else {
                                let mut target_ck = config_text(
                                    spec_governor, [key.value.as_str()].into_iter(), "ts-js-import-edge-target",
                                )?;
                                imported_symbols.insert(imp.local_name.as_str(), key)?;
                                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                                    mod_ck.clone(),
                                    std::mem::take(&mut target_ck.value),
                                    rel_kind,
                                    prov_kind,
                                    rel.to_string(),
                                    imp.line,
                                    vec![imp.specifier.clone()],
                                ))?;
                            }
                        }
                        ExportLookup::Ambiguous(keys) => {
                            let mut storage = ConfigStorage { governor: spec_governor, staged: None };
                            let candidates = export_candidate_keys(keys, &mut storage)?;
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                            })?;
                        }
                        ExportLookup::UnknownWildcard => {
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::WildcardSourceUnavailable,
                            })?;
                        }
                        ExportLookup::Cycle => {
                            ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                                mod_ck.clone(),
                                target_mod_ck,
                                rel_kind,
                                prov_kind,
                                rel.to_string(),
                                imp.line,
                                vec![imp.specifier.clone()],
                            ))?;
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::ReExportCycle,
                            })?;
                        }
                        ExportLookup::NotFound => {
                            ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                                mod_ck.clone(),
                                target_mod_ck,
                                rel_kind,
                                prov_kind,
                                rel.to_string(),
                                imp.line,
                                vec![imp.specifier.clone()],
                            ))?;
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(mod_ck.clone()),
                                line: imp.line,
                                kind: UnresolvedRefKind::Import,
                                raw_target: format!("{spec}::{iname}", spec = imp.specifier),
                                reason: UnresolvedRefReason::SymbolNotFoundInModule,
                            })?;
                        }
                    }
                } else {
                    imported_namespaces.insert(imp.local_name.as_str(), JsonText {
                        value: target_file,
                        _admission: _admission.take(),
                    })?;
                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                        mod_ck.clone(),
                        target_mod_ck,
                        rel_kind,
                        prov_kind,
                        rel.to_string(),
                        imp.line,
                        vec![imp.specifier.clone()],
                    ))?;
                }
            }
            SpecResolveResult::Unresolved(reason) => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.specifier.clone(),
                    reason,
                })?;
                unresolved_waiters.record("tsjs:", &imp.specifier, &mut output)?;
            }
        }
    }

    for re in &pf.reexports {
        match resolve_module_specifier(rel, &re.specifier, false, source_set, cfg, &mut probes, spec_governor)?.value {
            SpecResolveResult::Resolved(target_file) => {
                fdeps.record("", &target_file, &mut output)?;
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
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
                ))?;
            }
            SpecResolveResult::Unresolved(reason) => {
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(mod_ck.clone()),
                    line: re.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: re.specifier.clone(),
                    reason,
                })?;
                unresolved_waiters.record("tsjs:", &re.specifier, &mut output)?;
            }
        }
    }

    for her in &pf.heritage {
        let mut local_matches = pf
            .extraction
            .symbols
            .iter()
            .filter(|s| s.container.is_none() && s.name == her.target_name && s.kind != "overload_decl");
        let ambiguous_local = local_matches.clone().take(2).count() > 1;
        let mut heritage_keys = ConfigStorage { governor: spec_governor, staged: None };
        let direct_target = if ambiguous_local {
            let candidates = local_candidate_keys(local_matches.clone(), &mut heritage_keys)?;
            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                file: rel.to_string(),
                enclosing_symbol: Some(her.sub_key.clone()),
                line: her.line,
                kind: UnresolvedRefKind::Inheritance,
                raw_target: her.target_name.clone(),
                reason: UnresolvedRefReason::AmbiguousTarget {
                    candidates,
                },
            })?;
            None
        } else if let Some(s) = local_matches.next() {
            Some(config_text(spec_governor, s.key.canonical_parts().into_iter(), "ts-js-heritage-target")?
                .move_value(&mut heritage_keys))
        } else {
            imported_symbols.get(&her.target_name).map(|key| {
                config_text(spec_governor, [key.as_str()].into_iter(), "ts-js-heritage-target")
                    .map(|mut key| key.move_value(&mut heritage_keys))
            }).transpose()?
        };

        let local_target = if ambiguous_local {
            None
        } else if direct_target.is_some() {
            direct_target
        } else if let Some((ns, prop)) = her.target_name.split_once('.') {
            if let Some(target_file) = imported_namespaces.get(ns) {
                if target_file != rel {
                    fdeps.record("", &target_file, &mut output)?;
                }
                let mut traversed = |tf: &str| {
                    if tf != rel {
                        fdeps.record("", tf, &mut output)?;
                    }
                    Ok(())
                };
                let lookup = resolve_export_symbol(
                    target_file,
                    prop,
                    parsed_by_file,
                    configs,
                    source_set,
                    0,
                    None,
                    &mut traversed,
                    &mut probes,
                    spec_governor,
                )?;
                match lookup {
                    ExportLookup::Found(mut key) => Some(key.move_value(&mut heritage_keys)),
                    ExportLookup::Ambiguous(keys) => {
                        let mut storage = ConfigStorage { governor: spec_governor, staged: None };
                        let candidates = export_candidate_keys(keys, &mut storage)?;
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        })?;
                        None
                    }
                    ExportLookup::UnknownWildcard => {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::WildcardSourceUnavailable,
                        })?;
                        None
                    }
                    ExportLookup::Cycle => {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::ReExportCycle,
                        })?;
                        None
                    }
                    ExportLookup::NotFound => {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(her.sub_key.clone()),
                            line: her.line,
                            kind: UnresolvedRefKind::Inheritance,
                            raw_target: her.target_name.clone(),
                            reason: UnresolvedRefReason::SymbolNotFoundInModule,
                        })?;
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
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(her.sub_key.clone()),
                    line: her.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: her.target_name.clone(),
                    reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                        candidates: vec![tkey],
                    },
                })?;
            } else {
                if let Some((tf, _)) = tkey.split_once("::") {
                    if tf != rel {
                        fdeps.record("", tf, &mut output)?;
                    }
                }
                let prov = if her.is_implements {
                    EdgeProvenanceKind::ImplementsInterface
                } else if her.is_interface_extends {
                    EdgeProvenanceKind::InterfaceExtends
                } else {
                    EdgeProvenanceKind::ExplicitClassBase
                };
                ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                    her.sub_key.clone(),
                    tkey,
                    RelationKind::Inherits,
                    prov,
                    rel.to_string(),
                    her.line,
                    vec![her.target_name.clone()],
                ))?;
            }
        }
    }

    for dyn_site in &pf.dynamics {
        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
            file: rel.to_string(),
            enclosing_symbol: Some(dyn_site.enclosing_key.clone()),
            line: dyn_site.line,
            kind: UnresolvedRefKind::Import,
            raw_target: dyn_site.raw_target.clone(),
            reason: UnresolvedRefReason::DynamicImportOrRequire,
        })?;
    }

    for call in &pf.calls {
        if let Some((recv, meth)) = call.callee_expr.rsplit_once('.') {
            if let Some(ns_file) = imported_namespaces.get(recv) {
                let mut traversed = |tf: &str| fdeps.record("", tf, &mut output);
                let lookup = resolve_export_symbol(
                    ns_file,
                    meth,
                    parsed_by_file,
                    configs,
                    source_set,
                    0,
                    None,
                    &mut traversed,
                    &mut probes,
                    spec_governor,
                )?;
                match lookup {
                    ExportLookup::Found(mut key) => {
                        let tkey = std::mem::take(&mut key.value);
                        if let Some((tf, _)) = tkey.split_once("::") {
                            fdeps.record("", tf, &mut output)?;
                        }
                        if tsjs_is_ordinal_target(&tkey, pf, parsed_by_file) {
                            ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                file: rel.to_string(),
                                enclosing_symbol: Some(call.enclosing_key.clone()),
                                line: call.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: call.callee_expr.clone(),
                                reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                    candidates: vec![tkey],
                                },
                            })?;
                        } else {
                            ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                                call.enclosing_key.clone(),
                                tkey,
                                RelationKind::Calls,
                                EdgeProvenanceKind::ModuleQualifiedCall,
                                rel.to_string(),
                                call.line,
                                vec![call.callee_expr.clone()],
                            ))?;
                        }
                    }
                    ExportLookup::Ambiguous(keys) => {
                        let mut storage = ConfigStorage { governor: spec_governor, staged: None };
                        let candidates = export_candidate_keys(keys, &mut storage)?;
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                        })?;
                    }
                    ExportLookup::UnknownWildcard => {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::WildcardSourceUnavailable,
                        })?;
                    }
                    ExportLookup::Cycle => {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::ReExportCycle,
                        })?;
                    }
                    ExportLookup::NotFound => {
                        ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                            file: rel.to_string(),
                            enclosing_symbol: Some(call.enclosing_key.clone()),
                            line: call.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: call.callee_expr.clone(),
                            reason: UnresolvedRefReason::SymbolNotFoundInModule,
                        })?;
                    }
                }
                continue;
            }
            if let Some(ty_hint) = call.local_types.get(recv) {
                let is_type_ann = ty_hint.starts_with("@type:");
                let resolved_ty = if let Some(fn_call) = ty_hint.strip_prefix("@call:") {
                    let mut found_ret = None;
                    if let Some(rt) = pf.inferred_returns.get(fn_call) {
                        found_ret = Some((rel, rt.as_str()));
                    } else if let Some(imp_ck) = imported_symbols.get(fn_call) {
                        if let Some((imp_file, sym_part)) = imp_ck.split_once("::") {
                            fdeps.record("", imp_file, &mut output)?;
                            if let Some(ipf) = parsed_by_file.get(imp_file) {
                                let target_sym_name = ipf
                                    .extraction
                                    .symbols
                                    .iter()
                                    .find(|s| {
                                        s.key.canonical_parts().into_iter().try_fold(imp_ck.as_str(),
                                            |rest, part| rest.strip_prefix(part)) == Some("")
                                    })
                                    .map(|s| s.name.as_str())
                                    .unwrap_or_else(|| sym_part.split('#').next().unwrap_or(fn_call));
                                if let Some(rt) = ipf.inferred_returns.get(target_sym_name) {
                                    found_ret = Some((imp_file, rt.as_str()));
                                }
                            }
                        }
                    }
                    found_ret
                } else {
                    Some((rel, ty_hint.strip_prefix("@type:").unwrap_or(ty_hint)))
                };
                if let Some((hint_file, mut ty_name)) = resolved_ty {
                    if hint_file != rel {
                        fdeps.record("", hint_file, &mut output)?;
                    }
                    let mut class_file = hint_file;
                    if let Some(inner_fn) = ty_name.strip_prefix("@call:") {
                        if let Some(ipf) = parsed_by_file.get(hint_file) {
                            if let Some(rt2) = ipf.inferred_returns.get(inner_fn) {
                                ty_name = rt2;
                            } else if let Some(imp) =
                                ipf.imports.iter().find(|i| i.local_name == inner_fn)
                            {
                                if let SpecResolveResult::Resolved(tf) = resolve_module_specifier(
                                    hint_file,
                                    &imp.specifier,
                                    imp.is_require,
                                    source_set,
                                    configs.get(hint_file).expect("TS/JS provider has a configuration"),
                                    &mut probes,
                                    spec_governor,
                                )?.value {
                                    fdeps.record("", &tf, &mut output)?;
                                    if let Some(iname) = imp.imported_name.as_deref() {
                                        let mut scratch_owner = spec_governor.map(|governor| {
                                            ResolverOutputAdmission::new(&mut governor.clone())
                                        }).transpose()?;
                                        let mut files = D::empty(scratch_owner.as_ref(), "ts-js-export-type-dependencies")?;
                                        let mut traversed = |tf: &str| files.record("", tf, &mut scratch_owner.as_mut());
                                        if let ExportLookup::Found(key) = resolve_export_symbol(
                                            &tf,
                                            iname,
                                            parsed_by_file,
                                            configs,
                                            source_set,
                                            0,
                                            None,
                                            &mut traversed,
                                            &mut probes,
                                            spec_governor,
                                        )? {
                                            for trf in files.iter_rows() {
                                                fdeps.record("", trf, &mut output)?;
                                            }
                                            let target_ck = &key.value;
                                            if let Some((cfile, sym_part)) = target_ck.split_once("::") {
                                                fdeps.record("", cfile, &mut output)?;
                                                if let Some((provider_path, tpf)) = parsed_by_file.get_key_value(cfile) {
                                                    let tname = tpf
                                                        .extraction
                                                        .symbols
                                                        .iter()
                                                        .find(|s| {
                                                            s.key.canonical_parts().into_iter().try_fold(target_ck.as_str(),
                                                                |rest, part| rest.strip_prefix(part)) == Some("")
                                                        })
                                                        .map(|s| s.name.as_str())
                                                        .unwrap_or_else(|| {
                                                            sym_part.split('#').next().unwrap_or(iname)
                                                        });
                                                    if let Some(rt2) = tpf.inferred_returns.get(tname) {
                                                        ty_name = rt2;
                                                        class_file = provider_path;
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
                        fdeps.record("", class_file, &mut output)?;
                    }
                    let target_class_file = parsed_by_file.get(class_file).and_then(|cpf| {
                        cpf.extraction.symbols.iter().find(|symbol| {
                            symbol.container.is_none() && symbol.name == ty_name
                                && symbol.kind != "overload_decl"
                        }).map(|symbol| symbol.key.rel_path.split("::").next().unwrap_or(""))
                    }).or_else(|| imported_symbols.get(ty_name)
                        .and_then(|key| key.split_once("::").map(|(file, _)| file)));
                    if let Some(cfile) = target_class_file {
                        if cfile != rel {
                            fdeps.record("", cfile, &mut output)?;
                        }
                        if let Some(cpf) = parsed_by_file.get(cfile) {
                            let mut method_matches = cpf
                                .extraction
                                .symbols
                                .iter()
                                .filter(|s| {
                                    s.container.as_deref() == Some(ty_name)
                                        && s.name == meth
                                        && s.kind != "overload_decl"
                                });
                            if method_matches.clone().take(2).count() > 1 {
                                let mut storage = ConfigStorage { governor: spec_governor, staged: None };
                                let candidates = local_candidate_keys(method_matches, &mut storage)?;
                                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                    file: rel.to_string(),
                                    enclosing_symbol: Some(call.enclosing_key.clone()),
                                    line: call.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: call.callee_expr.clone(),
                                    reason: UnresolvedRefReason::AmbiguousTarget {
                                        candidates,
                                    },
                                })?;
                                continue;
                            } else if let Some(msym) = method_matches.next() {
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
                                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                                        file: rel.to_string(),
                                        enclosing_symbol: Some(call.enclosing_key.clone()),
                                        line: call.line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: call.callee_expr.clone(),
                                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                            candidates: vec![msym.key.to_canonical_string()],
                                        },
                                    })?;
                                } else {
                                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                                        call.enclosing_key.clone(),
                                        msym.key.to_canonical_string(),
                                        RelationKind::Calls,
                                        prov,
                                        rel.to_string(),
                                        call.line,
                                        vec![call.callee_expr.clone()],
                                    ))?;
                                }
                                continue;
                            }
                        }
                    }
                }
            }
        } else {
            let mut local_matches = pf
                .extraction
                .symbols
                .iter()
                .filter(|s| {
                    s.container.is_none() && s.name == call.callee_expr && s.kind != "overload_decl"
                });
            if local_matches.clone().take(2).count() > 1 {
                let mut storage = ConfigStorage { governor: spec_governor, staged: None };
                let candidates = local_candidate_keys(local_matches, &mut storage)?;
                ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                    file: rel.to_string(),
                    enclosing_symbol: Some(call.enclosing_key.clone()),
                    line: call.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: call.callee_expr.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget {
                        candidates,
                    },
                })?;
            } else if let Some(lsym) = local_matches.next() {
                if lsym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.clone()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.callee_expr.clone(),
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![lsym.key.to_canonical_string()],
                        },
                    })?;
                } else {
                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                        call.enclosing_key.clone(),
                        lsym.key.to_canonical_string(),
                        RelationKind::Calls,
                        EdgeProvenanceKind::LexicalDirectCall,
                        rel.to_string(),
                        call.line,
                        vec![call.callee_expr.clone()],
                    ))?;
                }
            } else if let Some(tck) = imported_symbols.get(&call.callee_expr) {
                if let Some((tf, _)) = tck.split_once("::") {
                    if tf != rel {
                        fdeps.record("", tf, &mut output)?;
                    }
                }
                if tsjs_is_ordinal_target(tck, pf, parsed_by_file) {
                    ResolverOutputAdmission::insert(&mut output, &mut unresolved_references, UnresolvedReference {
                        file: rel.to_string(),
                        enclosing_symbol: Some(call.enclosing_key.clone()),
                        line: call.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: call.callee_expr.clone(),
                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                            candidates: vec![tck.clone()],
                        },
                    })?;
                } else {
                    ResolverOutputAdmission::insert(&mut output, &mut edges, PartitionEdge::new(
                        call.enclosing_key.clone(),
                        tck.clone(),
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        rel.to_string(),
                        call.line,
                        vec![call.callee_expr.clone()],
                    ))?;
                }
            }
        }
    }

    fdeps.retain_keys(|key| key != rel);

    let mut cap = pf.extraction.capability.clone();
    cap.unresolved_references = unresolved_references.iter_rows().len() as u32;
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

    Ok(ResolvedTsJsFile {
        summary,
        nodes,
        edges,
        unresolved_references,
        forward_file_deps: fdeps,
        unresolved_waiters,
        probed_targets: probes.unwrap_or_default(),
        has_unsupported_config,
    })
}

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_ts_js_graph(files: &BTreeMap<String, TsJsFileCacheEntry>) -> GraphIr {
    let mut ir = GraphIr::default();
    for (rel, entry) in files {
        ir.files.insert(rel.clone(), entry.resolved.summary.clone());
        for node in &entry.resolved.nodes {
            ir.nodes.insert(node.canonical_key.clone(), std::sync::Arc::new(node.clone().into()));
        }
        ir.edges.extend(entry.resolved.edges.iter().map(PartitionEdge::to_legacy_edge).map(std::sync::Arc::new));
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
        completeness_str, encode_rkyv, encode_rkyv_admitted_with_prefix_guarded,
        ExportedPartitionFile, FileCapabilityDto, FileIrSummaryDto, FingerprintDto,
        HydratedPartitionFile, IrCacheError, IrEdgeDto, IrIdentityStabilityDto, IrNodeDto,
        ProbedTargetDto, SymbolKeyDto, UnresolvedReferenceDto,
    };
    #[cfg(any(test, feature = "compact-test-support"))]
    use crate::ir_cache::decode_rkyv;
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

    fn parsed_to_dto_owned(p: ParsedTsJsFile) -> Result<ParsedTsJsFileDto, IrCacheError> {
        use crate::partition_driver::try_collect_vec;
        const RES: &str = "ts-js-cache-dto-spine";
        let map_err = |e: ResourceBudgetError| IrCacheError::CapExceeded(e.to_string());
        let lang = p.extraction.language.to_string();
        let symbols = try_collect_vec(RES, p.extraction.symbols.into_iter(), |s| TsJsSymbolDto {
            key: s.key.into(),
            name: s.name,
            container: s.container,
            qualified_name: s.qualified_name,
            kind: s.kind,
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
            fingerprint: s.fingerprint.map(Into::into),
            docstring: s.docstring,
            is_exported: s.is_exported,
        })
        .map_err(map_err)?;
        let unrepresentable_symbols =
            try_collect_vec(RES, p.extraction.unrepresentable_symbols.into_iter(), |u| {
                UnrepresentableTsJsSymbolDto {
                    raw_name: u.raw_name,
                    container: u.container,
                    kind: u.kind,
                    line: u.line,
                }
            })
            .map_err(map_err)?;
        let imports = try_collect_vec(RES, p.imports.into_iter(), |i| ImportBindingDto {
            local_name: i.local_name,
            specifier: i.specifier,
            imported_name: i.imported_name,
            is_type_only: i.is_type_only,
            is_require: i.is_require,
            line: i.line,
        })
        .map_err(map_err)?;
        let reexports = try_collect_vec(RES, p.reexports.into_iter(), |r| ReExportDeclDto {
            specifier: r.specifier,
            items: r.items,
            is_wildcard: r.is_wildcard,
            is_type_only: r.is_type_only,
            line: r.line,
        })
        .map_err(map_err)?;
        let calls = try_collect_vec(RES, p.calls.into_iter(), |c| CallSiteDto {
            enclosing_key: c.enclosing_key,
            callee_expr: c.callee_expr,
            line: c.line,
            local_types: c.local_types,
        })
        .map_err(map_err)?;
        let dynamics = try_collect_vec(RES, p.dynamics.into_iter(), |d| DynamicSiteDto {
            enclosing_key: d.enclosing_key,
            raw_target: d.raw_target,
            line: d.line,
        })
        .map_err(map_err)?;
        let heritage = try_collect_vec(RES, p.heritage.into_iter(), |h| HeritageSiteDto {
            sub_key: h.sub_key,
            target_name: h.target_name,
            is_implements: h.is_implements,
            is_interface_extends: h.is_interface_extends,
            line: h.line,
        })
        .map_err(map_err)?;
        Ok(ParsedTsJsFileDto {
            extraction: TsJsFileExtractionDto {
                rel_path: p.extraction.rel_path,
                module_name: p.extraction.module_name,
                language: lang,
                parse_status: match p.extraction.parse_status {
                    TsJsParseStatus::Ok => TsJsParseStatusDto::Ok,
                    TsJsParseStatus::PartialError => TsJsParseStatusDto::PartialError,
                    TsJsParseStatus::Failed => TsJsParseStatusDto::Failed,
                    TsJsParseStatus::UnsupportedLanguage => TsJsParseStatusDto::UnsupportedLanguage,
                },
                parse_error_count: p.extraction.parse_error_count,
                symbols,
                unrepresentable_symbols,
                capability: p.extraction.capability.into(),
            },
            imports,
            side_effect_imports: p.side_effect_imports,
            reexports,
            exported_names: p.exported_names,
            calls,
            dynamics,
            heritage,
            inferred_returns: p.inferred_returns,
            has_unannotated_factory: p.has_unannotated_factory,
            has_exported_alias: p.has_exported_alias,
            content_blake3: p.content_blake3,
            body_fp: p.body_fp,
            file_resolution_fp: p.file_resolution_fp,
        })
    }

    pub(super) fn encode_parsed(p: &ParsedTsJsFile) -> Result<Vec<u8>, IrCacheError> {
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

    #[cfg(any(test, feature = "compact-test-support"))]
    pub(super) fn decode_parsed(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ParsedTsJsFile, IrCacheError> {
        parsed_from_dto(decode_rkyv(bytes, max_blob, max_total, acc)?)
    }

    fn parsed_from_dto(d: ParsedTsJsFileDto) -> Result<ParsedTsJsFile, IrCacheError> {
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

    pub(super) fn encode_parsed_owned(
        p: ParsedTsJsFile,
        wire_lb: usize,
        spine_bytes: usize,
        max_blob_bytes: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<(Vec<u8>, AdmissionGuard), IrCacheError> {
        if wire_lb > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "TS/JS parsed wire lower bound {wire_lb} exceeds max_blob_bytes {max_blob_bytes}"
            )));
        }
        let _spine = crate::partition_driver::admit_working_set(
            gov,
            "ts-js-cache-dto-spine",
            &[(1, spine_bytes)],
        )
        .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
        let dto = parsed_to_dto_owned(p)?;
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob_bytes.max(64 * 1024));
        let res = encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &[],
            max_blob_bytes,
            wire_lb,
            initial_scratch,
            gov,
        );
        drop(dto);
        drop(_spine);
        res
    }

    pub(super) fn encode_parsed_admitted_ref(
        p: &ParsedTsJsFile,
        wire_lb: usize,
        clone_working_bytes: usize,
        max_blob_bytes: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<(Vec<u8>, AdmissionGuard), IrCacheError> {
        if wire_lb > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "TS/JS parsed wire lower bound {wire_lb} exceeds max_blob_bytes {max_blob_bytes}"
            )));
        }
        let _clone = crate::partition_driver::admit_working_set(
            gov,
            "ts-js-cache-dto-clone",
            &[(1, clone_working_bytes)],
        )
        .map_err(|e| IrCacheError::CapExceeded(e.to_string()))?;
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
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob_bytes.max(64 * 1024));
        let res = encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &[],
            max_blob_bytes,
            wire_lb,
            initial_scratch,
            gov,
        );
        drop(dto);
        drop(_clone);
        res
    }

    pub(super) fn encode_resolved_owned<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        mut r: ResolvedTsJsFile<E, U, D>,
        wire_lb: usize,
        spine_bytes: usize,
        max_blob_bytes: usize,
        gov: &mut ResourceGovernor,
    ) -> Result<(Vec<u8>, AdmissionGuard), IrCacheError> {
        use crate::partition_driver::try_collect_vec;
        const RES: &str = "ts-js-cache-dto-spine";
        let map_err = |e: ResourceBudgetError| IrCacheError::CapExceeded(e.to_string());
        if wire_lb > max_blob_bytes {
            return Err(IrCacheError::CapExceeded(format!(
                "TS/JS resolved wire lower bound {wire_lb} exceeds max_blob_bytes {max_blob_bytes}"
            )));
        }
        let _spine = crate::partition_driver::admit_working_set(
            gov,
            RES,
            &[(1, spine_bytes)],
        )
        .map_err(map_err)?;
        let raw_edges = r.edges.drain_into_vec().map_err(map_err)?;
        let edges = try_collect_vec(RES, raw_edges.into_iter(), IrEdgeDto::from_owned_partition_edge)
            .map_err(map_err)?;
        let raw_unresolved = r.unresolved_references.drain_into_vec().map_err(map_err)?;
        let unresolved_references =
            try_collect_vec(RES, raw_unresolved.into_iter(), Into::into).map_err(map_err)?;
        let forward_file_deps = r.forward_file_deps.drain_into_vec().map_err(map_err)?;
        let unresolved_waiters = r.unresolved_waiters.drain_into_vec().map_err(map_err)?;
        let probed_targets =
            try_collect_vec(RES, r.probed_targets.into_iter(), Into::into).map_err(map_err)?;
        let dto = ResolvedTsJsFileDto {
            summary: r.summary.into(),
            nodes: r.nodes,
            edges,
            unresolved_references,
            forward_file_deps,
            unresolved_waiters,
            probed_targets,
            has_unsupported_config: r.has_unsupported_config,
        };
        let initial_scratch = (wire_lb / 4).clamp(64 * 1024, max_blob_bytes.max(64 * 1024));
        let res = encode_rkyv_admitted_with_prefix_guarded(
            &dto,
            &[],
            max_blob_bytes,
            wire_lb,
            initial_scratch,
            gov,
        );
        drop(dto);
        drop(_spine);
        res
    }

    fn encode_resolved<E: ResolverRows<PartitionEdge>, U: ResolverRows<UnresolvedReference>, D: ResolverKeys>(
        r: &ResolvedTsJsFile<E, U, D>,
    ) -> Result<Vec<u8>, IrCacheError> {
        let dto = ResolvedTsJsFileDto {
            summary: (&r.summary).into(),
            nodes: r.nodes.clone(),
            edges: r.edges.iter_rows().map(IrEdgeDto::from_partition_edge).collect(),
            unresolved_references: r.unresolved_references.iter_rows().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter_rows().cloned().collect(),
            unresolved_waiters: r.unresolved_waiters.iter_rows().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
            has_unsupported_config: r.has_unsupported_config,
        };
        encode_rkyv(&dto)
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    pub(super) fn decode_resolved(
        bytes: &[u8],
        max_blob: usize,
        max_total: usize,
        acc: &mut usize,
    ) -> Result<ResolvedTsJsFile, IrCacheError> {
        Ok(resolved_from_dto(decode_rkyv(bytes, max_blob, max_total, acc)?))
    }

    fn resolved_from_dto(d: ResolvedTsJsFileDto) -> ResolvedTsJsFile {
        ResolvedTsJsFile {
            summary: d.summary.into(),
            nodes: d.nodes,
            edges: d.edges.into_iter().map(IrEdgeDto::into_partition_edge).collect(),
            unresolved_references: d.unresolved_references.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
            has_unsupported_config: d.has_unsupported_config,
        }
    }

    pub(super) fn encode_cache_row<E: ResolverRows<PartitionEdge>, U: ResolverRows<UnresolvedReference>, D: ResolverKeys>(
        p: &ParsedTsJsFile, r: &ResolvedTsJsFile<E, U, D>,
    ) -> Result<ExportedPartitionFile, IrCacheError> {
        let has_wildcard = p.reexports.iter().any(|re| re.is_wildcard);
        Ok(ExportedPartitionFile {
            rel_path: p.extraction.rel_path.clone(),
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
            forward_file_deps: r.forward_file_deps.iter_rows().cloned().collect(),
            dep_group: None,
            unresolved_waiter_keys: r.unresolved_waiters.iter_rows().cloned().collect(),
        })
    }

    pub(super) fn validate_cached_file(
        h: &HydratedPartitionFile,
        parsed: &ParsedTsJsFile,
        resolved: &ResolvedTsJsFile,
        effective_manifest_fp: &str,
    ) -> Result<(), IrCacheError> {
        if h.partition != "ts_js" {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "hydrated ts_js entry '{}' has partition '{}'",
                h.rel_path, h.partition
            )));
        }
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
            framed_blake3_128_pair(&expected_file_res_fp, effective_manifest_fp);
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
            if ts_js_is_approx(parsed, resolved.has_unsupported_config) {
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
            if e.site_file != h.rel_path || !e.src.starts_with(&expected_prefix)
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
        Ok(())
    }

    crate::ir_cache::decode_heap_inline!(TsJsParseStatusDto);
    crate::ir_cache::decode_heap_struct! {
        ImportBindingDto => ArchivedImportBindingDto { local_name, specifier, imported_name, is_type_only, is_require, line };
        ReExportDeclDto => ArchivedReExportDeclDto { specifier, items, is_wildcard, is_type_only, line };
        CallSiteDto => ArchivedCallSiteDto { enclosing_key, callee_expr, line, local_types };
        DynamicSiteDto => ArchivedDynamicSiteDto { enclosing_key, raw_target, line };
        HeritageSiteDto => ArchivedHeritageSiteDto { sub_key, target_name, is_implements, is_interface_extends, line };
        TsJsSymbolDto => ArchivedTsJsSymbolDto {
            key, name, container, qualified_name, kind, start_line, end_line, header_start_byte, decl_start_byte,
            decl_end_byte, stmt_end_byte, name_start_byte, name_end_byte, identity_stability, has_parse_error,
            fingerprint, docstring, is_exported,
        };
        UnrepresentableTsJsSymbolDto => ArchivedUnrepresentableTsJsSymbolDto { raw_name, container, kind, line };
        TsJsFileExtractionDto => ArchivedTsJsFileExtractionDto {
            rel_path, module_name, language, parse_status, parse_error_count, symbols, unrepresentable_symbols, capability,
        };
        ParsedTsJsFileDto => ArchivedParsedTsJsFileDto {
            extraction, imports, side_effect_imports, reexports, exported_names, calls, dynamics, heritage,
            inferred_returns, has_unannotated_factory, has_exported_alias, content_blake3, body_fp, file_resolution_fp,
        };
        ResolvedTsJsFileDto => ArchivedResolvedTsJsFileDto {
            summary, nodes, edges, unresolved_references, forward_file_deps, unresolved_waiters, probed_targets,
            has_unsupported_config,
        };
    }

    /// Owned bytes `parsed_from_dto` allocates beyond the consumed DTO: the
    /// converted symbol, import, re-export, call, dynamic-site and heritage
    /// vectors. `provider`: the provider summary converts no call or
    /// dynamic sites.
    fn parsed_conversion_bytes_for(
        archived: &ArchivedParsedTsJsFileDto, acc: &mut crate::ir_cache::DecodeBytes, provider: bool,
    ) -> Result<(), ResourceBudgetError> {
        acc.rows::<TsJsSymbol>(archived.extraction.symbols.len())?;
        acc.rows::<UnrepresentableTsJsSymbol>(archived.extraction.unrepresentable_symbols.len())?;
        acc.rows::<ImportBinding>(archived.imports.len())?;
        acc.rows::<ReExportDecl>(archived.reexports.len())?;
        acc.rows::<HeritageSite>(archived.heritage.len())?;
        if !provider {
            acc.rows::<CallSite>(archived.calls.len())?;
            acc.rows::<DynamicSite>(archived.dynamics.len())?;
        }
        Ok(())
    }

    fn parsed_conversion_bytes(
        archived: &ArchivedParsedTsJsFileDto, acc: &mut crate::ir_cache::DecodeBytes,
    ) -> Result<(), ResourceBudgetError> {
        parsed_conversion_bytes_for(archived, acc, false)
    }

    /// Owned bytes `decode_resolved` allocates beyond the consumed DTO.
    fn resolved_conversion_bytes(
        archived: &ArchivedResolvedTsJsFileDto, acc: &mut crate::ir_cache::DecodeBytes,
    ) -> Result<(), ResourceBudgetError> {
        acc.collect_tree::<PartitionEdge, ()>(archived.edges.len())?;
        acc.collect_tree::<UnresolvedReference, ()>(archived.unresolved_references.len())?;
        acc.collect_tree::<String, ()>(archived.forward_file_deps.len())?;
        acc.collect_tree::<String, ()>(archived.unresolved_waiters.len())?;
        acc.collect_tree::<ProbedTarget, ()>(archived.probed_targets.len())
    }

    pub(super) fn decode_parsed_admitted(
        bytes: &[u8], max_blob: usize, max_total: usize, acc: &mut usize,
        gov: &mut crate::resource::ResourceGovernor, source: bool,
    ) -> Result<(ParsedTsJsFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        crate::ir_cache::decode_rkyv_admitted::<ParsedTsJsFileDto, _, _>(
            bytes, max_blob, max_total, acc, gov, "ts-js-cache-parsed", source, parsed_conversion_bytes, parsed_from_dto,
        )
    }

    pub(super) fn decode_resolved_admitted(
        bytes: &[u8], max_blob: usize, max_total: usize, acc: &mut usize, gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(ResolvedTsJsFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        crate::ir_cache::decode_rkyv_admitted::<ResolvedTsJsFileDto, _, _>(
            bytes, max_blob, max_total, acc, gov, "ts-js-cached-file", false, resolved_conversion_bytes,
            |d| Ok(resolved_from_dto(d)),
        )
    }

    /// Temporaries of `validate_cached_file`: the fingerprint recomputation
    /// (one canonical key or `Debug` spelling at a time and the hex result),
    /// the second fingerprint, the normalized path and the ownership prefix.
    pub(super) fn validation_bytes(
        h: &HydratedPartitionFile, parsed: &ParsedTsJsFile,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::add_work;
        const RES: &str = "ts-js-cached-validation";
        let mut temp = 3 * 32usize;
        for symbol in &parsed.extraction.symbols {
            let key = symbol.key.canonical_parts().iter().try_fold(0usize, |n, part| add_work(n, part.len(), RES))?;
            temp = temp.max(key);
        }
        let mut acc = crate::ir_cache::DecodeBytes::default();
        acc.add(temp)?;
        acc.grown_text(32)?;
        acc.grown_text(32)?;
        acc.grown_text(h.rel_path.len())?;
        acc.add(h.rel_path.len())?;
        acc.grown_text(add_work(h.rel_path.len(), 2, RES)?)?;
        Ok(acc.bytes())
    }

    /// `validate_cached_file` under an admission of its temporaries.
    pub(super) fn validate_cached_file_admitted(
        h: &HydratedPartitionFile, parsed: &ParsedTsJsFile, resolved: &ResolvedTsJsFile, effective_manifest_fp: &str,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
        let _validation = crate::ir_cache::admit_cache_working_set(
            gov, "ts-js-cached-validation", &[(1, validation_bytes(h, parsed)?)],
        )?;
        Ok(validate_cached_file(h, parsed, resolved, effective_manifest_fp)?)
    }

    /// Owned bytes the provider summary holds at once: the deserialized
    /// declaration fields and their conversion.
    fn archived_ts_js_provider_summary_bytes(
        a: &ArchivedParsedTsJsFileDto,
    ) -> Result<usize, crate::ir_cache::CompactCacheLoadError> {
        let mut acc = crate::ir_cache::DecodeBytes::default();
        acc.decoded::<TsJsFileExtractionDto>(&a.extraction)?;
        acc.decoded::<Vec<ImportBindingDto>>(&a.imports)?;
        acc.decoded::<Vec<(String, u32)>>(&a.side_effect_imports)?;
        acc.decoded::<Vec<ReExportDeclDto>>(&a.reexports)?;
        acc.decoded::<BTreeMap<String, String>>(&a.exported_names)?;
        acc.decoded::<Vec<HeritageSiteDto>>(&a.heritage)?;
        acc.decoded::<BTreeMap<String, String>>(&a.inferred_returns)?;
        for text in [&a.content_blake3, &a.body_fp, &a.file_resolution_fp] {
            acc.text(text)?;
        }
        parsed_conversion_bytes_for(a, &mut acc, true)?;
        Ok(acc.bytes())
    }

    pub(super) fn read_provider_summary(
        bytes: &[u8], gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(ParsedTsJsFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
        fn field<T>(
            archived: &impl rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<rkyv::rancor::Error>>,
        ) -> Result<T, IrCacheError> {
            rkyv::deserialize::<T, rkyv::rancor::Error>(archived).map_err(|error| IrCacheError::Codec(error.to_string()))
        }

        // File fingerprints and cache compatibility depend on declarations and
        // configuration. Caller-local body sites can stay in the V2 archive.
        crate::ir_cache::with_checked_cache_archive_gov::<ParsedTsJsFileDto, _>(
            bytes, gov, "ts-js-parsed-cache", |archive, gov| {
                let summary_bytes = archived_ts_js_provider_summary_bytes(archive)?;
                let summary_guard = crate::ir_cache::admit_cache_working_set(
                    gov,
                    "ts-js-provider-summary",
                    &[(1, summary_bytes)],
                )?;
                let parsed = parsed_from_dto(ParsedTsJsFileDto {
                    extraction: field(&archive.extraction)?,
                    imports: field(&archive.imports)?,
                    side_effect_imports: field(&archive.side_effect_imports)?,
                    reexports: field(&archive.reexports)?,
                    exported_names: field(&archive.exported_names)?,
                    calls: Vec::new(),
                    dynamics: Vec::new(),
                    heritage: field(&archive.heritage)?,
                    inferred_returns: field(&archive.inferred_returns)?,
                    has_unannotated_factory: field(&archive.has_unannotated_factory)?,
                    has_exported_alias: field(&archive.has_exported_alias)?,
                    content_blake3: field(&archive.content_blake3)?,
                    body_fp: field(&archive.body_fp)?,
                    file_resolution_fp: field(&archive.file_resolution_fp)?,
                })?;
                Ok((parsed, summary_guard))
            },
        )
    }

    pub(crate) fn emit_cached_ts_js(
        rows: &[HydratedPartitionFile],
        manifest_fp: &str,
        limits: priornoesis_storage::IrCacheLimits,
        sink: &mut crate::compact_ir::CompactGraphSink,
        mut relationships: Option<&mut crate::partition_driver::DependencySink>,
        gov: &mut crate::resource::ResourceGovernor,
    ) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
        use crate::partition_driver::{compact_error, visit_borrowed_declarations};
        use crate::workspace_ir::PartitionKind;

        let mut decoded = 0usize;
        for row in rows {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                decode_resolved_admitted(&resolved_bytes, limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes, &mut decoded, gov)?
            };
            if let Some(deps) = relationships.as_deref_mut() {
                for edge in &resolved.edges {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for reference in &resolved.unresolved_references {
                    sink.emit_unresolved(reference, gov).map_err(compact_error)?;
                }
                deps.emit(sink, PartitionKind::TsJs, &row.rel_path,
                    resolved.forward_file_deps.iter().map(String::as_str),
                    resolved.unresolved_waiters.iter().map(String::as_str), true, gov)?;
            } else {
                {
                    let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                    decoded = decoded.checked_add(parsed_bytes.len()).filter(|&total| {
                        parsed_bytes.len() <= limits.max_blob_bytes && total <= limits.max_total_hydrated_bytes
                    }).ok_or_else(|| IrCacheError::CapExceeded("ts-js parsed cache exceeds byte cap".into()))?;
                    let (parsed, _parsed_guard) = read_provider_summary(&parsed_bytes, gov)?;
                    validate_cached_file_admitted(row, &parsed, &resolved, manifest_fp, gov)?;
                }
                let file = sink.emit_file(&resolved.summary, gov).map_err(compact_error)?;
                visit_borrowed_declarations(
                    &resolved.nodes, |node| node.canonical_key.as_str(), gov,
                    |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
                )?;
            }
        }
        Ok(())
    }

    #[cfg(any(test, feature = "compact-test-support"))]
    impl TsJsGraphBuilder {
        pub(crate) fn export_cache_entries(
            &self,
        ) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
            self.files.values()
                .map(|entry| encode_cache_row(&entry.parsed, &entry.resolved))
                .collect()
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
                let parsed = decode_parsed(&h.parsed_payload, max_blob, max_total, decoded_acc)?;
                let resolved =
                    decode_resolved(&h.resolved_payload, max_blob, max_total, decoded_acc)?;
                validate_cached_file(h, &parsed, &resolved, &effective_manifest_fp)?;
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

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::SummaryCapacity;
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        admit_working_set, compact_error, declaration_file,
        DependencySink, LanguagePartitionDriver, PartitionManifests,
        RustBatchScratch, SourceBatch, SourceBatches,
    };
    use crate::publish::PublishError;
    use crate::resource::{AdmissionGuard, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;
    use std::mem::size_of;

    struct Context {
        fingerprint: String,
        configs: FileExportSummaries<TsJsConfig>,
    }

    #[derive(Default)]
    pub(crate) struct TsJsPartitionDriver {
        parser: crate::ts_js::TsJsParserCache,
        exports: FileExportSummaries<ParsedTsJsFile>,
        context: Option<Context>,
    }

    fn tree_row<K, V>() -> usize {
        12 * (size_of::<(K, V)>() + size_of::<usize>()) + 128
    }

    fn symbol_capacity(bytes: &mut SummaryCapacity, sym: &crate::ts_js::TsJsSymbol) -> Result<(), ResourceBudgetError> {
        bytes.key(&sym.key)?;
        bytes.texts([&sym.name, &sym.qualified_name, &sym.kind])?;
        bytes.texts(&sym.container)?;
        bytes.fingerprint(&sym.fingerprint)
    }

    fn retained_capacity(pf: &ParsedTsJsFile) -> Result<SummaryCapacity, ResourceBudgetError> {
        let ext = &pf.extraction;
        let mut bytes = SummaryCapacity::default();
        bytes.texts([&ext.rel_path, &ext.module_name, &pf.content_blake3, &pf.body_fp, &pf.file_resolution_fp])?;
        bytes.texts([&ext.capability.language, &ext.capability.parse_status,
            &ext.capability.symbol_resolution, &ext.capability.call_graph])?;
        bytes.rows(&ext.symbols)?;
        for sym in &ext.symbols {
            symbol_capacity(&mut bytes, sym)?;
        }
        bytes.rows(&pf.reexports)?;
        for reexport in &pf.reexports {
            bytes.text(&reexport.specifier)?;
            bytes.rows(&reexport.items)?;
            for (original, exported) in &reexport.items {
                bytes.texts([original, exported])?;
            }
        }
        for (key, value) in pf.exported_names.iter().chain(&pf.inferred_returns) {
            bytes.add(tree_row::<String, String>())?;
            bytes.texts([key, value])?;
        }
        Ok(bytes)
    }

    fn catalog(
        batches: &SourceBatches<'_>, gov: &mut ResourceGovernor,
    ) -> Result<Context, PublishError> {
        const RESOURCE: &str = "ts-js-resolution-config";
        let manifests = PartitionManifests::load(batches, gov, is_ts_js_manifest,
            |path| path.trim().trim_start_matches("./"))?;
        let parse_bytes = manifests.parse_working_bytes()?;
        let _parser = admit_working_set(gov, RESOURCE, &[(1, parse_bytes)])?;
        let mut configs = FileExportSummaries::with_resources("ts-js-config-rows", "ts-js-config-path");
        for entry in batches.entries(PartitionKind::TsJs)
            .filter(|entry| TsJsDialect::from_rel_path(&entry.rel_path).and_then(TsJsDialect::tree_sitter_language).is_some())
        {
            let built = build_config_for_file_with(&entry.rel_path, |path| manifests.get(path), Some(gov))?;
            let cfg = &built.value;
            let mut bytes = SummaryCapacity::default();
            bytes.text(&cfg.config_dir)?;
            bytes.texts(cfg.module_resolution.iter().chain(&cfg.base_url).chain(&cfg.unsupported_error))?;
            bytes.rows(&cfg.paths)?;
            for (pattern, targets) in &cfg.paths {
                bytes.text(pattern)?;
                bytes.strings(targets)?;
            }
            let BuiltConfig { value, staged } = built;
            let insert = configs.insert_at_path(&entry.rel_path, value, bytes, gov);
            drop(staged);
            insert?;
        }
        Ok(Context { fingerprint: compute_effective_ts_js_manifest_fp(manifests.iter()),
            configs })
    }

    pub(super) fn admit_ts_js_syntax(
        root: Node<'_>,
        path_bytes: usize,
        source_len: usize,
        scratch: &mut RustBatchScratch,
    ) -> Result<(), ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "parser-collections";

        #[derive(Default)]
        struct ScopeCensus {
            decls: usize,
            comments_and_decos: usize,
            imports: usize,
            reexports: usize,
            reexport_items: usize,
            exported_name_clauses: usize,
            default_exports: usize,
            top_level_callables: usize,
            heritage: usize,
            locals_and_params: usize,
            decl_text_bytes: usize,
            qualified_prefixes: usize,
            header_text_bytes: usize,
        }

        fn node_len(n: Node<'_>) -> usize {
            n.end_byte().saturating_sub(n.start_byte())
        }

        fn count_import_bindings_and_text(
            import_stmt: Node<'_>,
            out: &mut ScopeCensus,
        ) -> Result<(), ResourceBudgetError> {
            let mut bindings = 0usize;
            let mut ic = import_stmt.walk();
            for ich in import_stmt.named_children(&mut ic) {
                if ich.kind() == "import_clause" {
                    let mut cc = ich.walk();
                    for cch in ich.named_children(&mut cc) {
                        match cch.kind() {
                            "identifier" | "namespace_import" => {
                                bindings = add_work(bindings, 1, RESOURCE)?;
                            }
                            "named_imports" => {
                                let mut nc = cch.walk();
                                for sp in cch.named_children(&mut nc) {
                                    if sp.kind() == "import_specifier" {
                                        bindings = add_work(bindings, 1, RESOURCE)?;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            let n = bindings.max(1);
            let spec_len = import_stmt.child_by_field_name("source").map_or(0, node_len);
            let cloned_spec_bytes = mul_work(n, spec_len.max(16), RESOURCE)?;
            out.imports = add_work(out.imports, n, RESOURCE)?;
            out.header_text_bytes = add_work(out.header_text_bytes, add_work(node_len(import_stmt), cloned_spec_bytes, RESOURCE)?, RESOURCE)?;
            Ok(())
        }

        fn count_export_specifiers(export_stmt: Node<'_>) -> usize {
            let mut count = 0usize;
            let mut ec = export_stmt.walk();
            for ech in export_stmt.named_children(&mut ec) {
                if ech.kind() == "export_clause" {
                    let mut cc = ech.walk();
                    for sp in ech.named_children(&mut cc) {
                        if sp.kind() == "export_specifier" {
                            count = count.saturating_add(1);
                        }
                    }
                }
            }
            count
        }

        fn count_class_heritage(
            class_node: Node<'_>,
            owner_name_len: usize,
            path_bytes: usize,
            out: &mut ScopeCensus,
        ) -> Result<(), ResourceBudgetError> {
            let owner_key_upper = add_work(path_bytes, add_work(owner_name_len, 64, RESOURCE)?, RESOURCE)?;
            let mut hc = class_node.walk();
            for hch in class_node.named_children(&mut hc) {
                if hch.kind() == "class_heritage" {
                    let mut n_her = 0usize;
                    let mut h2 = hch.walk();
                    for clause in hch.named_children(&mut h2) {
                        match clause.kind() {
                            "extends_clause" | "implements_clause" => {
                                n_her = add_work(n_her, clause.named_child_count().max(1), RESOURCE)?;
                            }
                            "identifier" | "type_identifier" | "member_expression" => {
                                n_her = add_work(n_her, 1, RESOURCE)?;
                            }
                            _ => {}
                        }
                    }
                    let n_her = n_her.max(1);
                    let sub_keys = mul_work(n_her, owner_key_upper, RESOURCE)?;
                    out.heritage = add_work(out.heritage, n_her, RESOURCE)?;
                    out.header_text_bytes = add_work(out.header_text_bytes, add_work(node_len(hch), sub_keys, RESOURCE)?, RESOURCE)?;
                }
            }
            Ok(())
        }

        fn count_block_locals(block: Node<'_>, out: &mut ScopeCensus) -> Result<(), ResourceBudgetError> {
            let mut c = block.walk();
            for ch in block.children(&mut c) {
                if matches!(ch.kind(), "lexical_declaration" | "variable_declaration") {
                    let mut vc = ch.walk();
                    for vd in ch.named_children(&mut vc) {
                        if vd.kind() == "variable_declarator" {
                            out.locals_and_params = add_work(out.locals_and_params, 1, RESOURCE)?;
                            out.header_text_bytes = add_work(out.header_text_bytes, node_len(vd), RESOURCE)?;
                        }
                    }
                }
            }
            Ok(())
        }

        fn count_params(fn_node: Node<'_>, out: &mut ScopeCensus) -> Result<(), ResourceBudgetError> {
            if let Some(params) = fn_node.child_by_field_name("parameters") {
                let mut pc = params.walk();
                for p in params.named_children(&mut pc) {
                    out.locals_and_params = add_work(out.locals_and_params, 1, RESOURCE)?;
                    out.header_text_bytes = add_work(out.header_text_bytes, node_len(p), RESOURCE)?;
                }
            }
            if let Some(body) = fn_node.child_by_field_name("body") {
                if body.kind() == "statement_block" {
                    count_block_locals(body, out)?;
                }
            }
            Ok(())
        }

        fn count_class_members(
            body: Node<'_>,
            container_bytes: usize,
            is_top_level_class: bool,
            out: &mut ScopeCensus,
        ) -> Result<(), ResourceBudgetError> {
            let mut c = body.walk();
            for ch in body.children(&mut c) {
                match ch.kind() {
                    "comment" | "decorator" => {
                        out.comments_and_decos = add_work(out.comments_and_decos, 1, RESOURCE)?;
                        out.decl_text_bytes = add_work(out.decl_text_bytes, node_len(ch), RESOURCE)?;
                    }
                    "method_definition" | "method_signature" | "abstract_method_signature" => {
                        let mut mc = ch.walk();
                        for mch in ch.children(&mut mc) {
                            if mch.kind() == "decorator" {
                                out.comments_and_decos = add_work(out.comments_and_decos, 1, RESOURCE)?;
                                out.decl_text_bytes = add_work(out.decl_text_bytes, node_len(mch), RESOURCE)?;
                            }
                        }
                        out.decls = add_work(out.decls, 1, RESOURCE)?;
                        out.qualified_prefixes = add_work(out.qualified_prefixes, container_bytes, RESOURCE)?;
                        if let Some(nn) = ch.child_by_field_name("name") {
                            out.decl_text_bytes = add_work(out.decl_text_bytes, node_len(nn), RESOURCE)?;
                        }
                        if is_top_level_class && ch.kind() == "method_definition" {
                            count_params(ch, out)?;
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        }

        fn walk_statement_list(
            container_node: Node<'_>,
            ancestor_bytes: usize,
            path_bytes: usize,
            is_root: bool,
            out: &mut ScopeCensus,
        ) -> Result<(), ResourceBudgetError> {
            let mut c = container_node.walk();
            for ch in container_node.children(&mut c) {
                match ch.kind() {
                    "comment" | "decorator" => {
                        out.comments_and_decos = add_work(out.comments_and_decos, 1, RESOURCE)?;
                        out.decl_text_bytes = add_work(out.decl_text_bytes, node_len(ch), RESOURCE)?;
                        continue;
                    }
                    "import_statement" if is_root => {
                        count_import_bindings_and_text(ch, out)?;
                        continue;
                    }
                    _ => {}
                }
                let mut stmt_node = ch;
                if ch.kind() == "export_statement" {
                    let mut ec = ch.walk();
                    let mut has_default = false;
                    let mut decl_child = None;
                    for ech in ch.children(&mut ec) {
                        match ech.kind() {
                            "default" => has_default = true,
                            "decorator" => {
                                out.comments_and_decos = add_work(out.comments_and_decos, 1, RESOURCE)?;
                                out.decl_text_bytes = add_work(out.decl_text_bytes, node_len(ech), RESOURCE)?;
                            }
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
                            | "ambient_declaration" => decl_child = Some(ech),
                            _ => {}
                        }
                    }
                    if is_root {
                        let n_specs = count_export_specifiers(ch);
                        if ch.child_by_field_name("source").is_some() {
                            out.reexports = add_work(out.reexports, 1, RESOURCE)?;
                            out.reexport_items = add_work(out.reexport_items, n_specs, RESOURCE)?;
                            out.header_text_bytes = add_work(out.header_text_bytes, node_len(ch), RESOURCE)?;
                        } else {
                            if n_specs > 0 {
                                let key_upper = add_work(path_bytes, 64, RESOURCE)?;
                                let extra_keys = mul_work(n_specs, key_upper, RESOURCE)?;
                                out.exported_name_clauses = add_work(out.exported_name_clauses, n_specs, RESOURCE)?;
                                out.header_text_bytes = add_work(out.header_text_bytes, add_work(node_len(ch), extra_keys, RESOURCE)?, RESOURCE)?;
                            }
                            if has_default {
                                out.default_exports = add_work(out.default_exports, 1, RESOURCE)?;
                                out.exported_name_clauses = add_work(out.exported_name_clauses, 1, RESOURCE)?;
                                out.header_text_bytes = add_work(out.header_text_bytes, add_work(path_bytes, 64, RESOURCE)?, RESOURCE)?;
                            }
                        }
                    }
                    let Some(dc) = decl_child else {
                        continue;
                    };
                    stmt_node = dc;
                }
                if stmt_node.kind() == "ambient_declaration" {
                    let inner_opt = {
                        let mut ac = stmt_node.walk();
                        let found = stmt_node.named_children(&mut ac).find(|n| n.kind() != "comment");
                        found
                    };
                    if let Some(inner) = inner_opt {
                        stmt_node = inner;
                    }
                }
                match stmt_node.kind() {
                    "class_declaration" | "abstract_class_declaration" | "class" => {
                        let mut cc = stmt_node.walk();
                        for cch in stmt_node.children(&mut cc) {
                            if cch.kind() == "decorator" {
                                out.comments_and_decos = add_work(out.comments_and_decos, 1, RESOURCE)?;
                                out.decl_text_bytes = add_work(out.decl_text_bytes, node_len(cch), RESOURCE)?;
                            }
                        }
                        out.decls = add_work(out.decls, 1, RESOURCE)?;
                        out.qualified_prefixes = add_work(out.qualified_prefixes, ancestor_bytes, RESOURCE)?;
                        let name_len = stmt_node.child_by_field_name("name").map_or(10, node_len);
                        out.decl_text_bytes = add_work(out.decl_text_bytes, name_len, RESOURCE)?;
                        if is_root {
                            count_class_heritage(stmt_node, name_len, path_bytes, out)?;
                        }
                        if let Some(body) = stmt_node.child_by_field_name("body") {
                            let next_c = add_work(ancestor_bytes, name_len.saturating_add(1), RESOURCE)?;
                            count_class_members(body, next_c, is_root, out)?;
                        }
                    }
                    "interface_declaration" => {
                        out.decls = add_work(out.decls, 1, RESOURCE)?;
                        out.qualified_prefixes = add_work(out.qualified_prefixes, ancestor_bytes, RESOURCE)?;
                        let name_len = stmt_node.child_by_field_name("name").map_or(0, node_len);
                        out.decl_text_bytes = add_work(out.decl_text_bytes, name_len, RESOURCE)?;
                        if is_root {
                            let owner_key_upper = add_work(path_bytes, add_work(name_len, 64, RESOURCE)?, RESOURCE)?;
                            let mut ic = stmt_node.walk();
                            for ich in stmt_node.named_children(&mut ic) {
                                if ich.kind() == "extends_type_clause" {
                                    let n_her = ich.named_child_count().max(1);
                                    let sub_keys = mul_work(n_her, owner_key_upper, RESOURCE)?;
                                    out.heritage = add_work(out.heritage, n_her, RESOURCE)?;
                                    out.header_text_bytes = add_work(out.header_text_bytes, add_work(node_len(ich), sub_keys, RESOURCE)?, RESOURCE)?;
                                }
                            }
                        }
                        if let Some(body) = stmt_node.child_by_field_name("body") {
                            let next_c = add_work(ancestor_bytes, name_len.saturating_add(1), RESOURCE)?;
                            count_class_members(body, next_c, false, out)?;
                        }
                    }
                    "type_alias_declaration" | "enum_declaration" => {
                        out.decls = add_work(out.decls, 1, RESOURCE)?;
                        out.qualified_prefixes = add_work(out.qualified_prefixes, ancestor_bytes, RESOURCE)?;
                        let name_len = stmt_node.child_by_field_name("name").map_or(0, node_len);
                        out.decl_text_bytes = add_work(out.decl_text_bytes, name_len, RESOURCE)?;
                    }
                    "function_declaration"
                    | "generator_function_declaration"
                    | "function_expression"
                    | "function_signature" => {
                        out.decls = add_work(out.decls, 1, RESOURCE)?;
                        out.qualified_prefixes = add_work(out.qualified_prefixes, ancestor_bytes, RESOURCE)?;
                        let name_len = stmt_node.child_by_field_name("name").map_or(10, node_len);
                        out.decl_text_bytes = add_work(out.decl_text_bytes, name_len, RESOURCE)?;
                        if is_root {
                            if stmt_node.kind() != "function_signature" {
                                out.top_level_callables = add_work(out.top_level_callables, 1, RESOURCE)?;
                            }
                            count_params(stmt_node, out)?;
                        }
                    }
                    "lexical_declaration" | "variable_declaration" => {
                        let mut vc = stmt_node.walk();
                        for vd in stmt_node.named_children(&mut vc) {
                            if vd.kind() != "variable_declarator" {
                                continue;
                            }
                            out.decls = add_work(out.decls, 1, RESOURCE)?;
                            out.qualified_prefixes = add_work(out.qualified_prefixes, ancestor_bytes, RESOURCE)?;
                            let name_len = vd.child_by_field_name("name").map_or(0, node_len);
                            out.decl_text_bytes = add_work(out.decl_text_bytes, name_len, RESOURCE)?;
                            if is_root {
                                out.locals_and_params = add_work(out.locals_and_params, 1, RESOURCE)?;
                                out.header_text_bytes = add_work(out.header_text_bytes, node_len(vd), RESOURCE)?;
                            }
                            if let Some(val) = vd.child_by_field_name("value") {
                                if is_root && matches!(val.kind(), "arrow_function" | "function_expression" | "generator_function") {
                                    out.top_level_callables = add_work(out.top_level_callables, 1, RESOURCE)?;
                                    count_params(val, out)?;
                                } else if val.kind() == "class" {
                                    if is_root {
                                        count_class_heritage(val, name_len, path_bytes, out)?;
                                    }
                                    if let Some(body) = val.child_by_field_name("body") {
                                        let next_c = add_work(ancestor_bytes, name_len.saturating_add(1), RESOURCE)?;
                                        count_class_members(body, next_c, is_root, out)?;
                                    }
                                } else if is_root && val.kind() == "call_expression" {
                                    let import_count = vd
                                        .child_by_field_name("name")
                                        .map_or(1, |n| n.named_child_count().max(1));
                                    let spec_len = val
                                        .child_by_field_name("arguments")
                                        .map_or(0, node_len);
                                    let cloned_spec_bytes = mul_work(import_count, spec_len.max(16), RESOURCE)?;
                                    out.imports = add_work(out.imports, import_count, RESOURCE)?;
                                    out.header_text_bytes = add_work(out.header_text_bytes, add_work(node_len(vd), cloned_spec_bytes, RESOURCE)?, RESOURCE)?;
                                }
                            }
                        }
                    }
                    "internal_module" | "module" => {
                        out.decls = add_work(out.decls, 1, RESOURCE)?;
                        out.qualified_prefixes = add_work(out.qualified_prefixes, ancestor_bytes, RESOURCE)?;
                        let name_len = stmt_node.child_by_field_name("name").map_or(0, node_len);
                        out.decl_text_bytes = add_work(out.decl_text_bytes, name_len, RESOURCE)?;
                        if let Some(body) = stmt_node.child_by_field_name("body") {
                            let next_c = add_work(ancestor_bytes, name_len.saturating_add(1), RESOURCE)?;
                            walk_statement_list(body, next_c, path_bytes, false, out)?;
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        }

        let mut max_depth = 0usize;
        let mut cursor = root.walk();
        loop {
            max_depth = max_depth.max(cursor.depth() as usize);
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    let mut census = ScopeCensus::default();
                    walk_statement_list(root, 0, path_bytes, true, &mut census)?;
                    let decl_row_bytes = crate::ts_js::TS_JS_PENDING_DECL_UPPER_BYTES
                        + crate::ts_js::TS_JS_DECL_FIXED_HEAP_BYTES
                        + size_of::<crate::ts_js::TsJsSymbol>()
                        + size_of::<crate::compact_ir::CompactNodeFields<'_>>()
                        + size_of::<crate::ts_js::UnrepresentableTsJsSymbol>()
                        + tree_row::<String, String>();
                    let decl_text = add_work(census.decl_text_bytes, census.qualified_prefixes, RESOURCE)?;
                    let terms = [
                        (max_depth, 4 * size_of::<tree_sitter::Node<'_>>()),
                        (2, crate::ast_v2::BOUNDED_HASH_BUF_CAP),
                        (census.comments_and_decos, 2 * size_of::<tree_sitter::Node<'_>>()),
                        (census.decls, mul_work(2, decl_row_bytes, RESOURCE)?),
                        (census.decls, mul_work(4, path_bytes, RESOURCE)?),
                        (4, decl_text),
                        (1, source_len),
                        (census.imports, 2 * size_of::<ImportBinding>()),
                        (census.reexports, 2 * size_of::<ReExportDecl>()),
                        (census.reexport_items, 2 * size_of::<(String, String)>()),
                        (census.exported_name_clauses, tree_row::<String, String>()),
                        (census.default_exports, tree_row::<usize, ()>()),
                        (census.top_level_callables, tree_row::<String, String>()),
                        (census.heritage, 2 * size_of::<HeritageSite>()),
                        (census.locals_and_params, mul_work(2, tree_row::<String, String>(), RESOURCE)?),
                        (4, census.header_text_bytes),
                        (1, 4096),
                    ];
                    return scratch.admit_syntax_terms(&terms);
                }
            }
        }
    }

    pub(super) fn ts_js_parsed_wire_lower_bound(parsed: &ParsedTsJsFile) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
        const RESOURCE: &str = "ts-js-cache-encode";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut wire = 64usize;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.rel_path))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.module_name))?;
        wire = add(wire, rkyv_str_wire_lower_bound(parsed.extraction.language))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.language))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.parse_status))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.symbol_resolution))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.extraction.capability.call_graph))?;
        for sym in &parsed.extraction.symbols {
            wire = add(wire, 80)?;
            for part in sym.key.canonical_parts() {
                wire = add(wire, rkyv_str_wire_lower_bound(part))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&sym.name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&sym.qualified_name))?;
            if let Some(c) = sym.container.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(c))?;
            }
            if let Some(d) = sym.docstring.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(d))?;
            }
            if let Some(priornoesis_symbol::Fingerprint::AstV2 { lang, .. }) = sym.fingerprint.as_ref() {
                wire = add(wire, rkyv_str_wire_lower_bound(lang) + 24)?;
            } else if let Some(priornoesis_symbol::Fingerprint::LegacyV1(s)) = sym.fingerprint.as_ref() {
                wire = add(wire, rkyv_str_wire_lower_bound(s) + 8)?;
            }
        }
        for u in &parsed.extraction.unrepresentable_symbols {
            wire = add(wire, 24)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&u.raw_name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&u.kind))?;
            if let Some(c) = u.container.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(c))?;
            }
        }
        for imp in &parsed.imports {
            wire = add(wire, 24)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&imp.local_name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&imp.specifier))?;
            if let Some(n) = imp.imported_name.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(n))?;
            }
        }
        for (spec, _) in &parsed.side_effect_imports {
            wire = add(wire, 12 + rkyv_str_wire_lower_bound(spec))?;
        }
        for re in &parsed.reexports {
            wire = add(wire, 20 + rkyv_str_wire_lower_bound(&re.specifier))?;
            for (orig, alias) in &re.items {
                wire = add(wire, rkyv_str_wire_lower_bound(orig) + rkyv_str_wire_lower_bound(alias))?;
            }
        }
        for (k, v) in &parsed.exported_names {
            wire = add(wire, 16 + rkyv_str_wire_lower_bound(k) + rkyv_str_wire_lower_bound(v))?;
        }
        for call in &parsed.calls {
            wire = add(wire, 24)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&call.enclosing_key))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&call.callee_expr))?;
            for (k, v) in &call.local_types {
                wire = add(wire, 16 + rkyv_str_wire_lower_bound(k) + rkyv_str_wire_lower_bound(v))?;
            }
        }
        for dyn_site in &parsed.dynamics {
            wire = add(wire, 16)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&dyn_site.enclosing_key))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&dyn_site.raw_target))?;
        }
        for her in &parsed.heritage {
            wire = add(wire, 16)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&her.sub_key))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&her.target_name))?;
        }
        for (k, v) in &parsed.inferred_returns {
            wire = add(wire, 16 + rkyv_str_wire_lower_bound(k) + rkyv_str_wire_lower_bound(v))?;
        }
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.content_blake3))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&parsed.body_fp))?;
        add(wire, rkyv_str_wire_lower_bound(&parsed.file_resolution_fp))
    }

    fn ts_js_resolved_wire_lower_bound<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        resolved: &ResolvedTsJsFile<E, U, D>,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, rkyv_str_wire_lower_bound};
        const RESOURCE: &str = "ts-js-cache-encode";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut wire = 64usize;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.rel_path))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.module_name))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.content_blake3))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.body_fp))?;
        wire = add(wire, rkyv_str_wire_lower_bound(&resolved.summary.resolution_fp))?;
        for node in &resolved.nodes {
            wire = add(wire, 64)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.canonical_key))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.file_path))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.module_name))?;
            if let Some(c) = node.container.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(c))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&node.name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.qualified_name))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&node.kind))?;
            if let Some(fp) = node.ast_v2_fp.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(fp))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&node.resolution_fp))?;
            if let Some(d) = node.docstring.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(d))?;
            }
        }
        for edge in resolved.edges.iter_rows() {
            let f = edge.fields();
            wire = add(wire, 40)?;
            wire = add(wire, rkyv_str_wire_lower_bound(f.src))?;
            wire = add(wire, rkyv_str_wire_lower_bound(f.dst))?;
            wire = add(wire, rkyv_str_wire_lower_bound(f.site_file))?;
            for ev in f.evidence {
                wire = add(wire, rkyv_str_wire_lower_bound(ev))?;
            }
        }
        for u in resolved.unresolved_references.iter_rows() {
            wire = add(wire, 24)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&u.file))?;
            if let Some(e) = u.enclosing_symbol.as_deref() {
                wire = add(wire, rkyv_str_wire_lower_bound(e))?;
            }
            wire = add(wire, rkyv_str_wire_lower_bound(&u.raw_target))?;
            match &u.reason {
                UnresolvedRefReason::AmbiguousTarget { candidates }
                | UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                    for c in candidates {
                        wire = add(wire, rkyv_str_wire_lower_bound(c))?;
                    }
                }
                UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                    wire = add(wire, rkyv_str_wire_lower_bound(detail))?;
                }
                _ => {}
            }
        }
        for dep in resolved.forward_file_deps.iter_rows() {
            wire = add(wire, rkyv_str_wire_lower_bound(dep))?;
        }
        for w in resolved.unresolved_waiters.iter_rows() {
            wire = add(wire, rkyv_str_wire_lower_bound(w))?;
        }
        for p in &resolved.probed_targets {
            wire = add(wire, 12)?;
            wire = add(wire, rkyv_str_wire_lower_bound(&p.specifier))?;
            wire = add(wire, rkyv_str_wire_lower_bound(&p.probed_rel_path))?;
        }
        Ok(wire)
    }

    pub(super) fn ts_js_parsed_dto_spine_bytes(parsed: &ParsedTsJsFile) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "ts-js-cache-dto-spine";
        let mut total = min_string_heap_bytes(parsed.extraction.language);
        total = add_work(total, mul_work(parsed.extraction.symbols.len(), 280, RESOURCE)?, RESOURCE)?;
        total = add_work(
            total,
            mul_work(parsed.extraction.unrepresentable_symbols.len(), 96, RESOURCE)?,
            RESOURCE,
        )?;
        total = add_work(total, mul_work(parsed.imports.len(), 96, RESOURCE)?, RESOURCE)?;
        total = add_work(total, mul_work(parsed.reexports.len(), 64, RESOURCE)?, RESOURCE)?;
        total = add_work(total, mul_work(parsed.calls.len(), 96, RESOURCE)?, RESOURCE)?;
        total = add_work(total, mul_work(parsed.dynamics.len(), 64, RESOURCE)?, RESOURCE)?;
        add_work(total, mul_work(parsed.heritage.len(), 64, RESOURCE)?, RESOURCE)
    }

    fn ts_js_resolved_dto_spine_bytes<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        resolved: &ResolvedTsJsFile<E, U, D>,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "ts-js-cache-dto-spine";
        let mut total = 0usize;
        total = add_work(
            total,
            mul_work(resolved.edges.iter_rows().len(), std::mem::size_of::<crate::ir_cache::IrEdgeDto>(), RESOURCE)?,
            RESOURCE,
        )?;
        total = add_work(
            total,
            mul_work(
                resolved.unresolved_references.iter_rows().len(),
                std::mem::size_of::<crate::ir_cache::UnresolvedReferenceDto>(),
                RESOURCE,
            )?,
            RESOURCE,
        )?;
        total = add_work(
            total,
            mul_work(
                resolved.forward_file_deps.iter_rows().len() + resolved.unresolved_waiters.iter_rows().len(),
                size_of::<String>(),
                RESOURCE,
            )?,
            RESOURCE,
        )?;
        add_work(
            total,
            mul_work(resolved.probed_targets.len(), std::mem::size_of::<crate::ir_cache::ProbedTargetDto>(), RESOURCE)?,
            RESOURCE,
        )
    }

    pub(super) fn ts_js_parsed_clone_working_bytes(parsed: &ParsedTsJsFile) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::{add_work, mul_work};
        const RESOURCE: &str = "ts-js-cache-dto-clone";
        const BTREE_LEAF_FLOOR: usize = 640;
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut total = ts_js_parsed_dto_spine_bytes(parsed)?;
        total = add(
            total,
            min_string_heap_bytes(&parsed.extraction.rel_path)
                + min_string_heap_bytes(&parsed.extraction.module_name)
                + min_string_heap_bytes(&parsed.content_blake3)
                + min_string_heap_bytes(&parsed.body_fp)
                + min_string_heap_bytes(&parsed.file_resolution_fp),
        )?;
        for sym in &parsed.extraction.symbols {
            for part in sym.key.canonical_parts() {
                total = add(total, min_string_heap_bytes(part))?;
            }
            total = add(
                total,
                min_string_heap_bytes(&sym.name)
                    + min_string_heap_bytes(&sym.qualified_name)
                    + min_string_heap_bytes(&sym.kind)
                    + sym.container.as_deref().map_or(0, min_string_heap_bytes)
                    + sym.docstring.as_deref().map_or(0, min_string_heap_bytes),
            )?;
        }
        for imp in &parsed.imports {
            total = add(
                total,
                min_string_heap_bytes(&imp.local_name)
                    + min_string_heap_bytes(&imp.specifier)
                    + imp.imported_name.as_deref().map_or(0, min_string_heap_bytes),
            )?;
        }
        for (spec, _) in &parsed.side_effect_imports {
            total = add(total, min_string_heap_bytes(spec) + 32)?;
        }
        for re in &parsed.reexports {
            total = add(
                total,
                min_string_heap_bytes(&re.specifier)
                    + mul_work(re.items.len(), size_of::<(String, String)>(), RESOURCE)?,
            )?;
            for (k, v) in &re.items {
                total = add(total, min_string_heap_bytes(k) + min_string_heap_bytes(v))?;
            }
        }
        if !parsed.exported_names.is_empty() {
            total = add(total, BTREE_LEAF_FLOOR)?;
            for (k, v) in &parsed.exported_names {
                total = add(total, tree_row::<String, String>() + min_string_heap_bytes(k) + min_string_heap_bytes(v))?;
            }
        }
        if !parsed.inferred_returns.is_empty() {
            total = add(total, BTREE_LEAF_FLOOR)?;
            for (k, v) in &parsed.inferred_returns {
                total = add(total, tree_row::<String, String>() + min_string_heap_bytes(k) + min_string_heap_bytes(v))?;
            }
        }
        for call in &parsed.calls {
            total = add(
                total,
                min_string_heap_bytes(&call.enclosing_key)
                    + min_string_heap_bytes(&call.callee_expr),
            )?;
            if !call.local_types.is_empty() {
                total = add(total, BTREE_LEAF_FLOOR)?;
                for (k, v) in &call.local_types {
                    total = add(
                        total,
                        tree_row::<String, String>() + min_string_heap_bytes(k) + min_string_heap_bytes(v),
                    )?;
                }
            }
        }
        for d in &parsed.dynamics {
            total = add(
                total,
                min_string_heap_bytes(&d.enclosing_key) + min_string_heap_bytes(&d.raw_target),
            )?;
        }
        for h in &parsed.heritage {
            total = add(
                total,
                min_string_heap_bytes(&h.sub_key) + min_string_heap_bytes(&h.target_name),
            )?;
        }
        Ok(total)
    }

    fn ts_js_export_meta_bytes<
        E: ResolverRows<PartitionEdge>,
        U: ResolverRows<UnresolvedReference>,
        D: ResolverKeys,
    >(
        parsed: &ParsedTsJsFile,
        resolved: &ResolvedTsJsFile<E, U, D>,
    ) -> Result<usize, ResourceBudgetError> {
        use crate::partition_driver::add_work;
        const RESOURCE: &str = "ts-js-cache-export-meta";
        let add = |acc: usize, n: usize| add_work(acc, n, RESOURCE);
        let mut total = min_string_heap_bytes(&parsed.extraction.rel_path)
            + min_string_heap_bytes(&parsed.content_blake3)
            + min_string_heap_bytes(&parsed.body_fp)
            + min_string_heap_bytes(&parsed.file_resolution_fp)
            + min_string_heap_bytes(&resolved.summary.resolution_fp)
            + min_string_heap_bytes(parsed.extraction.parse_status.as_str());
        if resolved.forward_file_deps.iter_rows().len() > 0 {
            total = add(total, 640)?;
            for d in resolved.forward_file_deps.iter_rows() {
                total = add(total, tree_row::<String, ()>() + min_string_heap_bytes(d))?;
            }
        }
        if resolved.unresolved_waiters.iter_rows().len() > 0 {
            total = add(total, 640)?;
            for w in resolved.unresolved_waiters.iter_rows() {
                total = add(total, tree_row::<String, ()>() + min_string_heap_bytes(w))?;
            }
        }
        Ok(total)
    }

    impl TsJsPartitionDriver {
        fn parse(
            &mut self, batch: &SourceBatch<'_>, scratch: &mut RustBatchScratch, compact_receiver_types: bool,
        ) -> Result<ParsedTsJsFile, ResourceBudgetError> {
            let path_bytes = batch.entry.rel_path.len();
            let bytes = batch.bytes();
            let source_len = bytes.len();
            parse_ts_js_file_with_syntax(&batch.entry.rel_path, bytes, &mut self.parser, compact_receiver_types, Some(scratch), |tree, scratch| {
                admit_ts_js_syntax(tree.root_node(), path_bytes, source_len, scratch)
            })
        }
    }

    fn retain_provider_summary(parsed: &mut ParsedTsJsFile) {
        parsed.imports = Vec::new();
        parsed.side_effect_imports = Vec::new();
        parsed.calls = Vec::new();
        parsed.dynamics = Vec::new();
        parsed.heritage = Vec::new();
        parsed.extraction.unrepresentable_symbols = Vec::new();
        for sym in &mut parsed.extraction.symbols {
            sym.docstring = None;
        }
    }

    pub(crate) fn resolve_cached_ts_js_edits(
        rows: &mut Vec<crate::ir_cache::HydratedPartitionFile>,
        batches: &SourceBatches<'_>,
        old_manifests: &BTreeMap<String, Vec<u8>>,
        limits: priornoesis_storage::IrCacheLimits,
        gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize, String), crate::ir_cache::CompactCacheLoadError> {
        use crate::ir_cache::CachedEditClosure;
        use cache_codec::{decode_parsed_admitted, decode_resolved_admitted, read_provider_summary, validate_cached_file_admitted};

        let context = catalog(batches, gov)?;
        let old_manifest_fp = compute_effective_ts_js_manifest_fp(old_manifests);
        let manifest_changed = old_manifest_fp != context.fingerprint;
        let mut force_resolve = manifest_changed || context.configs.iter()
            .any(|(_, config)| config.unsupported_error.is_some());
        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::TsJs);
        let _plan = admit_working_set(gov, "ts-js-cache-edit-plan", &[
            (previous.len(), size_of::<&str>() + tree_row::<u32, ()>() * 2),
            (context.configs.iter().len(), size_of::<&str>() + size_of::<crate::ir_cache::HydratedPartitionFile>()
                + 4 * tree_row::<usize, ()>() + tree_row::<usize, (Vec<u8>, AdmissionGuard)>()),
        ])?;
        let old_paths: Vec<_> = previous.iter().map(|row| row.rel_path.as_str()).collect();
        let new_paths: Vec<_> = context.configs.iter().map(|(path, _)| path.as_str()).collect();
        let mut closure = CachedEditClosure::new(&previous, &old_paths, &new_paths, gov)?;
        let mut driver = TsJsPartitionDriver::default();
        let mut exports = FileExportSummaries::default();
        let mut edits = BTreeMap::new();
        let mut decoded = 0;
        for (index, row) in previous.iter().enumerate() {
            let (resolved, _resolved_guard) = {
                let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
                decode_resolved_admitted(&resolved_bytes, limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes, &mut decoded, gov)?
            };
            {
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let (parsed, _parsed_guard) = read_provider_summary(&parsed_bytes, gov)?;
                validate_cached_file_admitted(row, &parsed, &resolved, &old_manifest_fp, gov)?;
            }
            force_resolve |= resolved.has_unsupported_config;
            let probe_changed = resolved.probed_targets.iter().any(|probe| {
                let path = probe.probed_rel_path.as_str();
                old_paths.binary_search(&path).is_ok() != new_paths.binary_search(&path).is_ok()
            });
            closure.previous_file(index, probe_changed, row.resolution_completeness == "conservative_approximate");
        }
        drop(old_paths);

        let mut previous = previous.into_iter().peekable();
        for (index, entry) in batches.entries(PartitionKind::TsJs)
            .filter(|entry| context.configs.contains(&entry.rel_path)).enumerate()
        {
            while previous.peek().is_some_and(|row| row.rel_path < entry.rel_path) {
                previous.next();
            }
            let old = previous.next_if(|row| row.rel_path == entry.rel_path);
            let unchanged = old.as_ref().is_some_and(|row| {
                let mut digest = [0; 32];
                hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entry.content_blake3
            });
            let (mut provider, _provider_guard) = if unchanged {
                let row = old.expect("matching digest has a cached row");
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                let (provider, summary_guard) = read_provider_summary(&parsed_bytes, gov)?;
                rows.push(row);
                (provider, Some(summary_guard))
            } else {
                let batch = batches.read_batch(entry, gov)?;
                let mut scratch = batch.rust_scratch(gov)?;
                let parsed = driver.parse(&batch, &mut scratch, true)?;
                let wire_lb = ts_js_parsed_wire_lower_bound(&parsed)?;
                let clone_bytes = ts_js_parsed_clone_working_bytes(&parsed)?;
                let (payload, hold) = cache_codec::encode_parsed_admitted_ref(
                    &parsed,
                    wire_lb,
                    clone_bytes,
                    limits.max_blob_bytes,
                    gov,
                )
                .map_err(crate::ir_cache::CompactCacheLoadError::Cache)?;
                let (payload, hold) = crate::ir_cache::compress_admitted_cache_blob(payload, Some(hold), gov)?;
                edits.insert(index, (payload, hold));
                if let Some(row) = &old {
                    let surface = row.file_resolution_fp != parsed.file_resolution_fp;
                    let propagate = surface || row.parse_status != parsed.extraction.parse_status.as_str()
                        || row.has_wildcard_import || parsed.reexports.iter().any(|export| export.is_wildcard);
                    let approximate = (row.resolution_completeness == "conservative_approximate"
                        || ts_js_is_approx(&parsed, false)) && (row.body_fp != parsed.body_fp || surface);
                    closure.dirty_file(index, propagate, approximate);
                } else {
                    closure.added_file(index);
                }
                rows.push(old.unwrap_or_else(|| crate::ir_cache::HydratedPartitionFile::pending(
                    entry.rel_path.clone(), PartitionKind::TsJs,
                )));
                (parsed, None)
            };
            retain_provider_summary(&mut provider);
            let capacity = retained_capacity(&provider)?;
            exports.insert(provider, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), capacity, gov)?;
            drop(_provider_guard);
        }
        drop(previous);

        let mut lookup = SummaryCapacity::default();
        for (path, file) in exports.iter() {
            lookup.add(tree_row::<String, ()>())?;
            lookup.text(path)?;
            for (name, key) in &file.exported_names {
                lookup.add(tree_row::<String, String>())?;
                lookup.texts([name, key])?;
            }
        }
        let parsed_count = edits.len();
        let resolved = closure.resolve(&new_paths, rows, force_resolve, gov, |index, row, gov| {
            let changed = edits.remove(&index);
            let (parsed, _parsed_guard) = if let Some((payload, _hold)) = changed.as_ref() {
                let parsed_bytes = crate::ir_cache::admit_stored_payload(
                    payload,
                    priornoesis_storage::IrCacheLimits {
                        max_blob_bytes: usize::MAX,
                        max_total_hydrated_bytes: limits.max_total_hydrated_bytes.max(
                            crate::ir_cache::stored_uncompressed_len(payload),
                        ),
                        ..limits
                    },
                    gov,
                )?;
                decode_parsed_admitted(
                    &parsed_bytes,
                    usize::MAX,
                    limits.max_total_hydrated_bytes.max(parsed_bytes.len()),
                    &mut 0,
                    gov,
                    true,
                )?
            } else {
                let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                decode_parsed_admitted(&parsed_bytes, limits.max_blob_bytes,
                    limits.max_total_hydrated_bytes.max(parsed_bytes.len()), &mut 0, gov, false)?
            };
            let _query = admit_working_set(gov, "ts-js-resolver", &[
                (1, lookup.bytes()), (parsed.imports.len(), tree_row::<String, String>()),
            ])?;
            let mut output = ResolverOutputAdmission::new(gov)?;
            let resolved = resolve_ts_js_file_with_output::<CompactResolverRows<_>, CompactResolverRows<_>, CompactResolverRows<_>>(
                &row.rel_path, &parsed, &exports, &context.configs, &context.configs,
                &context.fingerprint, true, Some(&mut output),
            )?;
            let parsed_wire_lb = ts_js_parsed_wire_lower_bound(&parsed)?;
            let parsed_spine = ts_js_parsed_dto_spine_bytes(&parsed)?;
            let resolved_wire_lb = ts_js_resolved_wire_lower_bound(&resolved)?;
            let resolved_spine = ts_js_resolved_dto_spine_bytes(&resolved)?;
            let meta_bytes = ts_js_export_meta_bytes(&parsed, &resolved)?;
            let _meta_guard = admit_working_set(gov, "ts-js-cache-export-meta", &[(1, meta_bytes)])?;
            let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
            let rel_path = parsed.extraction.rel_path.clone();
            let content_blake3 = parsed.content_blake3.clone();
            let body_fp = parsed.body_fp.clone();
            let file_resolution_fp = parsed.file_resolution_fp.clone();
            let resolution_fp = resolved.summary.resolution_fp.clone();
            let resolution_completeness =
                crate::ir_cache::completeness_str(resolved.summary.resolution_completeness);
            let parse_status = parsed.extraction.parse_status.as_str().to_string();
            let parse_error_count = parsed.extraction.parse_error_count;
            let has_wildcard_import = parsed.reexports.iter().any(|re| re.is_wildcard);
            let forward_file_deps: BTreeSet<String> = resolved.forward_file_deps.iter_rows().cloned().collect();
            let unresolved_waiter_keys: BTreeSet<String> = resolved.unresolved_waiters.iter_rows().cloned().collect();
            drop(_query);
            drop(changed);
            let (parsed_payload, p_guard) = cache_codec::encode_parsed_owned(
                parsed, parsed_wire_lb, parsed_spine, max_blob, gov,
            )?;
            drop(_parsed_guard);
            let (resolved_payload, r_guard) = cache_codec::encode_resolved_owned(
                resolved, resolved_wire_lb, resolved_spine, max_blob, gov,
            )?;
            drop(output);
            crate::ir_cache::AdmittedCacheRow::new(
                crate::ir_cache::ExportedPartitionFile {
                    rel_path,
                    partition: "ts_js",
                    content_blake3,
                    body_fp,
                    file_resolution_fp,
                    resolution_fp,
                    resolution_completeness,
                    parse_status,
                    parse_error_count,
                    has_wildcard_import,
                    parsed_payload,
                    resolved_payload,
                    forward_file_deps,
                    dep_group: None,
                    unresolved_waiter_keys,
                },
                p_guard,
                r_guard,
                _meta_guard,
            )?
            .into_hydrated(gov)
        })?;
        Ok((parsed_count, resolved, context.fingerprint))
    }

    fn emit_declarations(
        file: u32, parsed: &ParsedTsJsFile, resolution_fp: &str,
        sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
    ) -> Result<(), PublishError> {
        let extracted = &parsed.extraction;
        crate::partition_driver::visit_keyed_declarations(
            &extracted.rel_path, &extracted.symbols, |symbol| &symbol.key, gov,
            |key, symbol, gov| {
                let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                    .map(|value| value.as_storage_string());
                let fields = declaration_fields(parsed, resolution_fp, key, symbol, fingerprint.as_deref());
                sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
            },
        )
    }

    impl LanguagePartitionDriver for TsJsPartitionDriver {
        fn kind(&self) -> PartitionKind { PartitionKind::TsJs }

        fn extract_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let kind = self.kind();
            if batches.entries(kind).next().is_none() {
                return Ok(());
            }
            self.context = Some(catalog(batches, gov)?);
            batches.process(kind, gov, |batch, gov| self.extract_batch(batch, sink, gov))
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let ctx = self.context.as_ref().expect("TS/JS configurations loaded");
            if !ctx.configs.contains(&batch.entry.rel_path) {
                return Ok(());
            }
            let mut scratch = batch.rust_scratch(gov)?;
            let mut parsed = self.parse(batch, &mut scratch, true)?;
            let ctx = self.context.as_ref().expect("TS/JS configurations loaded");
            let path = &parsed.extraction.rel_path;
            let fp = framed_blake3_128_pair(&parsed.file_resolution_fp, &ctx.fingerprint);
            let summary = declaration_file(path, &parsed.extraction.module_name, &parsed.content_blake3);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            emit_declarations(file, &parsed, &fp, sink, gov)?;
            retain_provider_summary(&mut parsed);
            let bytes = retained_capacity(&parsed)?;
            self.exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), bytes, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            let Some(ctx) = self.context.take() else { return Ok(()) };
            let exports = std::mem::take(&mut self.exports);
            let mut lookup = SummaryCapacity::default();
            for (path, file) in exports.iter() {
                lookup.add(tree_row::<String, ()>())?;
                lookup.text(path)?;
                for (name, key) in &file.exported_names {
                    lookup.add(tree_row::<String, String>())?;
                    lookup.texts([name, key])?;
                }
            }
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                if !ctx.configs.contains(&batch.entry.rel_path) {
                    return Ok(());
                }
                let mut scratch = batch.rust_scratch(gov)?;
                let parsed = self.parse(batch, &mut scratch, true)?;
                let path = parsed.extraction.rel_path.as_str();
                let _query = admit_working_set(gov, "ts-js-resolver", &[
                    (1, lookup.bytes()), (parsed.imports.len(), tree_row::<String, String>()),
                    (1, batch.bytes().len()),
                ])?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let resolved = resolve_ts_js_file_with_output::<CompactResolverRows<_>, CompactResolverRows<_>, CompactResolverRows<_>>(
                    path, &parsed, &exports, &ctx.configs, &ctx.configs,
                    &ctx.fingerprint, cache_rows.is_some(), Some(&mut output),
                )?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                for edge in resolved.edges.iter_rows() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in resolved.unresolved_references.iter_rows() {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(sink, kind, path, resolved.forward_file_deps.iter_rows().map(String::as_str),
                    resolved.unresolved_waiters.iter_rows().map(String::as_str), true, gov)?;
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let parsed_wire_lb = ts_js_parsed_wire_lower_bound(&parsed)?;
                    let resolved_wire_lb = ts_js_resolved_wire_lower_bound(&resolved)?;
                    let parsed_spine = ts_js_parsed_dto_spine_bytes(&parsed)?;
                    let resolved_spine = ts_js_resolved_dto_spine_bytes(&resolved)?;
                    let meta_bytes = ts_js_export_meta_bytes(&parsed, &resolved)?;
                    let max_blob = priornoesis_storage::MAX_BLOB_BYTES;
                    let encode_res = if parsed_wire_lb > max_blob || resolved_wire_lb > max_blob {
                        Err(crate::ir_cache::IrCacheError::CapExceeded(format!(
                            "TS/JS cache row wire lower bound ({parsed_wire_lb} / {resolved_wire_lb}) exceeds MAX_BLOB_BYTES {max_blob}"
                        )))
                    } else {
                        match admit_working_set(gov, "ts-js-cache-export-meta", &[(1, meta_bytes)]) {
                            Err(ResourceBudgetError::WorkingBudgetExceeded { .. }) => {
                                Err(crate::ir_cache::IrCacheError::CapExceeded(
                                    "TS/JS cache row metadata exceeds transient working budget".into(),
                                ))
                            }
                            Err(error) => return Err(PublishError::ResourceBudget(error)),
                            Ok(meta_guard) => {
                                let rel_path = parsed.extraction.rel_path.clone();
                                let content_blake3 = parsed.content_blake3.clone();
                                let body_fp = parsed.body_fp.clone();
                                let file_resolution_fp = parsed.file_resolution_fp.clone();
                                let resolution_fp = resolved.summary.resolution_fp.clone();
                                let resolution_completeness = crate::ir_cache::completeness_str(
                                    resolved.summary.resolution_completeness,
                                );
                                let parse_status = parsed.extraction.parse_status.as_str().to_string();
                                let parse_error_count = parsed.extraction.parse_error_count;
                                let has_wildcard_import =
                                    parsed.reexports.iter().any(|re| re.is_wildcard);
                                let forward_file_deps: BTreeSet<String> =
                                    resolved.forward_file_deps.iter_rows().cloned().collect();
                                let unresolved_waiter_keys: BTreeSet<String> =
                                    resolved.unresolved_waiters.iter_rows().cloned().collect();
                                drop(_query);
                                match cache_codec::encode_parsed_owned(
                                    parsed,
                                    parsed_wire_lb,
                                    parsed_spine,
                                    max_blob,
                                    gov,
                                ) {
                                    Err(err) => Err(err),
                                    Ok((parsed_payload, p_guard)) => {
                                        drop(scratch);
                                        match cache_codec::encode_resolved_owned(
                                            resolved,
                                            resolved_wire_lb,
                                            resolved_spine,
                                            max_blob,
                                            gov,
                                        ) {
                                            Err(err) => Err(err),
                                            Ok((resolved_payload, r_guard)) => {
                                                drop(output);
                                                let row = crate::ir_cache::AdmittedCacheRow::new(
                                                    crate::ir_cache::ExportedPartitionFile {
                                                        rel_path,
                                                        partition: "ts_js",
                                                        content_blake3,
                                                        body_fp,
                                                        file_resolution_fp,
                                                        resolution_fp,
                                                        resolution_completeness,
                                                        parse_status,
                                                        parse_error_count,
                                                        has_wildcard_import,
                                                        parsed_payload,
                                                        resolved_payload,
                                                        forward_file_deps,
                                                        dep_group: None,
                                                        unresolved_waiter_keys,
                                                    },
                                                    p_guard,
                                                    r_guard,
                                                    meta_guard,
                                                );
                                                if !crate::ir_cache::deliver_cache_row(capture, row)? {
                                                    cache_rows = None;
                                                }
                                                return Ok(());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    };
                    if !capture(encode_res) {
                        cache_rows = None;
                    }
                }
                Ok(())
            })
        }
    }
}

pub(crate) use cache_codec::emit_cached_ts_js;
pub(crate) use compact_driver::{resolve_cached_ts_js_edits, TsJsPartitionDriver};

#[cfg(test)]
pub(crate) fn s4_test_read_provider_summary_bytes(
    bytes: &[u8],
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    cache_codec::read_provider_summary(bytes, gov).map(|_| ())
}

#[cfg(all(test, feature = "compact-test-support", feature = "lang-typescript"))]
#[test]
fn s3d_ts_js_streaming_projection() {

    let root = tempfile::tempdir().unwrap();
    let sources = BTreeMap::from([
        ("src/dep.ts".to_owned(), b"export class Item { run(): number { return 1; } }".to_vec()),
        ("src/index.ts".to_owned(), b"export { Item } from './dep';".to_vec()),
        ("app.ts".to_owned(), b"import { Item } from '@fixtures';\nexport function use(x: Item) { return x.run(); }\n/** Shared docs. */\nexport const first = 1, second = 2;".to_vec()),
    ]);
    let manifests = BTreeMap::from([
        ("tsconfig.json".to_owned(), br#"{"compilerOptions":{"moduleResolution":"bundler","baseUrl":".","paths":{"@fixtures":["src/index"]}}}"#.to_vec()),
    ]);
    for (path, bytes) in sources.iter().chain(&manifests) {
        let target = root.path().join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, bytes).unwrap();
    }
    let legacy = crate::workspace_ir::WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &sources, &manifests,
    ).unwrap();
    let opts = crate::scanner::ScanOptions::default();
    let inventory = crate::scanner::scan_workspace_inventory_with_options(root.path(), &Default::default(), opts).unwrap();
    let mut governor = crate::resource::ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &inventory, opts.enabled_langs_mask, &mut governor,
    ).unwrap();
    assert_eq!(&compact.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    assert!(legacy.graph().edges.iter().any(|edge|
        edge.relation == RelationKind::Calls && edge.provenance.site_file == "app.ts"));
    for name in ["first", "second"] {
        let declaration = legacy.graph().nodes.values().find(|node| node.name == name).unwrap();
        assert_eq!(declaration.docstring.as_deref(), Some("Shared docs."));
    }
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

    let mut rows = Vec::new();
    let graph = crate::workspace_ir::WorkspaceGraphBuilder::build_compact_for_publish_with_cache(
        root.path(), &inventory, opts.enabled_langs_mask, &mut governor,
        Some(&mut |row| { rows.push(row.unwrap().into_parts().0); true }),
    ).unwrap();
    rows.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    assert_eq!(rows, legacy.export_cache_snapshot().unwrap());
    assert_eq!(&graph.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(graph);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}

#[cfg(all(test, feature = "lang-typescript"))]
mod s4_ts_ownership_tests {
    use super::*;
    use crate::partition_driver::{LanguagePartitionDriver, SourceBatches};
    use crate::resource::{ResourceBudgetConfig, ResourceBudgetError, ResourceGovernor};
    use crate::workspace_ir::PartitionKind;

    #[test]
    fn s4_ts_import_reexport_heritage_fanout_fails_closed_before_allocation() {
        let dir = tempfile::tempdir().unwrap();
        let long_spec = "x".repeat(4096);
        let specifiers: String = (0..12_000)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let src = format!("import {{{specifiers}}} from './{long_spec}';\nexport const x = 1;\n");
        std::fs::write(dir.path().join("fanout.ts"), src.as_bytes()).unwrap();

        let opts = crate::scanner::ScanOptions::default();
        let inventory = crate::scanner::scan_workspace_inventory_with_options(
            dir.path(), &Default::default(), opts,
        ).unwrap();
        // Projected cloned specifier bytes exceed 4 * 12_000 * 4096 (~196 MB) > 128 MiB limit.
        let mut governor = ResourceGovernor::new(ResourceBudgetConfig::default());
        let batches = SourceBatches::open(dir.path(), &inventory, opts.enabled_langs_mask).unwrap();
        let mut driver = TsJsPartitionDriver::default();
        let mut sink = crate::compact_ir::CompactGraphSink::new(&mut governor).unwrap();
        let err = driver.extract_partition(&batches, &mut sink, &mut governor).unwrap_err();
        assert!(matches!(
            err,
            crate::publish::PublishError::ResourceBudget(ResourceBudgetError::WorkingBudgetExceeded {
                resource: "parser-collections", ..
            })
        ));
        drop(sink);
        drop(driver);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn s4_ts_dense_btreemap_call_sites_leaf_floor_admitted() {
        let dir = tempfile::tempdir().unwrap();
        let mut src = String::from("class Foo { bar(): number { return 1; } }\nexport function go() {\n  const x = new Foo();\n");
        for _ in 0..300 {
            src.push_str("  x.bar();\n");
        }
        src.push_str("}\n");
        std::fs::write(dir.path().join("calls.ts"), src.as_bytes()).unwrap();

        let opts = crate::scanner::ScanOptions::default();
        let inventory = crate::scanner::scan_workspace_inventory_with_options(
            dir.path(), &Default::default(), opts,
        ).unwrap();
        // 300 CallSites each retaining a non-empty BTreeMap LeafNode (~640B) must exceed a 128 KiB budget cleanly.
        let mut governor = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 128 * 1024,
            ..ResourceBudgetConfig::default()
        });
        let batches = SourceBatches::open(dir.path(), &inventory, opts.enabled_langs_mask).unwrap();
        let batch_entry = batches.entries(PartitionKind::TsJs).next().unwrap();
        let batch = batches.read_batch(batch_entry, &governor).unwrap();
        let mut scratch = batch.rust_scratch(&mut governor).unwrap();
        let mut cache = crate::ts_js::TsJsParserCache::new();
        let path_bytes = batch.entry.rel_path.len();
        let source_len = batch.bytes().len();
        let err = parse_ts_js_file_with_syntax(
            &batch.entry.rel_path,
            batch.bytes(),
            &mut cache,
            true,
            Some(&mut scratch),
            |tree, scratch| compact_driver::admit_ts_js_syntax(tree.root_node(), path_bytes, source_len, scratch),
        ).unwrap_err();
        assert!(matches!(err, ResourceBudgetError::WorkingBudgetExceeded { resource: "parser-collections", .. }));
        drop(scratch);
        drop(batch);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }

    #[test]
    fn s4_ts_direct_call_long_type_cache_enabled_matches_bypass() {
        use crate::ir_cache::{CacheLoadOutcome, CachePolicy, CacheWriteStatus};
        use crate::publish::{GraphPublisher, PublishOptions, PublishOutcome};
        use priornoesis_storage::IrCacheLimits;

        let long_ty = "T".repeat(16_384);
        let calls = "  target();\n".repeat(4_608);
        let src = format!(
            "export function target(): void {{}}\nexport function driver(param: {long_ty}): void {{\n{calls}}}\n"
        );
        assert!(src.len() >= 71_000);

        let dir = tempfile::tempdir().unwrap();
        let graphs_b = tempfile::tempdir().unwrap();
        let graphs_e = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("witness.ts"), src.as_bytes()).unwrap();
        let res_b = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs_b.path(),
            &PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Bypass,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(res_b.cache_stats.write_status, CacheWriteStatus::Bypassed);

        let res_e = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs_e.path(),
            &PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert_eq!(res_e.cache_stats.write_status, CacheWriteStatus::Written);

        let layout_b = GraphPublisher::layout_for_worktree(dir.path(), graphs_b.path()).unwrap();
        let layout_e = GraphPublisher::layout_for_worktree(dir.path(), graphs_e.path()).unwrap();
        let mut bytes_b = std::fs::read(layout_b.snapshot_path(1)).unwrap();
        let mut bytes_e = std::fs::read(layout_e.snapshot_path(1)).unwrap();
        assert_eq!(bytes_b.len(), bytes_e.len());
        let normalize = |b: &mut Vec<u8>| {
            if b.len() >= 128 {
                b[16..24].fill(0);
                b[24..56].fill(0);
                b[113..121].fill(0);
            }
            if b.len() >= 240 {
                let off = b.len() - 240;
                b[off..off + 8].fill(0);
            }
        };
        normalize(&mut bytes_b);
        normalize(&mut bytes_e);
        assert_eq!(bytes_b, bytes_e);

        // Edit and verify warm cache reuse works cleanly.
        let edited = src.replace("target();\n", "target();\n// comment\n");
        std::fs::write(dir.path().join("witness.ts"), edited.as_bytes()).unwrap();
        let res_warm = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs_e.path(),
            &PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(res_warm.outcome, PublishOutcome::Published { generation_id: 2, .. }));
        assert_eq!(res_warm.cache_stats.load_outcome, CacheLoadOutcome::Hit);
        assert_eq!(res_warm.cache_stats.write_status, CacheWriteStatus::Written);
    }

    #[test]
    fn s4_ts_member_call_long_type_cache_fails_closed_before_dto_or_rkyv() {
        use crate::ir_cache::{CachePolicy, CacheWriteStatus};
        use crate::publish::{GraphPublisher, PublishOptions, PublishOutcome};
        use priornoesis_storage::IrCacheLimits;

        // Adversarial member-call shape: every call retains x -> long_ty (~75.5 MiB) > MAX_BLOB_BYTES (32 MiB).
        // Must still publish valid graph and reject cache row at wire lower bound before DTO/rkyv allocation.
        let long_ty = "M".repeat(16_384);
        let calls = "  x.run();\n".repeat(4_608);
        let src = format!(
            "export function target(): void {{}}\nexport function driver(x: {long_ty}): void {{\n{calls}}}\n"
        );
        let dir = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("member_witness.ts"), src.as_bytes()).unwrap();
        let res = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(res.outcome, PublishOutcome::Published { generation_id: 1, .. }));
        assert!(matches!(
            res.cache_stats.write_status,
            CacheWriteStatus::QuotaExceededSkipped { .. }
        ));
    }

    #[test]
    fn s4_ts_cache_encode_independent_payload_dimensions() {
        // Vary binding payload length while keeping call count small and equal -> wire_lb scales linearly with byte length, NOT fixed 64 B.
        let build_file = |type_len: usize, call_count: usize| -> ParsedTsJsFile {
            let ty = "A".repeat(type_len);
            let mut src = format!("export function driver(x: {ty}): void {{\n");
            for _ in 0..call_count {
                src.push_str("  x.run();\n");
            }
            src.push_str("}\n");
            let mut cache = crate::ts_js::TsJsParserCache::new();
            parse_ts_js_file("dim.ts", src.as_bytes(), &mut cache)
        };
        let small = build_file(16, 100);
        let long_payload = build_file(8_192, 100);
        let lb_small = compact_driver::ts_js_parsed_wire_lower_bound(&small).unwrap();
        let lb_long = compact_driver::ts_js_parsed_wire_lower_bound(&long_payload).unwrap();
        assert!(lb_long > lb_small + 700_000);
        let clone_long = compact_driver::ts_js_parsed_clone_working_bytes(&long_payload).unwrap();
        assert!(clone_long > lb_long);
    }

    #[test]
    fn s4_ts_cache_encode_tight_budget_denial_and_prior_generation_preserved() {
        use crate::ir_cache::CachePolicy;
        use crate::publish::{GraphPublisher, PublishOptions, PublishOutcome};
        use priornoesis_storage::IrCacheLimits;

        let dir = tempfile::tempdir().unwrap();
        let graphs = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.ts"), b"export const a = 1;\n").unwrap();
        let p1 = GraphPublisher::publish_worktree_with_cache_options(
            dir.path(),
            graphs.path(),
            &PublishOptions::default(),
            &mut crate::publish::PublishHooks::default(),
            crate::scanner::ScanOptions::default(),
            CachePolicy::Enabled,
            IrCacheLimits::default(),
        )
        .unwrap();
        assert!(matches!(p1.outcome, PublishOutcome::Published { generation_id: 1, .. }));

        // Test encode_parsed_owned directly against tight working budget (256 KiB < 5 MiB wire).
        let long_ty = "B".repeat(4_096);
        let calls = "  x.run();\n".repeat(1_200);
        let src = format!("export function driver(x: {long_ty}): void {{\n{calls}}}\n");
        let mut cache = crate::ts_js::TsJsParserCache::new();
        let parsed = parse_ts_js_file("big.ts", src.as_bytes(), &mut cache);
        let lb = compact_driver::ts_js_parsed_wire_lower_bound(&parsed).unwrap();
        let spine = compact_driver::ts_js_parsed_dto_spine_bytes(&parsed).unwrap();
        let mut tight_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 256 * 1024,
            ..ResourceBudgetConfig::default()
        });
        let err = cache_codec::encode_parsed_owned(
            parsed,
            lb,
            spine,
            priornoesis_storage::MAX_BLOB_BYTES,
            &mut tight_gov,
        )
        .map(|_| ())
        .unwrap_err();
        assert!(matches!(err, crate::ir_cache::IrCacheError::CapExceeded(_)));
        assert_eq!(tight_gov.ledger_snapshot().managed_total_bytes, 0);

        // Prior cache generation 1 remains intact on disk.
        let layout = GraphPublisher::layout_for_worktree(dir.path(), graphs.path()).unwrap();
        let mut lock = priornoesis_storage::WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let compat = crate::ir_cache::IrCacheCompatKey::current_default_for_layout(&layout);
        let (v, out, _) = crate::ir_cache::IrCache::load_verified_v2(
            &layout, &guard, &compat, IrCacheLimits::default(), CachePolicy::Enabled, None,
        )
        .unwrap();
        assert_eq!(out, crate::ir_cache::CacheLoadOutcome::Hit);
        assert!(v.is_some());
    }

    #[test]
    fn s4_ts_directive_sibling_class_and_tight_budget_denial() {
        let dir = tempfile::tempdir().unwrap();
        let directives = "\"use strict\";\n".repeat(256);
        let src = format!(
            "namespace A {{ {directives} export class C {{ m() {{ return 1; }} }} }}\n\
             namespace B {{ export class D {{ n() {{ return 2; }} }} }}\n"
        );
        std::fs::write(dir.path().join("dir_class.ts"), src.as_bytes()).unwrap();
        let opts = crate::scanner::ScanOptions::default();
        let inventory = crate::scanner::scan_workspace_inventory_with_options(
            dir.path(), &Default::default(), opts,
        )
        .unwrap();
        let batches = SourceBatches::open(dir.path(), &inventory, opts.enabled_langs_mask).unwrap();
        let mut ok_gov = ResourceGovernor::new(ResourceBudgetConfig::default());
        let mut driver = TsJsPartitionDriver::default();
        let mut sink = crate::compact_ir::CompactGraphSink::new(&mut ok_gov).unwrap();
        driver.extract_partition(&batches, &mut sink, &mut ok_gov).unwrap();
        drop(sink);
        drop(driver);
        assert_eq!(ok_gov.ledger_snapshot().managed_total_bytes, 0);

        // Tight budget denial leaves zero leaked governor bytes.
        let mut tight_gov = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 1024,
            ..ResourceBudgetConfig::default()
        });
        let mut driver2 = TsJsPartitionDriver::default();
        let mut sink2 = crate::compact_ir::CompactGraphSink::new(&mut tight_gov).unwrap();
        let err = driver2.extract_partition(&batches, &mut sink2, &mut tight_gov).unwrap_err();
        assert!(matches!(err, crate::publish::PublishError::ResourceBudget(_)));
        drop(sink2);
        drop(driver2);
        assert_eq!(tight_gov.ledger_snapshot().managed_total_bytes, 0);
    }
}

// The fixture is TypeScript; JavaScript-only builds do not extract it.
#[cfg(all(test, feature = "compact-test-support", feature = "lang-typescript"))]
mod s4_hydration_decode_tests {
    use super::cache_codec::{decode_parsed_admitted, decode_resolved_admitted, read_provider_summary, validate_cached_file_admitted};
    use crate::ir_cache::decode_admission_controls::{covered, covered_and_denied, rows};
    use crate::workspace_ir::WorkspaceGraphBuilder;
    use std::collections::BTreeMap;

    #[test]
    fn s4_hydration_ts_js_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("  const v{i}: Holder = new Holder(); missingTarget{i:05}(v{i});\n")).collect();
            let defs: String = (0..decls).map(|i| format!("export function declared{i:05}(a: number, b: string): number {{ return a; }}\n")).collect();
            let sources = BTreeMap::from([
                ("src/heavy.ts".to_owned(), format!("import {{ tinyValue }} from './tiny';\nexport class Holder {{}}\n{defs}export function heavyEntry(x: number) {{\n  tinyValue();\n{body}}}\n").into_bytes()),
                ("src/tiny.ts".to_owned(), b"export function tinyValue(): number { return 1; }\n".to_vec()),
            ]);
            let manifests = BTreeMap::new();
            let mut builder = WorkspaceGraphBuilder::build_full_from_map_with_manifests(&sources, &manifests).unwrap();
            let rows = rows(builder.export_cache_snapshot().unwrap());
            let fp = crate::ts_js_ir::compute_effective_ts_js_manifest_fp(&manifests);
            for row in rows.iter().filter(|row| row.partition == "ts_js" || row.partition == "typescript") {
                let label = format!("ts calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_parsed_admitted(&row.parsed_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_resolved_admitted(&row.resolved_payload, limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} provider summary"), |gov| read_provider_summary(&row.parsed_payload, gov));
                covered_and_denied(&format!("{label} validation"), |gov| {
                    let (parsed, parsed_guard) = read_provider_summary(&row.parsed_payload, gov)?;
                    let (resolved, resolved_guard) = decode_resolved_admitted(&row.resolved_payload, usize::MAX, usize::MAX, &mut 0, gov)?;
                    validate_cached_file_admitted(row, &parsed, &resolved, &fp, gov)?;
                    Ok((parsed, parsed_guard, resolved, resolved_guard))
                });
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_parsed_admitted(&row.parsed_payload, usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(crate::resource::ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
            assert!(rows.iter().any(|row| row.rel_path == "src/heavy.ts"), "{:?}", rows.iter().map(|r| (&r.rel_path, &r.partition)).collect::<Vec<_>>());
        }
    }
}
