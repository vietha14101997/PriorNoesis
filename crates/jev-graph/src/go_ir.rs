use crate::go_lang::{
    extract_go_file_with_parser, extract_named_type_ref, go_dir_of, new_go_parser,
    normalize_go_rel_path, GoBodyEvent, GoEmbedEdgeSpec, GoExplicitIfaceAssertion,
    GoFileBuildMeta, GoFileExtraction, GoFunctionBodyEvents, GoImportSpec, GoParseStatus,
    GoStructFieldType, GoSymbol, GoTypeRefSite,
};
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrIdentityStability, IrInvariantError, IrNode,
    IrResolutionCompleteness, NodeIdentityKind, ProbeOutcome, ProbedTarget,
    ReverseDependencyIndex, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
    verify_p1_ir_01_postcondition,
};
use crate::ir_cache::{
    completeness_str, decode_rkyv, encode_rkyv, ExportedPartitionFile, FileIrSummaryDto,
    HydratedPartitionFile, IrCacheError, IrNodeDto, ProbedTargetDto, UnresolvedReferenceDto,
};
use crate::scanner::{scan_workspace_worktree, GO_SEMANTICS_COMPAT_VER};
use crate::{FileCapability, RelationKind};
use jev_symbol::{Fingerprint, SymbolKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tree_sitter::Parser;

#[inline]
pub fn is_go_manifest(rel_path: &str) -> bool {
    let fname = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(fname, "go.mod" | "go.work")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoReplaceRule {
    old_module: String,
    target_rel: String,
    raw_target: String,
    unsafe_escape: bool,
    version_qualified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoModManifest {
    rel_path: String,
    dir: String,
    module_path: String,
    replaces: Vec<GoReplaceRule>,
    malformed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoWorkManifest {
    rel_path: String,
    dir: String,
    uses: Vec<(String, bool)>, // (normalized_dir, unsafe_escape)
    replaces: Vec<GoReplaceRule>,
    malformed: bool,
}

fn join_rel_dir(base_dir: &str, rel: &str) -> Option<String> {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        return None;
    }
    let mut stack: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    let normalized = trimmed.replace('\\', "/");
    for seg in normalized.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop()?;
            }
            s => stack.push(s),
        }
    }
    Some(stack.join("/"))
}

fn strip_go_comment(line: &str) -> &str {
    match line.find("//") {
        Some(idx) => &line[..idx],
        None => line,
    }
}

fn unquote_mod_token(tok: &str) -> String {
    let t = tok.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner.to_string()
    } else if let Some(inner) = t.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        inner.to_string()
    } else {
        t.to_string()
    }
}

fn is_local_replace_target(raw: &str) -> bool {
    raw.starts_with("./")
        || raw.starts_with("../")
        || raw == "."
        || raw == ".."
        || raw.starts_with('/')
        || raw.starts_with('\\')
}

fn parse_go_mod(rel_path: &str, bytes: &[u8]) -> GoModManifest {
    let dir = go_dir_of(rel_path);
    let Ok(text) = std::str::from_utf8(bytes) else {
        return GoModManifest {
            rel_path: rel_path.to_string(),
            dir,
            module_path: String::new(),
            replaces: Vec::new(),
            malformed: true,
        };
    };
    let mut module_path = String::new();
    let mut replaces = Vec::new();
    let mut malformed = false;
    let mut in_block: Option<&str> = None;

    for raw_line in text.lines() {
        let line = strip_go_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(blk) = in_block {
            if line == ")" {
                in_block = None;
                continue;
            }
            if blk == "replace" {
                parse_replace_line(line, &dir, &mut replaces, &mut malformed);
            }
            continue;
        }
        if let Some(stripped) = line.strip_prefix("module ") {
            let rest = stripped.trim();
            if rest.is_empty() {
                malformed = true;
            } else {
                module_path = unquote_mod_token(rest.split_whitespace().next().unwrap_or(""));
            }
        } else if line == "replace (" || line.starts_with("replace (") {
            in_block = Some("replace");
        } else if let Some(stripped) = line.strip_prefix("replace ") {
            parse_replace_line(stripped.trim(), &dir, &mut replaces, &mut malformed);
        } else if line == "require (" || line.starts_with("require (") || line == "exclude (" || line == "retract (" {
            in_block = Some("other");
        }
    }
    if in_block.is_some() || module_path.is_empty() {
        malformed = true;
    }
    GoModManifest {
        rel_path: rel_path.to_string(),
        dir,
        module_path,
        replaces,
        malformed,
    }
}

fn parse_replace_line(
    line: &str,
    base_dir: &str,
    replaces: &mut Vec<GoReplaceRule>,
    malformed: &mut bool,
) {
    let Some((lhs, rhs)) = line.split_once("=>") else {
        *malformed = true;
        return;
    };
    let lhs_tokens: Vec<&str> = lhs.split_whitespace().collect();
    let old_mod = lhs_tokens
        .first()
        .map(|s| unquote_mod_token(s))
        .unwrap_or_default();
    let version_qualified = lhs_tokens.len() >= 2;
    let rhs_tok = rhs
        .split_whitespace()
        .next()
        .map(unquote_mod_token)
        .unwrap_or_default();
    if old_mod.is_empty() || rhs_tok.is_empty() {
        *malformed = true;
        return;
    }
    if is_local_replace_target(&rhs_tok) {
        match join_rel_dir(base_dir, &rhs_tok) {
            Some(target_rel) => replaces.push(GoReplaceRule {
                old_module: old_mod,
                target_rel,
                raw_target: rhs_tok,
                unsafe_escape: false,
                version_qualified,
            }),
            None => replaces.push(GoReplaceRule {
                old_module: old_mod,
                target_rel: String::new(),
                raw_target: rhs_tok,
                unsafe_escape: true,
                version_qualified,
            }),
        }
    } else if version_qualified {
        replaces.push(GoReplaceRule {
            old_module: old_mod,
            target_rel: String::new(),
            raw_target: rhs_tok,
            unsafe_escape: false,
            version_qualified: true,
        });
    }
}

fn parse_go_work(rel_path: &str, bytes: &[u8]) -> GoWorkManifest {
    let dir = go_dir_of(rel_path);
    let Ok(text) = std::str::from_utf8(bytes) else {
        return GoWorkManifest {
            rel_path: rel_path.to_string(),
            dir,
            uses: Vec::new(),
            replaces: Vec::new(),
            malformed: true,
        };
    };
    let mut uses = Vec::new();
    let mut replaces = Vec::new();
    let mut malformed = false;
    let mut in_block: Option<&str> = None;

    for raw_line in text.lines() {
        let line = strip_go_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(blk) = in_block {
            if line == ")" {
                in_block = None;
                continue;
            }
            if blk == "use" {
                let u = unquote_mod_token(line.split_whitespace().next().unwrap_or(""));
                if !u.is_empty() {
                    match join_rel_dir(&dir, &u) {
                        Some(d) => uses.push((d, false)),
                        None => uses.push((u, true)),
                    }
                }
            } else if blk == "replace" {
                parse_replace_line(line, &dir, &mut replaces, &mut malformed);
            }
            continue;
        }
        if line == "use (" || line.starts_with("use (") {
            in_block = Some("use");
        } else if let Some(stripped) = line.strip_prefix("use ") {
            let u = unquote_mod_token(stripped.split_whitespace().next().unwrap_or(""));
            if !u.is_empty() {
                match join_rel_dir(&dir, &u) {
                    Some(d) => uses.push((d, false)),
                    None => uses.push((u, true)),
                }
            }
        } else if line == "replace (" || line.starts_with("replace (") {
            in_block = Some("replace");
        } else if let Some(stripped) = line.strip_prefix("replace ") {
            parse_replace_line(stripped.trim(), &dir, &mut replaces, &mut malformed);
        }
    }
    if in_block.is_some() {
        malformed = true;
    }
    GoWorkManifest {
        rel_path: rel_path.to_string(),
        dir,
        uses,
        replaces,
        malformed,
    }
}

#[derive(Debug, Clone)]
struct GoWorkspaceModel {
    mods_by_dir: BTreeMap<String, GoModManifest>,
    works: Vec<GoWorkManifest>,
    global_manifest_fp: String,
}

impl GoWorkspaceModel {
    fn from_manifests(manifests: &BTreeMap<String, Vec<u8>>) -> Self {
        let mut mods_by_dir = BTreeMap::new();
        let mut works = Vec::new();
        let mut h = blake3::Hasher::new();
        h.update(b"GO_MANIFESTS_V1\0");
        for (rel, bytes) in manifests {
            let norm = normalize_go_rel_path(rel);
            if !is_go_manifest(&norm) {
                continue;
            }
            h.update(&(norm.len() as u32).to_le_bytes());
            h.update(norm.as_bytes());
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
            if norm.ends_with("go.mod") {
                let m = parse_go_mod(&norm, bytes);
                mods_by_dir.insert(m.dir.clone(), m);
            } else if norm.ends_with("go.work") {
                works.push(parse_go_work(&norm, bytes));
            }
        }
        Self {
            mods_by_dir,
            works,
            global_manifest_fp: hex::encode(&h.finalize().as_bytes()[..16]),
        }
    }

    fn nearest_mod_for_dir(&self, file_dir: &str) -> Option<&GoModManifest> {
        let mut cur = file_dir.to_string();
        loop {
            if let Some(m) = self.mods_by_dir.get(&cur) {
                return Some(m);
            }
            if cur.is_empty() {
                break;
            }
            cur = match cur.rsplit_once('/') {
                Some((parent, _)) => parent.to_string(),
                None => String::new(),
            };
        }
        None
    }

    /// Resolve an import path for a file in `caller_dir` using conservative 3-tier precedence:
    /// Tier 1: matching `go.work` local `replace`
    /// Tier 2: matching `caller_mod` local `replace`
    /// Tier 3: direct module path match (`caller_mod` + `go.work use`)
    /// Conflicting same-tier matches remain ambiguous; version-qualified or unsafe rules fail closed.
    fn resolve_import_dirs(
        &self,
        caller_dir: &str,
        import_path: &str,
    ) -> (Vec<String>, Option<String>) {
        let caller_mod = self.nearest_mod_for_dir(caller_dir);
        let mut err_detail: Option<String> = None;

        fn match_replace_rule(r: &GoReplaceRule, import_path: &str) -> Result<Option<(usize, String)>, String> {
            if import_path == r.old_module || import_path.starts_with(&format!("{}/", r.old_module)) {
                if r.version_qualified {
                    return Err(format!(
                        "version-qualified replace '{}' -> '{}' is unsupported without toolchain",
                        r.old_module, r.raw_target
                    ));
                }
                if r.unsafe_escape {
                    return Err(format!(
                        "replace '{}' -> '{}' escapes worktree root",
                        r.old_module, r.raw_target
                    ));
                }
                let suffix = import_path
                    .strip_prefix(&r.old_module)
                    .unwrap_or("")
                    .trim_start_matches('/');
                let dir = if r.target_rel.is_empty() {
                    suffix.to_string()
                } else if suffix.is_empty() {
                    r.target_rel.clone()
                } else {
                    format!("{}/{}", r.target_rel, suffix)
                };
                return Ok(Some((r.old_module.len(), dir)));
            }
            Ok(None)
        }

        if let Some(cm) = caller_mod {
            if cm.malformed {
                err_detail = Some(format!("malformed {}", cm.rel_path));
            }
        }
        for w in &self.works {
            if w.malformed {
                err_detail = Some(format!("malformed {}", w.rel_path));
            }
            for (udir, esc) in &w.uses {
                if *esc {
                    err_detail = Some(format!("go.work use '{udir}' escapes worktree root"));
                }
            }
        }
        if err_detail.is_some() {
            return (Vec::new(), err_detail);
        }

        let pick_best = |cands: Vec<(usize, String)>| -> Vec<String> {
            if cands.is_empty() {
                return Vec::new();
            }
            let max_len = cands.iter().map(|(l, _)| *l).max().unwrap_or(0);
            let mut best: Vec<String> = cands
                .into_iter()
                .filter(|(l, _)| *l == max_len)
                .map(|(_, d)| d)
                .collect();
            best.sort();
            best.dedup();
            best
        };

        // Tier 1: go.work local replaces
        let mut work_cands = Vec::new();
        for w in &self.works {
            for r in &w.replaces {
                match match_replace_rule(r, import_path) {
                    Ok(Some(c)) => work_cands.push(c),
                    Ok(None) => {}
                    Err(e) => return (Vec::new(), Some(e)),
                }
            }
        }
        let work_best = pick_best(work_cands);
        if !work_best.is_empty() {
            return (work_best, None);
        }

        // Tier 2: caller go.mod local replaces
        if let Some(cm) = caller_mod {
            let mut mod_cands = Vec::new();
            for r in &cm.replaces {
                match match_replace_rule(r, import_path) {
                    Ok(Some(c)) => mod_cands.push(c),
                    Ok(None) => {}
                    Err(e) => return (Vec::new(), Some(e)),
                }
            }
            let mod_best = pick_best(mod_cands);
            if !mod_best.is_empty() {
                return (mod_best, None);
            }
        }

        // Tier 3: Direct module match (caller's own module + any go.work `use` modules)
        let mut active_mods: Vec<&GoModManifest> = Vec::new();
        if let Some(cm) = caller_mod {
            active_mods.push(cm);
        }
        for w in &self.works {
            for (udir, esc) in &w.uses {
                if !esc {
                    if let Some(m) = self.mods_by_dir.get(udir) {
                        if !active_mods.iter().any(|x| x.dir == m.dir) {
                            active_mods.push(m);
                        }
                    }
                }
            }
        }
        let mut direct_cands = Vec::new();
        for m in active_mods {
            if !m.module_path.is_empty()
                && (import_path == m.module_path
                    || import_path.starts_with(&format!("{}/", m.module_path)))
            {
                let suffix = import_path
                    .strip_prefix(&m.module_path)
                    .unwrap_or("")
                    .trim_start_matches('/');
                let dir = if m.dir.is_empty() {
                    suffix.to_string()
                } else if suffix.is_empty() {
                    m.dir.clone()
                } else {
                    format!("{}/{}", m.dir, suffix)
                };
                direct_cands.push((m.module_path.len(), dir));
            }
        }
        (pick_best(direct_cands), None)
    }

    fn import_aliases_for_dir(&self, target_dir: &str) -> Vec<String> {
        let mut out = Vec::new();
        for r in self.works.iter().flat_map(|w| w.replaces.iter()).chain(
            self.mods_by_dir.values().flat_map(|m| m.replaces.iter()),
        ) {
            if !r.unsafe_escape && !r.version_qualified {
                if target_dir == r.target_rel {
                    out.push(r.old_module.clone());
                } else if r.target_rel.is_empty() {
                    out.push(format!("{}/{}", r.old_module, target_dir));
                } else if let Some(suf) = target_dir.strip_prefix(&format!("{}/", r.target_rel)) {
                    out.push(format!("{}/{}", r.old_module, suf));
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoParsedFile {
    extraction: GoFileExtraction,
    content_blake3: String,
    body_fp: String,
    file_resolution_fp: String,
    effective_manifest_fp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoResolvedFile {
    summary: FileIrSummary,
    nodes: Vec<IrNode>,
    edges: Vec<IrEdge>,
    unresolved: Vec<UnresolvedReference>,
    forward_file_deps: BTreeSet<String>,
    unresolved_waiters: BTreeSet<String>,
    probed_targets: Vec<ProbedTarget>,
}

#[derive(Debug, Clone)]
struct GoFileCacheEntry {
    parsed: GoParsedFile,
    resolved: GoResolvedFile,
}

#[derive(Debug, Clone, Default)]
struct GoPackageCatalog {
    /// `(dir, pkg_name)` -> non-test files
    non_test_files: BTreeMap<(String, String), Vec<String>>,
    /// `(dir, pkg_name)` -> white-box `*_test.go` files
    white_box_test_files: BTreeMap<(String, String), Vec<String>>,
    /// `(dir, pkg_name)` -> black-box `*_test.go` (`package foo_test`) files
    black_box_test_files: BTreeMap<(String, String), Vec<String>>,
    /// `dir` -> distinct non-test package names in that dir
    dir_pkgs: BTreeMap<String, BTreeSet<String>>,
}

impl GoPackageCatalog {
    fn from_parsed(parsed_files: &BTreeMap<String, GoParsedFile>) -> Self {
        let mut cat = Self::default();
        for (rel, pf) in parsed_files {
            let dir = go_dir_of(rel);
            let pkg = pf.extraction.package_name.clone();
            if pkg.is_empty() {
                continue;
            }
            if pf.extraction.build_meta.is_external_test_pkg {
                cat.black_box_test_files
                    .entry((dir, pkg))
                    .or_default()
                    .push(rel.clone());
            } else if pf.extraction.build_meta.is_test_file {
                cat.white_box_test_files
                    .entry((dir, pkg))
                    .or_default()
                    .push(rel.clone());
            } else {
                cat.non_test_files
                    .entry((dir.clone(), pkg.clone()))
                    .or_default()
                    .push(rel.clone());
                cat.dir_pkgs.entry(dir).or_default().insert(pkg);
            }
        }
        cat
    }

    fn visible_same_package_files(&self, pf: &GoParsedFile) -> Vec<String> {
        let dir = go_dir_of(&pf.extraction.rel_path);
        let pkg = &pf.extraction.package_name;
        if pkg.is_empty() {
            return vec![pf.extraction.rel_path.clone()];
        }
        let mut out = Vec::new();
        if pf.extraction.build_meta.is_external_test_pkg {
            if let Some(v) = self.black_box_test_files.get(&(dir, pkg.clone())) {
                out.extend(v.iter().cloned());
            }
        } else {
            if let Some(v) = self.non_test_files.get(&(dir.clone(), pkg.clone())) {
                out.extend(v.iter().cloned());
            }
            if pf.extraction.build_meta.is_test_file {
                if let Some(v) = self.white_box_test_files.get(&(dir, pkg.clone())) {
                    out.extend(v.iter().cloned());
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn imported_package_files(&self, dir: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(pkgs) = self.dir_pkgs.get(dir) {
            for pkg in pkgs {
                if let Some(files) = self.non_test_files.get(&(dir.to_string(), pkg.clone())) {
                    for f in files {
                        out.push((pkg.clone(), f.clone()));
                    }
                }
            }
        }
        out
    }
}

fn compute_go_resolution_fp(ext: &GoFileExtraction, manifest_fp: &str) -> String {
    let mut rh = blake3::Hasher::new();
    rh.update(b"GO_RES_V1\0");
    rh.update(ext.package_name.as_bytes());
    rh.update(b"\0");
    rh.update(manifest_fp.as_bytes());
    rh.update(b"\0");
    rh.update(ext.parse_status.as_str().as_bytes());
    rh.update(ext.build_meta.build_constraints.join(";").as_bytes());
    rh.update(ext.build_meta.filename_tags.join(";").as_bytes());
    for imp in &ext.imports {
        rh.update(imp.path.as_bytes());
        rh.update(imp.alias.as_deref().unwrap_or("").as_bytes());
        rh.update(&[imp.is_dot as u8, imp.is_blank as u8]);
    }
    for s in &ext.symbols {
        rh.update(s.key.to_canonical_string().as_bytes());
        rh.update(&[s.exported as u8, s.has_build_constraint as u8]);
        rh.update(s.return_type.as_deref().unwrap_or("").as_bytes());
    }
    for e in &ext.embeds {
        rh.update(e.owner_name.as_bytes());
        rh.update(e.embedded_type_expr.as_bytes());
    }
    for a in &ext.interface_assertions {
        rh.update(a.iface_expr.as_bytes());
        rh.update(a.impl_expr.as_bytes());
    }
    hex::encode(&rh.finalize().as_bytes()[..16])
}

fn compute_go_fps(ext: &GoFileExtraction, source_bytes: &[u8], manifest_fp: &str) -> (String, String, String) {
    let content_blake3 = hex::encode(blake3::hash(source_bytes).as_bytes());
    let mut bh = blake3::Hasher::new();
    bh.update(b"GO_BODY_V1\0");
    bh.update(content_blake3.as_bytes());
    let body_fp = hex::encode(&bh.finalize().as_bytes()[..16]);
    let file_resolution_fp = compute_go_resolution_fp(ext, manifest_fp);
    (content_blake3, body_fp, file_resolution_fp)
}

fn build_go_parsed_file(
    rel_path: &str,
    source_bytes: &[u8],
    manifest_fp: &str,
    parser: Option<&mut Parser>,
) -> GoParsedFile {
    let ext = extract_go_file_with_parser(rel_path, source_bytes, parser);
    let (content_blake3, body_fp, file_resolution_fp) =
        compute_go_fps(&ext, source_bytes, manifest_fp);
    GoParsedFile {
        extraction: ext,
        content_blake3,
        body_fp,
        file_resolution_fp,
        effective_manifest_fp: manifest_fp.to_string(),
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum LookupResult {
    Unique(GoSymbol),
    Ambiguous(Vec<String>),
    NotFound,
}

fn resolve_named_symbol_in_files(
    files: &[String],
    parsed_files: &BTreeMap<String, GoParsedFile>,
    name: &str,
    container: Option<&str>,
    exported_only: bool,
) -> LookupResult {
    let mut matches: Vec<GoSymbol> = Vec::new();
    for f in files {
        let Some(pf) = parsed_files.get(f) else {
            continue;
        };
        for sym in &pf.extraction.symbols {
            if sym.name == name && sym.container.as_deref() == container {
                if exported_only && !sym.exported {
                    continue;
                }
                matches.push(sym.clone());
            }
        }
    }
    match matches.len() {
        0 => LookupResult::NotFound,
        1 => LookupResult::Unique(matches.into_iter().next().unwrap()),
        _ => LookupResult::Ambiguous(
            matches
                .into_iter()
                .map(|s| s.key.to_canonical_string())
                .collect(),
        ),
    }
}

/// Resolve a promoted method across embedded struct/interface DAG WITHOUT deduplicating targets
/// before assessing multi-path ambiguity (diamond embedding must remain AmbiguousTarget!).
#[allow(clippy::too_many_arguments)]
fn resolve_promoted_method(
    owner_dir: &str,
    owner_pkg_files: &[String],
    owner_type: &str,
    method_name: &str,
    exported_only: bool,
    parsed_files: &BTreeMap<String, GoParsedFile>,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
    imports_by_alias: &BTreeMap<String, Vec<String>>,
) -> LookupResult {
    // BFS by depth; track distinct paths `(dir, pkg_files, type_name, path_sig)`
    let mut queue: std::collections::VecDeque<(usize, String, Vec<String>, String, String)> =
        std::collections::VecDeque::new();
    let mut visited_in_path: BTreeSet<String> = BTreeSet::new();
    let mut found_at_depth: Option<usize> = None;
    let mut paths_found: Vec<(String, GoSymbol)> = Vec::new();

    queue.push_back((
        0,
        owner_dir.to_string(),
        owner_pkg_files.to_vec(),
        owner_type.to_string(),
        owner_type.to_string(),
    ));

    while let Some((depth, cur_dir, cur_files, cur_type, path_sig)) = queue.pop_front() {
        if let Some(fd) = found_at_depth {
            if depth > fd {
                break;
            }
        }
        if !visited_in_path.insert(path_sig.clone()) {
            continue;
        }
        // Check direct method on cur_type
        match resolve_named_symbol_in_files(
            &cur_files,
            parsed_files,
            method_name,
            Some(&cur_type),
            exported_only,
        ) {
            LookupResult::Unique(sym) => {
                if depth > 0 {
                    found_at_depth = Some(depth);
                    paths_found.push((path_sig.clone(), sym));
                } else {
                    return LookupResult::Unique(sym);
                }
                continue;
            }
            LookupResult::Ambiguous(cands) => return LookupResult::Ambiguous(cands),
            LookupResult::NotFound => {}
        }

        // Enqueue embedded types of cur_type
        for f in &cur_files {
            let Some(pf) = parsed_files.get(f) else {
                continue;
            };
            for emb in &pf.extraction.embeds {
                if emb.owner_name != cur_type {
                    continue;
                }
                let Some(named) = extract_named_type_ref(&emb.embedded_type_expr) else {
                    continue;
                };
                if let Some((pkg_alias, tname)) = named.split_once('.') {
                    if let Some(imp_paths) = imports_by_alias.get(pkg_alias) {
                        for imp_p in imp_paths {
                            let (dirs, _) = ws_model.resolve_import_dirs(&cur_dir, imp_p);
                            for d in dirs {
                                for (_, kf) in catalog.imported_package_files(&d) {
                                    let _ = kf;
                                }
                                let tgt_files: Vec<String> = catalog
                                    .imported_package_files(&d)
                                    .into_iter()
                                    .map(|(_, kf)| kf)
                                    .collect();
                                if !tgt_files.is_empty() {
                                    let next_sig = format!("{path_sig}->{imp_p}.{tname}");
                                    queue.push_back((
                                        depth + 1,
                                        d,
                                        tgt_files,
                                        tname.to_string(),
                                        next_sig,
                                    ));
                                }
                            }
                        }
                    }
                } else {
                    let next_sig = format!("{path_sig}->{named}");
                    queue.push_back((
                        depth + 1,
                        cur_dir.clone(),
                        cur_files.clone(),
                        named,
                        next_sig,
                    ));
                }
            }
        }
    }

    match paths_found.len() {
        0 => LookupResult::NotFound,
        1 => LookupResult::Unique(paths_found.into_iter().next().unwrap().1),
        _ => LookupResult::Ambiguous(
            paths_found
                .into_iter()
                .map(|(ps, s)| format!("{ps}:{}", s.key.to_canonical_string()))
                .collect(),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalBindingKind {
    Var { is_func_literal: bool },
    Param,
    TypeShadow,
}

#[derive(Debug, Clone)]
struct LocalBinding {
    #[allow(dead_code)]
    kind: LocalBindingKind,
    resolved_type: Option<(Vec<String>, String, bool)>, // (pkg_files, base_type, exported_only)
}

#[allow(clippy::too_many_arguments)]
fn resolve_type_ref_target(
    type_expr: &str,
    same_pkg_files: &[String],
    caller_dir: &str,
    parsed_files: &BTreeMap<String, GoParsedFile>,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
    imports_by_alias: &BTreeMap<String, Vec<String>>,
    dot_import_dirs: &[String],
) -> Option<(Vec<String>, String, bool)> {
    let named = extract_named_type_ref(type_expr)?;
    if let Some((alias, tname)) = named.split_once('.') {
        let imp_paths = imports_by_alias.get(alias)?;
        if imp_paths.len() != 1 {
            return None;
        }
        let (dirs, err) = ws_model.resolve_import_dirs(caller_dir, &imp_paths[0]);
        if err.is_some() || dirs.len() != 1 {
            return None;
        }
        let files: Vec<String> = catalog
            .imported_package_files(&dirs[0])
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        if files.is_empty() {
            return None;
        }
        let _ = parsed_files;
        return Some((files, tname.to_string(), true));
    }
    if matches!(
        resolve_named_symbol_in_files(same_pkg_files, parsed_files, &named, None, false),
        LookupResult::Unique(_)
    ) {
        return Some((same_pkg_files.to_vec(), named, false));
    }
    for d in dot_import_dirs {
        let files: Vec<String> = catalog
            .imported_package_files(d)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        if matches!(
            resolve_named_symbol_in_files(&files, parsed_files, &named, None, true),
            LookupResult::Unique(_)
        ) {
            return Some((files, named, true));
        }
    }
    None
}

fn resolve_single_go_file(
    pf: &GoParsedFile,
    parsed_files: &BTreeMap<String, GoParsedFile>,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
) -> GoResolvedFile {
    let ext = &pf.extraction;
    let rel = &ext.rel_path;
    let caller_dir = go_dir_of(rel);
    let same_pkg_files = catalog.visible_same_package_files(pf);

    let mut nodes: Vec<IrNode> = Vec::new();
    let mut edges: Vec<IrEdge> = Vec::new();
    let mut unresolved: Vec<UnresolvedReference> = Vec::new();
    let mut forward_file_deps: BTreeSet<String> = BTreeSet::new();
    let mut unresolved_waiters: BTreeSet<String> = BTreeSet::new();
    let mut probed_targets: Vec<ProbedTarget> = Vec::new();
    let mut approx = ext.parse_status != GoParseStatus::Ok || ext.build_meta.has_build_constraint;

    // 1. Canonical module node `<rel_path>::<module>#module`
    let mod_key = format!("{rel}::<module>#module");
    nodes.push(IrNode {
        canonical_key: mod_key.clone(),
        file_path: rel.clone(),
        module_name: ext.module_name.clone(),
        container: None,
        name: "<module>".to_string(),
        qualified_name: "<module>".to_string(),
        kind: "module".to_string(),
        start_line: 1,
        end_line: 1,
        identity_kind: NodeIdentityKind::Module,
        identity_stability: IrIdentityStability::DurableCanonical,
        has_parse_error: ext.parse_status != GoParseStatus::Ok,
        ast_v2_fp: None,
        resolution_fp: pf.file_resolution_fp.clone(),
        docstring: None,
    });

    // 2. Symbol nodes
    for s in &ext.symbols {
        nodes.push(IrNode {
            canonical_key: s.key.to_canonical_string(),
            file_path: rel.clone(),
            module_name: ext.module_name.clone(),
            container: s.container.clone(),
            name: s.name.clone(),
            qualified_name: s.qualified_name.clone(),
            kind: s.kind.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
            identity_kind: NodeIdentityKind::Symbol,
            identity_stability: s.identity_stability,
            has_parse_error: s.has_parse_error,
            ast_v2_fp: s.fingerprint.as_ref().map(|f| f.as_storage_string()),
            resolution_fp: pf.file_resolution_fp.clone(),
            docstring: s.docstring.clone(),
        });
    }

    // Add same-package sibling dependencies so unexported/exported edits propagate via P1-IR-01
    for sib in &same_pkg_files {
        if sib != rel {
            forward_file_deps.insert(sib.clone());
        }
    }

    // 3. Resolve imports
    let mut imports_by_alias: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut external_import_aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut blocked_import_aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut dot_import_dirs: Vec<String> = Vec::new();
    let mut has_wildcard_import = false;

    for imp in &ext.imports {
        if imp.is_dot {
            has_wildcard_import = true;
            approx = true;
        }
        let default_alias = imp
            .alias
            .clone()
            .unwrap_or_else(|| imp.path.rsplit('/').next().unwrap_or(&imp.path).to_string());
        let (dirs, err_detail) = ws_model.resolve_import_dirs(&caller_dir, &imp.path);
        if let Some(detail) = err_detail {
            approx = true;
            if !imp.is_blank && !imp.is_dot {
                blocked_import_aliases.insert(default_alias, detail.clone());
            }
            unresolved.push(UnresolvedReference {
                file: rel.clone(),
                enclosing_symbol: None,
                line: imp.line,
                kind: UnresolvedRefKind::Import,
                raw_target: imp.path.clone(),
                reason: UnresolvedRefReason::UnsupportedBuildConfig { detail },
            });
            continue;
        }
        if dirs.len() > 1 {
            approx = true;
            if !imp.is_blank && !imp.is_dot {
                blocked_import_aliases.insert(
                    default_alias,
                    format!("ambiguous import dirs: {}", dirs.join(", ")),
                );
            }
            unresolved.push(UnresolvedReference {
                file: rel.clone(),
                enclosing_symbol: None,
                line: imp.line,
                kind: UnresolvedRefKind::Import,
                raw_target: imp.path.clone(),
                reason: UnresolvedRefReason::AmbiguousTarget { candidates: dirs },
            });
            continue;
        }
        if dirs.is_empty() {
            unresolved_waiters.insert(format!("go:pkg:{}", imp.path));
            if !imp.is_blank && !imp.is_dot {
                external_import_aliases.insert(default_alias, imp.path.clone());
            }
            if imp.is_dot {
                unresolved.push(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: None,
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.path.clone(),
                    reason: UnresolvedRefReason::WildcardSourceUnavailable,
                });
            } else {
                unresolved.push(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: None,
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.path.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
            }
            probed_targets.push(ProbedTarget {
                specifier: imp.path.clone(),
                probed_rel_path: imp.path.clone(),
                outcome: ProbeOutcome::Negative,
            });
            continue;
        }

        let target_dir = &dirs[0];
        let pkg_files = catalog.imported_package_files(target_dir);
        if pkg_files.is_empty() {
            unresolved_waiters.insert(format!("go:pkg:{}", imp.path));
            unresolved_waiters.insert(format!("go:pkg_dir:{target_dir}"));
            if imp.is_dot {
                dot_import_dirs.push(target_dir.clone());
                unresolved.push(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: None,
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.path.clone(),
                    reason: UnresolvedRefReason::WildcardSourceUnavailable,
                });
            } else {
                if !imp.is_blank {
                    external_import_aliases.insert(default_alias, imp.path.clone());
                }
                unresolved.push(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: None,
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.path.clone(),
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
            }
            continue;
        }

        let distinct_pkgs: BTreeSet<&str> = pkg_files.iter().map(|(p, _)| p.as_str()).collect();
        if distinct_pkgs.len() > 1 {
            approx = true;
            let cands: Vec<String> = distinct_pkgs
                .iter()
                .map(|p| format!("{target_dir} (package {p})"))
                .collect();
            if !imp.is_blank && !imp.is_dot {
                blocked_import_aliases.insert(
                    default_alias,
                    format!("multiple packages in '{target_dir}'"),
                );
            }
            unresolved.push(UnresolvedReference {
                file: rel.clone(),
                enclosing_symbol: None,
                line: imp.line,
                kind: UnresolvedRefKind::Import,
                raw_target: imp.path.clone(),
                reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
            });
            continue;
        }
        let pkg_name = if let Some(ref al) = imp.alias {
            al.clone()
        } else {
            (*distinct_pkgs.iter().next().unwrap()).to_string()
        };

        if imp.is_dot {
            dot_import_dirs.push(target_dir.clone());
        } else if !imp.is_blank {
            imports_by_alias
                .entry(pkg_name)
                .or_default()
                .push(imp.path.clone());
        }

        for (_, tf) in &pkg_files {
            if tf != rel {
                forward_file_deps.insert(tf.clone());
            }
        }
        if let Some((_, rep_tf)) = pkg_files.first() {
            let prov_kind = if imp.is_dot {
                EdgeProvenanceKind::WildcardImportResolution
            } else {
                EdgeProvenanceKind::ExplicitImportModule
            };
            edges.push(IrEdge::new(
                mod_key.clone(),
                format!("{rep_tf}::<module>#module"),
                RelationKind::ImportsFrom,
                prov_kind,
                rel.clone(),
                imp.line,
                vec![format!("go_import:{}", imp.path)],
            ));
            probed_targets.push(ProbedTarget {
                specifier: imp.path.clone(),
                probed_rel_path: rep_tf.clone(),
                outcome: ProbeOutcome::Positive,
            });
        }
    }

    // Helper closure for checking build-variant conservatism
    fn record_target_build_provenance(
        ext: &GoFileExtraction,
        rel: &str,
        tgt: &GoSymbol,
        ev: &mut Vec<String>,
        approx: &mut bool,
    ) {
        if tgt.has_build_constraint && (!ext.build_meta.has_build_constraint || tgt.key.rel_path != rel) {
            *approx = true;
            ev.push(format!("build_variant_target:{}", tgt.key.rel_path));
        }
    }

    struct ResolveTypeCtx<'a> {
        rel: &'a str,
        caller_dir: &'a str,
        imports_by_alias: &'a BTreeMap<String, Vec<String>>,
        blocked_import_aliases: &'a BTreeMap<String, String>,
        dot_import_dirs: &'a [String],
        same_pkg_files: &'a [String],
        ws_model: &'a GoWorkspaceModel,
        catalog: &'a GoPackageCatalog,
        parsed_files: &'a BTreeMap<String, GoParsedFile>,
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_type_sym_ctx(
        ctx: &ResolveTypeCtx<'_>,
        type_expr: &str,
        enclosing: Option<&str>,
        line: u32,
        kind: UnresolvedRefKind,
        type_params: &BTreeSet<String>,
        local_type_shadows: &BTreeSet<String>,
        approx: &mut bool,
        forward_file_deps: &mut BTreeSet<String>,
        unresolved: &mut Vec<UnresolvedReference>,
        unresolved_waiters: &mut BTreeSet<String>,
    ) -> Option<GoSymbol> {
        let named = extract_named_type_ref(type_expr)?;
        if !named.contains('.') && (type_params.contains(&named) || local_type_shadows.contains(&named)) {
            return None;
        }
        let mut imp_path_for_waiter: Option<String> = None;
        let res = if let Some((alias, tname)) = named.split_once('.') {
            if let Some(detail) = ctx.blocked_import_aliases.get(alias) {
                *approx = true;
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: detail.clone(),
                    },
                });
                return None;
            }
            let Some(imp_paths) = ctx.imports_by_alias.get(alias) else {
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
                return None;
            };
            if imp_paths.len() > 1 {
                *approx = true;
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::AmbiguousTarget {
                        candidates: imp_paths.clone(),
                    },
                });
                return None;
            }
            let (dirs, _) = ctx.ws_model.resolve_import_dirs(ctx.caller_dir, &imp_paths[0]);
            if dirs.len() > 1 {
                *approx = true;
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: dirs },
                });
                return None;
            }
            if dirs.is_empty() {
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
                return None;
            }
            let files: Vec<String> = ctx
                .catalog
                .imported_package_files(&dirs[0])
                .into_iter()
                .map(|(_, f)| f)
                .collect();
            if files.is_empty() {
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                });
                return None;
            }
            imp_path_for_waiter = Some(imp_paths[0].clone());
            resolve_named_symbol_in_files(&files, ctx.parsed_files, tname, None, true)
        } else {
            let r1 = resolve_named_symbol_in_files(
                ctx.same_pkg_files,
                ctx.parsed_files,
                &named,
                None,
                false,
            );
            if matches!(r1, LookupResult::NotFound) && !ctx.dot_import_dirs.is_empty() {
                let mut dot_cands = Vec::new();
                let mut dot_syms = Vec::new();
                for d in ctx.dot_import_dirs {
                    let files: Vec<String> = ctx
                        .catalog
                        .imported_package_files(d)
                        .into_iter()
                        .map(|(_, f)| f)
                        .collect();
                    match resolve_named_symbol_in_files(&files, ctx.parsed_files, &named, None, true)
                    {
                        LookupResult::Unique(s) => {
                            dot_cands.push(s.key.to_canonical_string());
                            dot_syms.push(s);
                        }
                        LookupResult::Ambiguous(cs) => dot_cands.extend(cs),
                        LookupResult::NotFound => {}
                    }
                }
                if dot_cands.len() > 1 {
                    LookupResult::Ambiguous(dot_cands)
                } else if let Some(s) = dot_syms.into_iter().next() {
                    LookupResult::Unique(s)
                } else {
                    LookupResult::NotFound
                }
            } else {
                r1
            }
        };
        match res {
            LookupResult::Unique(s) => {
                if s.key.rel_path != ctx.rel {
                    forward_file_deps.insert(s.key.rel_path.clone());
                }
                Some(s)
            }
            LookupResult::Ambiguous(cands) => {
                *approx = true;
                unresolved.push(UnresolvedReference {
                    file: ctx.rel.to_string(),
                    enclosing_symbol: enclosing.map(str::to_string),
                    line,
                    kind,
                    raw_target: named,
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                });
                None
            }
            LookupResult::NotFound => {
                unresolved_waiters.insert(format!("go:type:{named}"));
                if let Some((_al, tname)) = named.split_once('.') {
                    if let Some(ip) = imp_path_for_waiter {
                        unresolved_waiters.insert(format!("go:sym:{ip}::{tname}"));
                    }
                    unresolved.push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    });
                } else {
                    for d in ctx.dot_import_dirs {
                        unresolved_waiters.insert(format!("go:dir:{d}::{named}"));
                    }
                    unresolved.push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::UnboundName,
                    });
                }
                None
            }
        }
    }

    let empty_tp = BTreeSet::new();
    let empty_lt = BTreeSet::new();
    let type_ctx = ResolveTypeCtx {
        rel,
        caller_dir: &caller_dir,
        imports_by_alias: &imports_by_alias,
        blocked_import_aliases: &blocked_import_aliases,
        dot_import_dirs: &dot_import_dirs,
        same_pkg_files: &same_pkg_files,
        ws_model,
        catalog,
        parsed_files,
    };

    // 4. Struct & interface embeds (`Inherits`)
    for emb in &ext.embeds {
        let Some(owner_sym) = ext
            .symbols
            .iter()
            .find(|s| s.name == emb.owner_name && s.container.is_none() && s.kind == emb.owner_kind)
        else {
            continue;
        };
        let owner_key = owner_sym.key.to_canonical_string();
        let owner_tp: BTreeSet<String> = ext
            .decl_type_params
            .get(&owner_key)
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();
        if let Some(tgt) = resolve_type_sym_ctx(
            &type_ctx,
            &emb.embedded_type_expr,
            Some(&owner_key),
            emb.line,
            UnresolvedRefKind::Inheritance,
            &owner_tp,
            &empty_lt,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            &mut unresolved_waiters,
        ) {
            let prov = if emb.owner_kind == "interface" {
                EdgeProvenanceKind::InterfaceExtends
            } else {
                EdgeProvenanceKind::ExplicitClassBase
            };
            let mut ev = vec![format!("go_embed:{}", emb.embedded_type_expr)];
            record_target_build_provenance(ext, rel, &tgt, &mut ev, &mut approx);
            edges.push(IrEdge::new(
                owner_key,
                tgt.key.to_canonical_string(),
                RelationKind::Inherits,
                prov,
                rel.clone(),
                emb.line,
                ev,
            ));
        }
    }

    // 5. Explicit compile-time interface assertions (`var _ I = (*T)(nil)`)
    for asrt in &ext.interface_assertions {
        let iface_sym = resolve_type_sym_ctx(
            &type_ctx,
            &asrt.iface_expr,
            Some(&mod_key),
            asrt.line,
            UnresolvedRefKind::Inheritance,
            &empty_tp,
            &empty_lt,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            &mut unresolved_waiters,
        );
        let impl_sym = resolve_type_sym_ctx(
            &type_ctx,
            &asrt.impl_expr,
            Some(&mod_key),
            asrt.line,
            UnresolvedRefKind::Inheritance,
            &empty_tp,
            &empty_lt,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            &mut unresolved_waiters,
        );
        if let (Some(iface), Some(imp)) = (iface_sym, impl_sym) {
            let mut ev = vec!["go_explicit_interface_assertion_source_evidence".to_string()];
            record_target_build_provenance(ext, rel, &iface, &mut ev, &mut approx);
            edges.push(IrEdge::new(
                imp.key.to_canonical_string(),
                iface.key.to_canonical_string(),
                RelationKind::Inherits,
                EdgeProvenanceKind::ImplementsInterface,
                rel.clone(),
                asrt.line,
                ev,
            ));
        }
    }

    // 6. Type references on struct fields, signatures, and vars
    for tr in &ext.type_refs {
        let Some(src_key) = tr.enclosing_symbol.as_deref() else {
            continue;
        };
        let tr_tp: BTreeSet<String> = ext
            .decl_type_params
            .get(src_key)
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();
        if let Some(tgt) = resolve_type_sym_ctx(
            &type_ctx,
            &tr.type_expr,
            Some(src_key),
            tr.line,
            UnresolvedRefKind::Reference,
            &tr_tp,
            &empty_lt,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            &mut unresolved_waiters,
        ) {
            let mut ev = vec![format!("go_type_ref:{}", tr.type_expr)];
            record_target_build_provenance(ext, rel, &tgt, &mut ev, &mut approx);
            edges.push(IrEdge::new(
                src_key.to_string(),
                tgt.key.to_canonical_string(),
                RelationKind::References,
                EdgeProvenanceKind::TypeAnnotationReference,
                rel.clone(),
                tr.line,
                ev,
            ));
        }
    }

    // 7. Sequential lexical scope walk for function & method bodies
    for fbe in &ext.body_events {
        if fbe.enclosing_key.is_empty() {
            continue;
        }
        let mut scopes: Vec<BTreeMap<String, LocalBinding>> = vec![BTreeMap::new()];
        let mut local_type_shadows: Vec<BTreeSet<String>> = vec![BTreeSet::new()];
        let fbe_type_params: BTreeSet<String> = fbe.type_params.iter().cloned().collect();
        if let (Some(rv), Some(rb)) = (&fbe.receiver_var, &fbe.receiver_base_type) {
            scopes[0].insert(
                rv.clone(),
                LocalBinding {
                    kind: LocalBindingKind::Param,
                    resolved_type: Some((same_pkg_files.clone(), rb.clone(), false)),
                },
            );
        }
        for (pname, ptype) in &fbe.params {
            let rt = resolve_type_ref_target(
                ptype,
                &same_pkg_files,
                &caller_dir,
                parsed_files,
                catalog,
                ws_model,
                &imports_by_alias,
                &dot_import_dirs,
            );
            scopes[0].insert(
                pname.clone(),
                LocalBinding {
                    kind: LocalBindingKind::Param,
                    resolved_type: rt,
                },
            );
        }

        let lookup_local = |scopes: &[BTreeMap<String, LocalBinding>], name: &str| -> Option<LocalBinding> {
            for s in scopes.iter().rev() {
                if let Some(b) = s.get(name) {
                    return Some(b.clone());
                }
            }
            None
        };

        let active_type_shadows = |lts: &[BTreeSet<String>]| -> BTreeSet<String> {
            let mut out = BTreeSet::new();
            for s in lts {
                out.extend(s.iter().cloned());
            }
            out
        };

        for ev in &fbe.events {
            match ev {
                GoBodyEvent::ScopeEnter => {
                    scopes.push(BTreeMap::new());
                    local_type_shadows.push(BTreeSet::new());
                }
                GoBodyEvent::ScopeExit => {
                    if scopes.len() > 1 {
                        scopes.pop();
                    }
                    if local_type_shadows.len() > 1 {
                        local_type_shadows.pop();
                    }
                }
                GoBodyEvent::LocalTypeBind { name } => {
                    if let Some(top_lt) = local_type_shadows.last_mut() {
                        top_lt.insert(name.clone());
                    }
                    if let Some(top) = scopes.last_mut() {
                        top.insert(
                            name.clone(),
                            LocalBinding {
                                kind: LocalBindingKind::TypeShadow,
                                resolved_type: None,
                            },
                        );
                    }
                }
                GoBodyEvent::LocalBind {
                    name,
                    explicit_type,
                    inferred_type,
                    is_func_literal,
                } => {
                    let resolved_t = if let Some(et) = explicit_type {
                        resolve_type_ref_target(
                            et,
                            &same_pkg_files,
                            &caller_dir,
                            parsed_files,
                            catalog,
                            ws_model,
                            &imports_by_alias,
                            &dot_import_dirs,
                        )
                    } else if let Some(it) = inferred_type {
                        if let Some(callee) = it.strip_prefix("__call_ret__:") {
                            // Infer return type from resolved function/method if unique
                            if let Some((alias, fname)) = callee.split_once('.') {
                                if lookup_local(&scopes, alias).is_none() {
                                    imports_by_alias.get(alias).and_then(|imps| {
                                        if imps.len() != 1 {
                                            return None;
                                        }
                                        let (dirs, _) = ws_model.resolve_import_dirs(&caller_dir, &imps[0]);
                                        if dirs.len() != 1 {
                                            return None;
                                        }
                                        let files: Vec<String> = catalog
                                            .imported_package_files(&dirs[0])
                                            .into_iter()
                                            .map(|(_, f)| f)
                                            .collect();
                                        match resolve_named_symbol_in_files(&files, parsed_files, fname, None, true) {
                                            LookupResult::Unique(sym) => sym.return_type.and_then(|rt| {
                                                resolve_type_ref_target(
                                                    &rt,
                                                    &files,
                                                    &dirs[0],
                                                    parsed_files,
                                                    catalog,
                                                    ws_model,
                                                    &imports_by_alias,
                                                    &[],
                                                )
                                            }),
                                            _ => None,
                                        }
                                    })
                                } else {
                                    None
                                }
                            } else if lookup_local(&scopes, callee).is_none() {
                                match resolve_named_symbol_in_files(
                                    &same_pkg_files,
                                    parsed_files,
                                    callee,
                                    None,
                                    false,
                                ) {
                                    LookupResult::Unique(sym) => sym.return_type.and_then(|rt| {
                                        resolve_type_ref_target(
                                            &rt,
                                            &same_pkg_files,
                                            &caller_dir,
                                            parsed_files,
                                            catalog,
                                            ws_model,
                                            &imports_by_alias,
                                            &dot_import_dirs,
                                        )
                                    }),
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        } else {
                            resolve_type_ref_target(
                                it,
                                &same_pkg_files,
                                &caller_dir,
                                parsed_files,
                                catalog,
                                ws_model,
                                &imports_by_alias,
                                &dot_import_dirs,
                            )
                        }
                    } else {
                        None
                    };
                    if let Some(top) = scopes.last_mut() {
                        top.insert(
                            name.clone(),
                            LocalBinding {
                                kind: LocalBindingKind::Var {
                                    is_func_literal: *is_func_literal,
                                },
                                resolved_type: resolved_t,
                            },
                        );
                    }
                }
                GoBodyEvent::TypeRef { type_expr, line } => {
                    let cur_lt = active_type_shadows(&local_type_shadows);
                    if let Some(tgt) = resolve_type_sym_ctx(
                        &type_ctx,
                        type_expr,
                        Some(&fbe.enclosing_key),
                        *line,
                        UnresolvedRefKind::Reference,
                        &fbe_type_params,
                        &cur_lt,
                        &mut approx,
                        &mut forward_file_deps,
                        &mut unresolved,
                        &mut unresolved_waiters,
                    ) {
                        let mut ev_list = vec![format!("go_body_type_ref:{type_expr}")];
                        record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                        edges.push(IrEdge::new(
                            fbe.enclosing_key.clone(),
                            tgt.key.to_canonical_string(),
                            RelationKind::References,
                            EdgeProvenanceKind::TypeAnnotationReference,
                            rel.clone(),
                            *line,
                            ev_list,
                        ));
                    }
                }
                GoBodyEvent::ValueRef { ident_expr, line } => {
                    let clean_ident = ident_expr.split('[').next().unwrap_or(ident_expr).trim();
                    let parts: Vec<&str> = clean_ident.split('.').collect();
                    if parts.len() == 1 {
                        let nm = parts[0];
                        if lookup_local(&scopes, nm).is_some()
                            || is_go_builtin(nm)
                            || is_go_predeclared_value(nm)
                            || imports_by_alias.contains_key(nm)
                            || external_import_aliases.contains_key(nm)
                            || blocked_import_aliases.contains_key(nm)
                            || fbe_type_params.contains(nm)
                        {
                            continue;
                        }
                        let mut from_dot = false;
                        let r1 = resolve_named_symbol_in_files(
                            &same_pkg_files,
                            parsed_files,
                            nm,
                            None,
                            false,
                        );
                        let res = if matches!(r1, LookupResult::NotFound) && !dot_import_dirs.is_empty() {
                            from_dot = true;
                            let mut cands = Vec::new();
                            let mut syms = Vec::new();
                            for d in &dot_import_dirs {
                                let files: Vec<String> = catalog
                                    .imported_package_files(d)
                                    .into_iter()
                                    .map(|(_, f)| f)
                                    .collect();
                                match resolve_named_symbol_in_files(&files, parsed_files, nm, None, true) {
                                    LookupResult::Unique(s) => {
                                        cands.push(s.key.to_canonical_string());
                                        syms.push(s);
                                    }
                                    LookupResult::Ambiguous(cs) => cands.extend(cs),
                                    LookupResult::NotFound => {}
                                }
                            }
                            if cands.len() > 1 {
                                LookupResult::Ambiguous(cands)
                            } else if let Some(s) = syms.into_iter().next() {
                                LookupResult::Unique(s)
                            } else {
                                LookupResult::NotFound
                            }
                        } else {
                            r1
                        };
                        match res {
                            LookupResult::Unique(tgt)
                                if matches!(tgt.kind.as_str(), "const" | "var" | "function")
                                    && tgt.identity_stability == IrIdentityStability::DurableCanonical =>
                            {
                                if tgt.key.rel_path != *rel {
                                    forward_file_deps.insert(tgt.key.rel_path.clone());
                                }
                                let prov = if from_dot {
                                    EdgeProvenanceKind::WildcardImportResolution
                                } else {
                                    EdgeProvenanceKind::LexicalSymbolReference
                                };
                                let mut ev_list = vec![format!("go_val_ref:{clean_ident}")];
                                record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                edges.push(IrEdge::new(
                                    fbe.enclosing_key.clone(),
                                    tgt.key.to_canonical_string(),
                                    RelationKind::References,
                                    prov,
                                    rel.clone(),
                                    *line,
                                    ev_list,
                                ));
                            }
                            LookupResult::Ambiguous(cands) => {
                                approx = true;
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Reference,
                                    raw_target: clean_ident.to_string(),
                                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                                });
                            }
                            _ => {}
                        }
                    } else if parts.len() == 2 {
                        let root_ident = parts[0];
                        let member = parts[1];
                        if lookup_local(&scopes, root_ident).is_some() {
                            continue;
                        }
                        if let Some(imp_paths) = imports_by_alias.get(root_ident) {
                            if imp_paths.len() > 1 {
                                approx = true;
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Reference,
                                    raw_target: clean_ident.to_string(),
                                    reason: UnresolvedRefReason::AmbiguousTarget {
                                        candidates: imp_paths.clone(),
                                    },
                                });
                                continue;
                            }
                            let imp_path = &imp_paths[0];
                            let (dirs, _) = ws_model.resolve_import_dirs(&caller_dir, imp_path);
                            if dirs.len() != 1 {
                                continue;
                            }
                            let files: Vec<String> = catalog
                                .imported_package_files(&dirs[0])
                                .into_iter()
                                .map(|(_, f)| f)
                                .collect();
                            if files.is_empty() {
                                continue;
                            }
                            match resolve_named_symbol_in_files(&files, parsed_files, member, None, true) {
                                LookupResult::Unique(tgt)
                                    if matches!(tgt.kind.as_str(), "const" | "var" | "function")
                                        && tgt.identity_stability == IrIdentityStability::DurableCanonical =>
                                {
                                    if tgt.key.rel_path != *rel {
                                        forward_file_deps.insert(tgt.key.rel_path.clone());
                                    }
                                    let mut ev_list = vec![format!("go_pkg_val_ref:{clean_ident}")];
                                    record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                    edges.push(IrEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::References,
                                        EdgeProvenanceKind::ImportedSymbolReference,
                                        rel.clone(),
                                        *line,
                                        ev_list,
                                    ));
                                }
                                LookupResult::Ambiguous(cands) => {
                                    approx = true;
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Reference,
                                        raw_target: clean_ident.to_string(),
                                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                                    });
                                }
                                LookupResult::NotFound => {
                                    unresolved_waiters.insert(format!("go:sym:{imp_path}::{member}"));
                                }
                                _ => {}
                            }
                        } else if external_import_aliases.contains_key(root_ident) {
                            unresolved.push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Reference,
                                raw_target: clean_ident.to_string(),
                                reason: UnresolvedRefReason::ExternalOrMissingModule,
                            });
                        }
                    }
                }
                GoBodyEvent::CallSite { callee_expr, line } => {
                    let clean_callee = callee_expr.split('[').next().unwrap_or(callee_expr).trim();
                    let parts: Vec<&str> = clean_callee.split('.').collect();
                    if parts.len() == 1 {
                        let fn_name = parts[0];
                        if let Some(_local) = lookup_local(&scopes, fn_name) {
                            // Local variable / func literal shadows package-level function
                            unresolved.push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: clean_callee.to_string(),
                                reason: UnresolvedRefReason::DynamicCallee,
                            });
                            continue;
                        }
                        if is_go_builtin(fn_name) {
                            continue;
                        }
                        // Same-package call or dot-import call
                        let mut from_dot = false;
                        let res = resolve_named_symbol_in_files(
                            &same_pkg_files,
                            parsed_files,
                            fn_name,
                            None,
                            false,
                        );
                        let res = if matches!(res, LookupResult::NotFound) && !dot_import_dirs.is_empty() {
                            from_dot = true;
                            let mut cands = Vec::new();
                            let mut syms = Vec::new();
                            for d in &dot_import_dirs {
                                let files: Vec<String> = catalog
                                    .imported_package_files(d)
                                    .into_iter()
                                    .map(|(_, f)| f)
                                    .collect();
                                match resolve_named_symbol_in_files(&files, parsed_files, fn_name, None, true) {
                                    LookupResult::Unique(s) => {
                                        cands.push(s.key.to_canonical_string());
                                        syms.push(s);
                                    }
                                    LookupResult::Ambiguous(cs) => cands.extend(cs),
                                    LookupResult::NotFound => {}
                                }
                            }
                            if cands.len() > 1 {
                                LookupResult::Ambiguous(cands)
                            } else if let Some(s) = syms.into_iter().next() {
                                LookupResult::Unique(s)
                            } else {
                                LookupResult::NotFound
                            }
                        } else {
                            res
                        };
                        match res {
                            LookupResult::Unique(tgt) => {
                                if matches!(tgt.kind.as_str(), "struct" | "interface" | "type" | "type_alias") {
                                    if tgt.key.rel_path != *rel {
                                        forward_file_deps.insert(tgt.key.rel_path.clone());
                                    }
                                    let prov = if from_dot {
                                        EdgeProvenanceKind::WildcardImportResolution
                                    } else {
                                        EdgeProvenanceKind::TypeAnnotationReference
                                    };
                                    let mut ev_list = vec![format!("go_type_conv:{clean_callee}")];
                                    record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                    edges.push(IrEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::References,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        ev_list,
                                    ));
                                } else if tgt.kind == "var" {
                                    if tgt.key.rel_path != *rel {
                                        forward_file_deps.insert(tgt.key.rel_path.clone());
                                    }
                                    let prov = if from_dot {
                                        EdgeProvenanceKind::WildcardImportResolution
                                    } else {
                                        EdgeProvenanceKind::LexicalSymbolReference
                                    };
                                    let mut ev_list = vec![format!("go_var_callee:{clean_callee}")];
                                    record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                    edges.push(IrEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::References,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        ev_list,
                                    ));
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::DynamicCallee,
                                    });
                                } else if tgt.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                            candidates: vec![tgt.key.to_canonical_string()],
                                        },
                                    });
                                } else {
                                    if tgt.key.rel_path != *rel {
                                        forward_file_deps.insert(tgt.key.rel_path.clone());
                                    }
                                    let prov = if from_dot {
                                        EdgeProvenanceKind::WildcardImportResolution
                                    } else {
                                        EdgeProvenanceKind::LexicalDirectCall
                                    };
                                    let mut ev_list = vec![format!("go_call:{clean_callee}")];
                                    record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                    edges.push(IrEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::Calls,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        ev_list,
                                    ));
                                }
                            }
                            LookupResult::Ambiguous(cands) => {
                                approx = true;
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                                });
                            }
                            LookupResult::NotFound => {
                                unresolved_waiters.insert(format!("go:dir:{caller_dir}::{fn_name}"));
                                for d in &dot_import_dirs {
                                    unresolved_waiters.insert(format!("go:dir:{d}::{fn_name}"));
                                }
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::UnboundName,
                                });
                            }
                        }
                    } else {
                        // Qualified selector call: `pkg.Fn`, `local.Method`, `local.field.Method`
                        let root_ident = parts[0];
                        let method_name = parts[parts.len() - 1];
                        if let Some(lb) = lookup_local(&scopes, root_ident) {
                            // Local variable / param shadows any import alias of the same name!
                            let mut cur_type_ctx = lb.resolved_type;
                            let mut dynamic_step = cur_type_ctx.is_none();
                            if parts.len() > 2 {
                                for field in &parts[1..parts.len() - 1] {
                                    let Some((ref t_files, ref t_name, _)) = cur_type_ctx else {
                                        dynamic_step = true;
                                        break;
                                    };
                                    let next_ft = find_struct_field_type(t_files, parsed_files, t_name, field);
                                    if let Some((f_pf, ft_expr)) = next_ft {
                                        let f_dir = go_dir_of(&f_pf.extraction.rel_path);
                                        let mut f_imps: BTreeMap<String, Vec<String>> = BTreeMap::new();
                                        for imp in &f_pf.extraction.imports {
                                            if !imp.is_dot && !imp.is_blank {
                                                let k = imp.alias.clone().unwrap_or_else(|| {
                                                    imp.path.rsplit('/').next().unwrap_or(&imp.path).to_string()
                                                });
                                                f_imps.entry(k).or_default().push(imp.path.clone());
                                            }
                                        }
                                        cur_type_ctx = resolve_type_ref_target(
                                            &ft_expr,
                                            &catalog.visible_same_package_files(f_pf),
                                            &f_dir,
                                            parsed_files,
                                            catalog,
                                            ws_model,
                                            &f_imps,
                                            &[],
                                        );
                                    } else {
                                        cur_type_ctx = None;
                                        dynamic_step = true;
                                        break;
                                    }
                                }
                            }

                            if dynamic_step || cur_type_ctx.is_none() {
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::DynamicReceiver,
                                });
                                continue;
                            }
                            let (t_files, t_name, exp_only) = cur_type_ctx.unwrap();
                            // If receiver type is an interface, dynamic interface dispatch -> unresolved!
                            if is_interface_type(&t_files, parsed_files, &t_name) {
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::DynamicReceiver,
                                });
                                continue;
                            }
                            let t_dir = t_files.first().map(|f| go_dir_of(f)).unwrap_or_default();
                            match resolve_promoted_method(
                                &t_dir,
                                &t_files,
                                &t_name,
                                method_name,
                                exp_only,
                                parsed_files,
                                catalog,
                                ws_model,
                                &imports_by_alias,
                            ) {
                                LookupResult::Unique(tgt) => {
                                    if tgt.key.rel_path != *rel {
                                        forward_file_deps.insert(tgt.key.rel_path.clone());
                                    }
                                    let is_self = fbe.receiver_var.as_deref() == Some(root_ident) && parts.len() == 2;
                                    let prov = if tgt.container.as_deref() != Some(&t_name) {
                                        EdgeProvenanceKind::InheritedMethodDispatch
                                    } else if is_self {
                                        EdgeProvenanceKind::SelfDirectMethodCall
                                    } else {
                                        EdgeProvenanceKind::TypeAnnotationMethodDispatch
                                    };
                                    let mut ev_list = vec![format!("go_method_call:{clean_callee}")];
                                    record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                    edges.push(IrEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::Calls,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        ev_list,
                                    ));
                                }
                                LookupResult::Ambiguous(cands) => {
                                    approx = true;
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                                    });
                                }
                                LookupResult::NotFound => {
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::DynamicReceiver,
                                    });
                                }
                            }
                        } else if parts.len() == 2 {
                            // `pkg.Fn(...)` or `pkg.Type(x)`
                            if let Some(detail) = blocked_import_aliases.get(root_ident) {
                                approx = true;
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                        detail: detail.clone(),
                                    },
                                });
                                continue;
                            }
                            let Some(imp_paths) = imports_by_alias.get(root_ident) else {
                                let reason = if external_import_aliases.contains_key(root_ident) {
                                    UnresolvedRefReason::ExternalOrMissingModule
                                } else {
                                    UnresolvedRefReason::DynamicReceiver
                                };
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason,
                                });
                                continue;
                            };
                            if imp_paths.len() > 1 {
                                approx = true;
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::AmbiguousTarget {
                                        candidates: imp_paths.clone(),
                                    },
                                });
                                continue;
                            }
                            let imp_path = &imp_paths[0];
                            let (dirs, _) = ws_model.resolve_import_dirs(&caller_dir, imp_path);
                            if dirs.len() != 1 {
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                                });
                                continue;
                            }
                            let files: Vec<String> = catalog
                                .imported_package_files(&dirs[0])
                                .into_iter()
                                .map(|(_, f)| f)
                                .collect();
                            if files.is_empty() {
                                unresolved.push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                                });
                                continue;
                            }
                            match resolve_named_symbol_in_files(&files, parsed_files, method_name, None, true) {
                                LookupResult::Unique(tgt) => {
                                    if matches!(tgt.kind.as_str(), "struct" | "interface" | "type" | "type_alias") {
                                        if tgt.key.rel_path != *rel {
                                            forward_file_deps.insert(tgt.key.rel_path.clone());
                                        }
                                        let mut ev_list = vec![format!("go_pkg_type_conv:{clean_callee}")];
                                        record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                        edges.push(IrEdge::new(
                                            fbe.enclosing_key.clone(),
                                            tgt.key.to_canonical_string(),
                                            RelationKind::References,
                                            EdgeProvenanceKind::TypeAnnotationReference,
                                            rel.clone(),
                                            *line,
                                            ev_list,
                                        ));
                                    } else if tgt.kind == "var" {
                                        if tgt.key.rel_path != *rel {
                                            forward_file_deps.insert(tgt.key.rel_path.clone());
                                        }
                                        let mut ev_list = vec![format!("go_pkg_var_callee:{clean_callee}")];
                                        record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                        edges.push(IrEdge::new(
                                            fbe.enclosing_key.clone(),
                                            tgt.key.to_canonical_string(),
                                            RelationKind::References,
                                            EdgeProvenanceKind::ImportedSymbolReference,
                                            rel.clone(),
                                            *line,
                                            ev_list,
                                        ));
                                        unresolved.push(UnresolvedReference {
                                            file: rel.clone(),
                                            enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                            line: *line,
                                            kind: UnresolvedRefKind::Call,
                                            raw_target: clean_callee.to_string(),
                                            reason: UnresolvedRefReason::DynamicCallee,
                                        });
                                    } else {
                                        if tgt.key.rel_path != *rel {
                                            forward_file_deps.insert(tgt.key.rel_path.clone());
                                        }
                                        let mut ev_list = vec![format!("go_pkg_call:{clean_callee}")];
                                        record_target_build_provenance(ext, rel, &tgt, &mut ev_list, &mut approx);
                                        edges.push(IrEdge::new(
                                            fbe.enclosing_key.clone(),
                                            tgt.key.to_canonical_string(),
                                            RelationKind::Calls,
                                            EdgeProvenanceKind::ModuleQualifiedCall,
                                            rel.clone(),
                                            *line,
                                            ev_list,
                                        ));
                                    }
                                }
                                LookupResult::Ambiguous(cands) => {
                                    approx = true;
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                                    });
                                }
                                LookupResult::NotFound => {
                                    unresolved_waiters.insert(format!("go:sym:{imp_path}::{method_name}"));
                                    unresolved.push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                                    });
                                }
                            }
                        } else {
                            unresolved.push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: clean_callee.to_string(),
                                reason: UnresolvedRefReason::DynamicReceiver,
                            });
                        }
                    }
                }
            }
        }
    }

    nodes.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
    edges.sort();
    edges.dedup();
    let mut seen_ref_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    edges.retain(|e| {
        if e.relation == RelationKind::References {
            seen_ref_pairs.insert((e.src.clone(), e.dst.clone()))
        } else {
            true
        }
    });

    unresolved.sort();
    unresolved.dedup();
    probed_targets.sort();
    probed_targets.dedup();

    let completeness = if approx {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    let mut rh = blake3::Hasher::new();
    rh.update(pf.file_resolution_fp.as_bytes());
    for d in &forward_file_deps {
        rh.update(d.as_bytes());
    }
    let resolution_fp = hex::encode(&rh.finalize().as_bytes()[..16]);

    let mut cap = ext.capability.clone();
    cap.unresolved_references = unresolved.len() as u32;

    GoResolvedFile {
        summary: FileIrSummary {
            rel_path: rel.clone(),
            module_name: ext.module_name.clone(),
            content_blake3: pf.content_blake3.clone(),
            body_fp: pf.body_fp.clone(),
            resolution_fp,
            resolution_completeness: completeness,
            has_wildcard_import,
            parse_error_count: ext.parse_error_count,
            capability: cap,
        },
        nodes,
        edges,
        unresolved,
        forward_file_deps,
        unresolved_waiters,
        probed_targets,
    }
}

fn find_struct_field_type<'a>(
    files: &[String],
    parsed_files: &'a BTreeMap<String, GoParsedFile>,
    struct_name: &str,
    field_name: &str,
) -> Option<(&'a GoParsedFile, String)> {
    for f in files {
        let Some(pf) = parsed_files.get(f) else {
            continue;
        };
        for sf in &pf.extraction.struct_fields {
            if sf.struct_name == struct_name && sf.field_name == field_name {
                return Some((pf, sf.type_expr.clone()));
            }
        }
    }
    None
}

fn is_interface_type(
    files: &[String],
    parsed_files: &BTreeMap<String, GoParsedFile>,
    type_name: &str,
) -> bool {
    for f in files {
        let Some(pf) = parsed_files.get(f) else {
            continue;
        };
        for sym in &pf.extraction.symbols {
            if sym.name == type_name && sym.container.is_none() && sym.kind == "interface" {
                return true;
            }
        }
    }
    false
}

fn is_go_predeclared_value(name: &str) -> bool {
    matches!(
        name,
        "true"
            | "false"
            | "nil"
            | "iota"
            | "string"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "byte"
            | "rune"
            | "float32"
            | "float64"
            | "complex64"
            | "complex128"
            | "bool"
            | "error"
            | "any"
            | "comparable"
    )
}

fn is_go_builtin(name: &str) -> bool {
    matches!(
        name,
        "append"
            | "cap"
            | "clear"
            | "close"
            | "complex"
            | "copy"
            | "delete"
            | "imag"
            | "len"
            | "make"
            | "max"
            | "min"
            | "new"
            | "panic"
            | "print"
            | "println"
            | "real"
            | "recover"
    )
}

fn assemble_go_graph_ir(
    files: &BTreeMap<String, GoFileCacheEntry>,
) -> Result<GraphIr, IrInvariantError> {
    let mut ir = GraphIr::default();
    let mut forward_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (rel, entry) in files {
        let r = &entry.resolved;
        ir.files.insert(rel.clone(), r.summary.clone());
        for n in &r.nodes {
            ir.nodes.insert(n.canonical_key.clone(), n.clone());
        }
        ir.edges.extend(r.edges.iter().cloned());
        ir.unresolved_references.extend(r.unresolved.iter().cloned());
        for wk in &r.unresolved_waiters {
            ir.dependencies
                .unresolved_module_waiters
                .entry(wk.clone())
                .or_default()
                .insert(rel.clone());
        }
        forward_deps.insert(rel.clone(), r.forward_file_deps.clone());
    }
    ir.dependencies.forward_deps = forward_deps;
    ir.dependencies.rebuild_from_forward();
    ir.validate_invariants()?;
    Ok(ir)
}

#[derive(Debug, Clone)]
pub struct GoGraphBuilder {
    files: BTreeMap<String, GoFileCacheEntry>,
    manifests: BTreeMap<String, Vec<u8>>,
    ws_model: GoWorkspaceModel,
    graph: GraphIr,
}

impl GoGraphBuilder {
    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn build_full_from_dir(root: &Path) -> Result<Self, std::io::Error> {
        let snap = scan_workspace_worktree(root)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Self::build_full_from_map_with_manifests(&snap.sources, &snap.manifests)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    pub fn build_full_from_map(sources: &BTreeMap<String, Vec<u8>>) -> Result<Self, IrInvariantError> {
        Self::build_full_from_map_with_manifests(sources, &BTreeMap::new())
    }

    pub fn build_full_from_map_with_manifests(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, IrInvariantError> {
        let mut norm_manifests = BTreeMap::new();
        for (p, b) in manifests {
            let np = normalize_go_rel_path(p);
            if is_go_manifest(&np) {
                norm_manifests.insert(np, b.clone());
            }
        }
        let ws_model = GoWorkspaceModel::from_manifests(&norm_manifests);

        let mut parser = new_go_parser();
        let mut parsed_files = BTreeMap::new();
        for (rel, bytes) in sources {
            let np = normalize_go_rel_path(rel);
            if !np.ends_with(".go") {
                continue;
            }
            let pf = build_go_parsed_file(&np, bytes, &ws_model.global_manifest_fp, parser.as_mut());
            parsed_files.insert(np, pf);
        }

        let catalog = GoPackageCatalog::from_parsed(&parsed_files);
        let mut final_entries = BTreeMap::new();
        for (rel, pf) in &parsed_files {
            let resolved = resolve_single_go_file(pf, &parsed_files, &catalog, &ws_model);
            final_entries.insert(
                rel.clone(),
                GoFileCacheEntry {
                    parsed: pf.clone(),
                    resolved,
                },
            );
        }
        let graph = assemble_go_graph_ir(&final_entries)?;
        Ok(Self {
            files: final_entries,
            manifests: norm_manifests,
            ws_model,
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
        self.apply_changes_with_staged_check(
            updated_sources,
            removed_sources,
            updated_manifests,
            removed_manifests,
            |_, _| Ok(()),
        )
    }

    pub fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        updated_manifests: &BTreeMap<String, Vec<u8>>,
        removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let mut next_manifests = self.manifests.clone();
        let mut manifest_changed = false;
        for rm in removed_manifests {
            let np = normalize_go_rel_path(rm);
            if next_manifests.remove(&np).is_some() {
                manifest_changed = true;
            }
        }
        for (um, bytes) in updated_manifests {
            let np = normalize_go_rel_path(um);
            if is_go_manifest(&np) && next_manifests.get(&np) != Some(bytes) {
                next_manifests.insert(np, bytes.clone());
                manifest_changed = true;
            }
        }
        let next_ws_model = GoWorkspaceModel::from_manifests(&next_manifests);

        let old_deps = self.graph.dependencies.clone();
        let mut next_parsed: BTreeMap<String, GoParsedFile> = self
            .files
            .iter()
            .map(|(k, e)| (k.clone(), e.parsed.clone()))
            .collect();

        let mut report = IncrementalUpdateReport::default();
        let mut invalidation_map: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();
        let mut rev_seeds: BTreeSet<String> = BTreeSet::new();
        let mut approx_changed: BTreeSet<String> = BTreeSet::new();
        let mut affected_dirs_pkgs: BTreeSet<(String, String)> = BTreeSet::new();
        let mut waiter_triggers: BTreeSet<String> = BTreeSet::new();
        let mut direct_reresolve: BTreeSet<String> = BTreeSet::new();

        for p in removed_sources {
            let np = normalize_go_rel_path(p);
            if let Some(old_pf) = next_parsed.remove(&np) {
                report.removed_files.insert(np.clone());
                rev_seeds.insert(np.clone());
                let d = go_dir_of(&np);
                affected_dirs_pkgs.insert((d.clone(), old_pf.extraction.package_name.clone()));
                waiter_triggers.insert(format!("go:pkg_dir:{d}"));
                invalidation_map
                    .entry(np.clone())
                    .or_default()
                    .insert(InvalidationReason::FileDeleted);
                if self.files.get(&np).is_some_and(|e| {
                    e.resolved.summary.resolution_completeness
                        == IrResolutionCompleteness::ConservativeApproximate
                }) {
                    report.conservative_fallback_triggered = true;
                    approx_changed.insert(np);
                }
            }
        }

        let mut parser: Option<Parser> = None;
        let mut local_parser_inits: u64 = 0;
        let mut local_parse_calls: u64 = 0;

        for (p, bytes) in updated_sources {
            let np = normalize_go_rel_path(p);
            if !np.ends_with(".go") {
                continue;
            }
            if let Some(old_entry) = self.files.get(&np) {
                let b3 = hex::encode(blake3::hash(bytes).as_bytes());
                if old_entry.parsed.content_blake3 == b3
                    && old_entry.parsed.effective_manifest_fp == next_ws_model.global_manifest_fp
                {
                    report.parse_reused_file_count += 1;
                    continue;
                }
            }
            if parser.is_none() {
                parser = new_go_parser();
                if parser.is_some() {
                    local_parser_inits += 1;
                }
            }
            local_parse_calls += 1;
            let new_pf = build_go_parsed_file(
                &np,
                bytes,
                &next_ws_model.global_manifest_fp,
                parser.as_mut(),
            );
            report.reparsed_files.insert(np.clone());
            report.parsed_file_count += 1;
            direct_reresolve.insert(np.clone());

            let mut add_triggers_for_dir = |d: &str, pf: &GoParsedFile| {
                waiter_triggers.insert(format!("go:pkg_dir:{d}"));
                for s in &pf.extraction.symbols {
                    waiter_triggers.insert(format!("go:dir:{d}::{}", s.name));
                    waiter_triggers.insert(format!("go:type:{}", s.name));
                }
                let mut imp_paths = BTreeSet::new();
                if let Some(m) = next_ws_model.nearest_mod_for_dir(d) {
                    let imp = if d == m.dir {
                        m.module_path.clone()
                    } else if m.dir.is_empty() {
                        format!("{}/{}", m.module_path, d)
                    } else {
                        let sub = d.strip_prefix(&m.dir).unwrap_or("").trim_start_matches('/');
                        format!("{}/{}", m.module_path, sub)
                    };
                    imp_paths.insert(imp);
                }
                for alias_imp in next_ws_model.import_aliases_for_dir(d) {
                    imp_paths.insert(alias_imp);
                }
                for imp in imp_paths {
                    waiter_triggers.insert(format!("go:pkg:{imp}"));
                    for s in &pf.extraction.symbols {
                        if s.exported {
                            waiter_triggers.insert(format!("go:sym:{imp}::{}", s.name));
                        }
                    }
                }
            };

            if let Some(old_entry) = self.files.get(&np) {
                let mut reasons = BTreeSet::new();
                if old_entry.parsed.body_fp != new_pf.body_fp {
                    reasons.insert(InvalidationReason::FileContentChanged);
                }
                if old_entry.parsed.extraction.parse_status != new_pf.extraction.parse_status {
                    reasons.insert(InvalidationReason::ParseStatusChanged);
                }
                let sig_or_pkg_changed =
                    old_entry.parsed.file_resolution_fp != new_pf.file_resolution_fp;
                if sig_or_pkg_changed {
                    reasons.insert(InvalidationReason::ResolutionSurfaceChanged);
                    rev_seeds.insert(np.clone());
                    let d = go_dir_of(&np);
                    affected_dirs_pkgs.insert((
                        d.clone(),
                        old_entry.parsed.extraction.package_name.clone(),
                    ));
                    affected_dirs_pkgs.insert((
                        d.clone(),
                        new_pf.extraction.package_name.clone(),
                    ));
                    add_triggers_for_dir(&d, &new_pf);
                }
                let old_approx = old_entry.resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate;
                let new_approx = new_pf.extraction.parse_status != GoParseStatus::Ok
                    || new_pf.extraction.imports.iter().any(|i| i.is_dot)
                    || new_pf.extraction.build_meta.has_build_constraint;
                if old_approx || new_approx {
                    reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
                    report.conservative_fallback_triggered = true;
                    rev_seeds.insert(np.clone());
                    approx_changed.insert(np.clone());
                }
                invalidation_map.entry(np.clone()).or_default().extend(reasons);
            } else {
                let reasons = invalidation_map.entry(np.clone()).or_default();
                reasons.insert(InvalidationReason::FileAdded);
                let d = go_dir_of(&np);
                affected_dirs_pkgs.insert((d.clone(), new_pf.extraction.package_name.clone()));
                add_triggers_for_dir(&d, &new_pf);
                if new_pf.extraction.parse_status != GoParseStatus::Ok
                    || new_pf.extraction.imports.iter().any(|i| i.is_dot)
                    || new_pf.extraction.build_meta.has_build_constraint
                {
                    reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
                    report.conservative_fallback_triggered = true;
                    approx_changed.insert(np.clone());
                    rev_seeds.insert(np.clone());
                }
            }
            next_parsed.insert(np, new_pf);
        }

        if manifest_changed {
            for (rel, pf) in &mut next_parsed {
                pf.effective_manifest_fp = next_ws_model.global_manifest_fp.clone();
                pf.file_resolution_fp =
                    compute_go_resolution_fp(&pf.extraction, &next_ws_model.global_manifest_fp);
                direct_reresolve.insert(rel.clone());
                invalidation_map
                    .entry(rel.clone())
                    .or_default()
                    .insert(InvalidationReason::BuildManifestChanged);
            }
        }

        report.parser_init_count = local_parser_inits;
        report.parse_call_count = local_parse_calls;

        let next_catalog = GoPackageCatalog::from_parsed(&next_parsed);

        // Build provisional new forward deps for affected files so union_dependency_index covers
        // both old and new dependency edges.
        let affected_dirs: BTreeSet<String> = affected_dirs_pkgs
            .iter()
            .map(|(d, _)| d.clone())
            .collect();

        // Seed rev_seeds with existing files in affected directories so external importers
        // (dot-import, newly introduced ambiguity, representative shift) are invalidated.
        for existing_rel in self.files.keys() {
            if affected_dirs.contains(&go_dir_of(existing_rel)) {
                rev_seeds.insert(existing_rel.clone());
            }
        }

        let mut reresolve_set: BTreeSet<String> = direct_reresolve.clone();
        let mut same_pkg_reresolved: BTreeSet<String> = BTreeSet::new();
        for (rel, pf) in &next_parsed {
            let d = go_dir_of(rel);
            if affected_dirs_pkgs.contains(&(d, pf.extraction.package_name.clone())) {
                reresolve_set.insert(rel.clone());
                if !direct_reresolve.contains(rel) {
                    same_pkg_reresolved.insert(rel.clone());
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ResolutionSurfaceChanged);
                }
            }
        }
        for seed in &rev_seeds {
            let seed_approx = approx_changed.contains(seed);
            for dep in old_deps.transitive_dependents(seed) {
                if next_parsed.contains_key(&dep) {
                    reresolve_set.insert(dep.clone());
                    if !direct_reresolve.contains(&dep) && !same_pkg_reresolved.contains(&dep) {
                        let reasons = invalidation_map.entry(dep).or_default();
                        reasons.insert(InvalidationReason::TransitiveReverseDependent);
                        if seed_approx {
                            reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
                        }
                    }
                }
            }
        }
        for wf in old_deps.waiters_for_modules(&waiter_triggers) {
            if next_parsed.contains_key(&wf) {
                reresolve_set.insert(wf.clone());
                let reasons = invalidation_map.entry(wf.clone()).or_default();
                reasons.insert(InvalidationReason::MissingModuleAppeared);
                if next_parsed
                    .get(&wf)
                    .is_some_and(|pf| pf.extraction.imports.iter().any(|i| i.is_dot))
                {
                    reasons.insert(InvalidationReason::WildcardImportPresent);
                }
            }
        }

        let mut next_entries = BTreeMap::new();
        for (rel, pf) in &next_parsed {
            if reresolve_set.contains(rel) {
                let resolved = resolve_single_go_file(pf, &next_parsed, &next_catalog, &next_ws_model);
                if resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate
                    && direct_reresolve.contains(rel)
                {
                    report.conservative_fallback_triggered = true;
                    approx_changed.insert(rel.clone());
                }
                next_entries.insert(
                    rel.clone(),
                    GoFileCacheEntry {
                        parsed: pf.clone(),
                        resolved,
                    },
                );
            } else if let Some(old_entry) = self.files.get(rel) {
                next_entries.insert(rel.clone(), old_entry.clone());
                report.unchanged_reused_files.insert(rel.clone());
                report.fully_reused_file_count += 1;
            }
        }

        // Fixed-point closure across union(old_deps, new_deps) for approx_changed & rev_seeds
        if !approx_changed.is_empty() {
            loop {
                let mut new_deps = ReverseDependencyIndex::default();
                for (rel, e) in &next_entries {
                    new_deps
                        .forward_deps
                        .insert(rel.clone(), e.resolved.forward_file_deps.clone());
                }
                new_deps.rebuild_from_forward();
                let union_deps = crate::ir::union_dependency_index(&old_deps, &new_deps);
                let mut extra_reresolve = BTreeSet::new();
                for ac in &approx_changed {
                    for dep in union_deps.transitive_dependents(ac) {
                        if next_parsed.contains_key(&dep) && !reresolve_set.contains(&dep) {
                            extra_reresolve.insert(dep);
                        }
                    }
                }
                if extra_reresolve.is_empty() {
                    break;
                }
                for dep in extra_reresolve {
                    reresolve_set.insert(dep.clone());
                    report.unchanged_reused_files.remove(&dep);
                    report.fully_reused_file_count = report.fully_reused_file_count.saturating_sub(1);
                    let reasons = invalidation_map.entry(dep.clone()).or_default();
                    reasons.insert(InvalidationReason::TransitiveReverseDependent);
                    reasons.insert(InvalidationReason::ConservativeApproximateMetadata);
                    let pf = &next_parsed[&dep];
                    let resolved = resolve_single_go_file(pf, &next_parsed, &next_catalog, &next_ws_model);
                    next_entries.insert(
                        dep,
                        GoFileCacheEntry {
                            parsed: pf.clone(),
                            resolved,
                        },
                    );
                }
            }
        }

        report.reresolved_files = reresolve_set;
        report.resolved_file_count = report.reresolved_files.len() as u64;
        for (file, reasons) in invalidation_map {
            report
                .invalidations
                .push(FileInvalidationRecord { file, reasons });
        }

        let next_graph = assemble_go_graph_ir(&next_entries)?;
        let surviving: BTreeSet<String> = next_entries.keys().cloned().collect();
        verify_p1_ir_01_postcondition(
            &old_deps,
            &next_graph.dependencies,
            &approx_changed,
            &surviving,
            &report,
        )?;
        check_fn(&next_graph, &report)?;

        self.files = next_entries;
        self.manifests = next_manifests;
        self.ws_model = next_ws_model;
        self.graph = next_graph;
        Ok(report)
    }

    pub(crate) fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        let mut out = Vec::with_capacity(self.files.len());
        for (rel_path, entry) in &self.files {
            let p = &entry.parsed;
            let r = &entry.resolved;
            let has_dot = p.extraction.imports.iter().any(|i| i.is_dot);
            let parsed_dto = GoParsedFileDto::from(p);
            let resolved_dto = GoResolvedFileDto::from(r);
            out.push(ExportedPartitionFile {
                rel_path: rel_path.clone(),
                partition: "go",
                content_blake3: p.content_blake3.clone(),
                body_fp: p.body_fp.clone(),
                file_resolution_fp: p.file_resolution_fp.clone(),
                resolution_fp: r.summary.resolution_fp.clone(),
                resolution_completeness: completeness_str(r.summary.resolution_completeness),
                parse_status: p.extraction.parse_status.as_str().to_string(),
                parse_error_count: p.extraction.parse_error_count,
                has_wildcard_import: has_dot,
                parsed_payload: frame_go_payload(encode_rkyv(&parsed_dto)?),
                resolved_payload: frame_go_payload(encode_rkyv(&resolved_dto)?),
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
            let np = normalize_go_rel_path(&p);
            if is_go_manifest(&np) {
                norm_manifests.insert(np, b);
            }
        }
        let ws_model = GoWorkspaceModel::from_manifests(&norm_manifests);
        let mut files = BTreeMap::new();
        for h in entries {
            let p_has_magic = h.parsed_payload.starts_with(GO_IR_BLOB_MAGIC);
            let r_has_magic = h.resolved_payload.starts_with(GO_IR_BLOB_MAGIC);
            if p_has_magic || r_has_magic {
                if !(p_has_magic
                    && r_has_magic
                    && h.parsed_payload.len() >= GO_IR_HEADER_LEN
                    && h.resolved_payload.len() >= GO_IR_HEADER_LEN)
                {
                    return Err(IrCacheError::Codec(format!(
                        "malformed framed Go cache header for '{}'",
                        h.rel_path
                    )));
                }
                check_framed_budget(h.parsed_payload.len(), max_blob, max_total, decoded_acc)?;
                check_framed_budget(h.resolved_payload.len(), max_blob, max_total, decoded_acc)?;
                let p_ver = u32::from_le_bytes(h.parsed_payload[8..12].try_into().unwrap());
                let r_ver = u32::from_le_bytes(h.resolved_payload[8..12].try_into().unwrap());
                if p_ver != GO_SEMANTICS_COMPAT_VER || r_ver != GO_SEMANTICS_COMPAT_VER {
                    return Err(IrCacheError::IncompatiblePartition(format!(
                        "Go cache payload version ({p_ver}, {r_ver}) != {GO_SEMANTICS_COMPAT_VER} for '{}'",
                        h.rel_path
                    )));
                }
                let parsed_dto: GoParsedFileDto = decode_rkyv(
                    &h.parsed_payload[GO_IR_HEADER_LEN..],
                    max_blob,
                    max_total,
                    decoded_acc,
                )?;
                let resolved_dto: GoResolvedFileDto = decode_rkyv(
                    &h.resolved_payload[GO_IR_HEADER_LEN..],
                    max_blob,
                    max_total,
                    decoded_acc,
                )?;
                let parsed = parsed_dto.try_into_parsed()?;
                let resolved: GoResolvedFile = resolved_dto.into();
                if parsed.extraction.rel_path != h.rel_path
                    || resolved.summary.rel_path != h.rel_path
                    || parsed.content_blake3 != h.content_blake3
                    || parsed.body_fp != h.body_fp
                    || parsed.file_resolution_fp != h.file_resolution_fp
                    || resolved.summary.resolution_fp != h.resolution_fp
                    || resolved.forward_file_deps != h.expected_file_deps
                    || resolved.unresolved_waiters != h.expected_waiter_keys
                {
                    return Err(IrCacheError::Integrity(format!(
                        "hydrated Go cache metadata mismatch for '{}'",
                        h.rel_path
                    )));
                }
                files.insert(
                    h.rel_path.clone(),
                    GoFileCacheEntry { parsed, resolved },
                );
            } else {
                // Legacy unframed Go v1 payload recognition: only classify as IncompatiblePartition
                // if BOTH checked rkyv decoding under exact v1 DTOs AND metadata checks succeed.
                let legacy_parsed: GoParsedFileV1LegacyDto =
                    decode_rkyv(&h.parsed_payload, max_blob, max_total, decoded_acc)?;
                let legacy_resolved_dto: GoResolvedFileDto =
                    decode_rkyv(&h.resolved_payload, max_blob, max_total, decoded_acc)?;
                let legacy_resolved: GoResolvedFile = legacy_resolved_dto.into();
                if legacy_parsed.rel_path != h.rel_path
                    || legacy_resolved.summary.rel_path != h.rel_path
                    || legacy_parsed.content_blake3 != h.content_blake3
                    || legacy_parsed.body_fp != h.body_fp
                    || legacy_parsed.file_resolution_fp != h.file_resolution_fp
                    || legacy_resolved.summary.resolution_fp != h.resolution_fp
                    || legacy_resolved.forward_file_deps != h.expected_file_deps
                    || legacy_resolved.unresolved_waiters != h.expected_waiter_keys
                {
                    return Err(IrCacheError::Integrity(format!(
                        "legacy Go cache metadata mismatch for '{}'",
                        h.rel_path
                    )));
                }
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "integrity-valid legacy unframed Go v1 cache payload for '{}' requires rebuild under GO_SEMANTICS_COMPAT_VER={GO_SEMANTICS_COMPAT_VER}",
                    h.rel_path
                )));
            }
        }
        let graph = assemble_go_graph_ir(&files)?;
        Ok(Self {
            files,
            manifests: norm_manifests,
            ws_model,
            graph,
        })
    }
}

const GO_IR_BLOB_MAGIC: &[u8; 8] = b"GOIRV\0\0\0";
const GO_IR_HEADER_LEN: usize = 12;

fn frame_go_payload(raw_rkyv: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(GO_IR_HEADER_LEN + raw_rkyv.len());
    out.extend_from_slice(GO_IR_BLOB_MAGIC);
    out.extend_from_slice(&GO_SEMANTICS_COMPAT_VER.to_le_bytes());
    out.extend_from_slice(&raw_rkyv);
    out
}

fn check_framed_budget(
    payload_len: usize,
    max_blob: usize,
    max_total: usize,
    decoded_acc: &mut usize,
) -> Result<(), IrCacheError> {
    if payload_len > max_blob {
        return Err(IrCacheError::CapExceeded(format!(
            "blob len {payload_len} exceeds max_blob_bytes {max_blob}"
        )));
    }
    let next_acc = decoded_acc.saturating_add(GO_IR_HEADER_LEN);
    if next_acc > max_total {
        return Err(IrCacheError::CapExceeded(format!(
            "total decoded bytes {next_acc} exceeds max_total_hydrated_bytes {max_total}"
        )));
    }
    *decoded_acc = next_acc;
    Ok(())
}

// ---------------------------------------------------------------------------
// rkyv DTOs for Schema v2 persistent cache serialization
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoFileBuildMetaDto {
    is_test_file: bool,
    is_external_test_pkg: bool,
    build_constraints: Vec<String>,
    filename_tags: Vec<String>,
    has_build_constraint: bool,
}

impl From<&GoFileBuildMeta> for GoFileBuildMetaDto {
    fn from(m: &GoFileBuildMeta) -> Self {
        Self {
            is_test_file: m.is_test_file,
            is_external_test_pkg: m.is_external_test_pkg,
            build_constraints: m.build_constraints.clone(),
            filename_tags: m.filename_tags.clone(),
            has_build_constraint: m.has_build_constraint,
        }
    }
}

impl From<GoFileBuildMetaDto> for GoFileBuildMeta {
    fn from(d: GoFileBuildMetaDto) -> Self {
        Self {
            is_test_file: d.is_test_file,
            is_external_test_pkg: d.is_external_test_pkg,
            build_constraints: d.build_constraints,
            filename_tags: d.filename_tags,
            has_build_constraint: d.has_build_constraint,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoImportSpecDto {
    path: String,
    alias: Option<String>,
    is_dot: bool,
    is_blank: bool,
    line: u32,
}

impl From<&GoImportSpec> for GoImportSpecDto {
    fn from(i: &GoImportSpec) -> Self {
        Self {
            path: i.path.clone(),
            alias: i.alias.clone(),
            is_dot: i.is_dot,
            is_blank: i.is_blank,
            line: i.line,
        }
    }
}

impl From<GoImportSpecDto> for GoImportSpec {
    fn from(d: GoImportSpecDto) -> Self {
        Self {
            path: d.path,
            alias: d.alias,
            is_dot: d.is_dot,
            is_blank: d.is_blank,
            line: d.line,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoSymbolDto {
    key_canonical: String,
    name: String,
    container: Option<String>,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    header_start_byte: u64,
    decl_start_byte: u64,
    decl_end_byte: u64,
    name_start_byte: u64,
    name_end_byte: u64,
    identity_stability: u8,
    has_parse_error: bool,
    fingerprint_raw: Option<String>,
    docstring: Option<String>,
    exported: bool,
    receiver_base_type: Option<String>,
    receiver_is_pointer: bool,
    return_type: Option<String>,
    has_build_constraint: bool,
}

fn encode_stability_u8(s: IrIdentityStability) -> u8 {
    match s {
        IrIdentityStability::DurableCanonical => 0,
        IrIdentityStability::SnapshotOrdinalOnly => 1,
    }
}

fn decode_stability_u8(v: u8) -> IrIdentityStability {
    if v == 1 {
        IrIdentityStability::SnapshotOrdinalOnly
    } else {
        IrIdentityStability::DurableCanonical
    }
}

fn encode_parse_status_u8(s: GoParseStatus) -> u8 {
    match s {
        GoParseStatus::Ok => 0,
        GoParseStatus::PartialError => 1,
        GoParseStatus::Failed => 2,
    }
}

fn decode_parse_status_u8(v: u8) -> GoParseStatus {
    match v {
        1 => GoParseStatus::PartialError,
        2 => GoParseStatus::Failed,
        _ => GoParseStatus::Ok,
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoFileCapabilityDto {
    language: String,
    analysis_tier: u8,
    parse_status: String,
    symbol_resolution: String,
    call_graph: String,
    unresolved_references: u32,
}

impl From<&FileCapability> for GoFileCapabilityDto {
    fn from(c: &FileCapability) -> Self {
        Self {
            language: c.language.clone(),
            analysis_tier: c.analysis_tier,
            parse_status: c.parse_status.clone(),
            symbol_resolution: c.symbol_resolution.clone(),
            call_graph: c.call_graph.clone(),
            unresolved_references: c.unresolved_references,
        }
    }
}

impl From<GoFileCapabilityDto> for FileCapability {
    fn from(d: GoFileCapabilityDto) -> Self {
        Self {
            language: d.language,
            analysis_tier: d.analysis_tier,
            parse_status: d.parse_status,
            symbol_resolution: d.symbol_resolution,
            call_graph: d.call_graph,
            unresolved_references: d.unresolved_references,
        }
    }
}

impl From<&GoSymbol> for GoSymbolDto {
    fn from(s: &GoSymbol) -> Self {
        Self {
            key_canonical: s.key.to_canonical_string(),
            name: s.name.clone(),
            container: s.container.clone(),
            qualified_name: s.qualified_name.clone(),
            kind: s.kind.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
            header_start_byte: s.header_start_byte as u64,
            decl_start_byte: s.decl_start_byte as u64,
            decl_end_byte: s.decl_end_byte as u64,
            name_start_byte: s.name_start_byte as u64,
            name_end_byte: s.name_end_byte as u64,
            identity_stability: encode_stability_u8(s.identity_stability),
            has_parse_error: s.has_parse_error,
            fingerprint_raw: s.fingerprint.as_ref().map(|f| f.as_storage_string()),
            docstring: s.docstring.clone(),
            exported: s.exported,
            receiver_base_type: s.receiver_base_type.clone(),
            receiver_is_pointer: s.receiver_is_pointer,
            return_type: s.return_type.clone(),
            has_build_constraint: s.has_build_constraint,
        }
    }
}

impl GoSymbolDto {
    fn try_into_symbol(self) -> Result<GoSymbol, IrCacheError> {
        let key = SymbolKey::from_canonical_string(&self.key_canonical).ok_or_else(|| {
            IrCacheError::Codec(format!("invalid GoSymbol key '{}'", self.key_canonical))
        })?;
        let fingerprint = self.fingerprint_raw.map(|raw| {
            if let Some(meta) = Fingerprint::parse_ast_v2(&raw) {
                let mut arr = [0u8; 16];
                if let Ok(bytes) = hex::decode(&meta.hash_hex) {
                    if bytes.len() == 16 {
                        arr.copy_from_slice(&bytes);
                    }
                }
                Fingerprint::AstV2 {
                    lang: meta.lang,
                    normalizer_ver: meta.normalizer_ver,
                    grammar_epoch: meta.grammar_epoch,
                    blake3_128: arr,
                }
            } else {
                Fingerprint::LegacyV1(raw)
            }
        });
        Ok(GoSymbol {
            key,
            name: self.name,
            container: self.container,
            qualified_name: self.qualified_name,
            kind: self.kind,
            start_line: self.start_line,
            end_line: self.end_line,
            header_start_byte: self.header_start_byte as usize,
            decl_start_byte: self.decl_start_byte as usize,
            decl_end_byte: self.decl_end_byte as usize,
            name_start_byte: self.name_start_byte as usize,
            name_end_byte: self.name_end_byte as usize,
            identity_stability: decode_stability_u8(self.identity_stability),
            has_parse_error: self.has_parse_error,
            fingerprint,
            docstring: self.docstring,
            exported: self.exported,
            receiver_base_type: self.receiver_base_type,
            receiver_is_pointer: self.receiver_is_pointer,
            return_type: self.return_type,
            has_build_constraint: self.has_build_constraint,
        })
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoEmbedEdgeSpecDto {
    owner_name: String,
    owner_kind: String,
    embedded_type_expr: String,
    line: u32,
}

impl From<&GoEmbedEdgeSpec> for GoEmbedEdgeSpecDto {
    fn from(e: &GoEmbedEdgeSpec) -> Self {
        Self {
            owner_name: e.owner_name.clone(),
            owner_kind: e.owner_kind.clone(),
            embedded_type_expr: e.embedded_type_expr.clone(),
            line: e.line,
        }
    }
}

impl From<GoEmbedEdgeSpecDto> for GoEmbedEdgeSpec {
    fn from(d: GoEmbedEdgeSpecDto) -> Self {
        Self {
            owner_name: d.owner_name,
            owner_kind: d.owner_kind,
            embedded_type_expr: d.embedded_type_expr,
            line: d.line,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoStructFieldTypeDto {
    struct_name: String,
    field_name: String,
    type_expr: String,
    line: u32,
}

impl From<&GoStructFieldType> for GoStructFieldTypeDto {
    fn from(f: &GoStructFieldType) -> Self {
        Self {
            struct_name: f.struct_name.clone(),
            field_name: f.field_name.clone(),
            type_expr: f.type_expr.clone(),
            line: f.line,
        }
    }
}

impl From<GoStructFieldTypeDto> for GoStructFieldType {
    fn from(d: GoStructFieldTypeDto) -> Self {
        Self {
            struct_name: d.struct_name,
            field_name: d.field_name,
            type_expr: d.type_expr,
            line: d.line,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoExplicitIfaceAssertionDto {
    iface_expr: String,
    impl_expr: String,
    line: u32,
}

impl From<&GoExplicitIfaceAssertion> for GoExplicitIfaceAssertionDto {
    fn from(a: &GoExplicitIfaceAssertion) -> Self {
        Self {
            iface_expr: a.iface_expr.clone(),
            impl_expr: a.impl_expr.clone(),
            line: a.line,
        }
    }
}

impl From<GoExplicitIfaceAssertionDto> for GoExplicitIfaceAssertion {
    fn from(d: GoExplicitIfaceAssertionDto) -> Self {
        Self {
            iface_expr: d.iface_expr,
            impl_expr: d.impl_expr,
            line: d.line,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoTypeRefSiteDto {
    enclosing_symbol: Option<String>,
    type_expr: String,
    line: u32,
}

impl From<&GoTypeRefSite> for GoTypeRefSiteDto {
    fn from(t: &GoTypeRefSite) -> Self {
        Self {
            enclosing_symbol: t.enclosing_symbol.clone(),
            type_expr: t.type_expr.clone(),
            line: t.line,
        }
    }
}

impl From<GoTypeRefSiteDto> for GoTypeRefSite {
    fn from(d: GoTypeRefSiteDto) -> Self {
        Self {
            enclosing_symbol: d.enclosing_symbol,
            type_expr: d.type_expr,
            line: d.line,
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
enum GoBodyEventDto {
    ScopeEnter,
    ScopeExit,
    LocalBind {
        name: String,
        explicit_type: Option<String>,
        inferred_type: Option<String>,
        is_func_literal: bool,
    },
    LocalTypeBind {
        name: String,
    },
    CallSite {
        callee_expr: String,
        line: u32,
    },
    ValueRef {
        ident_expr: String,
        line: u32,
    },
    TypeRef {
        type_expr: String,
        line: u32,
    },
}

impl From<&GoBodyEvent> for GoBodyEventDto {
    fn from(ev: &GoBodyEvent) -> Self {
        match ev {
            GoBodyEvent::ScopeEnter => Self::ScopeEnter,
            GoBodyEvent::ScopeExit => Self::ScopeExit,
            GoBodyEvent::LocalBind {
                name,
                explicit_type,
                inferred_type,
                is_func_literal,
            } => Self::LocalBind {
                name: name.clone(),
                explicit_type: explicit_type.clone(),
                inferred_type: inferred_type.clone(),
                is_func_literal: *is_func_literal,
            },
            GoBodyEvent::LocalTypeBind { name } => Self::LocalTypeBind { name: name.clone() },
            GoBodyEvent::CallSite { callee_expr, line } => Self::CallSite {
                callee_expr: callee_expr.clone(),
                line: *line,
            },
            GoBodyEvent::ValueRef { ident_expr, line } => Self::ValueRef {
                ident_expr: ident_expr.clone(),
                line: *line,
            },
            GoBodyEvent::TypeRef { type_expr, line } => Self::TypeRef {
                type_expr: type_expr.clone(),
                line: *line,
            },
        }
    }
}

impl From<GoBodyEventDto> for GoBodyEvent {
    fn from(d: GoBodyEventDto) -> Self {
        match d {
            GoBodyEventDto::ScopeEnter => Self::ScopeEnter,
            GoBodyEventDto::ScopeExit => Self::ScopeExit,
            GoBodyEventDto::LocalBind {
                name,
                explicit_type,
                inferred_type,
                is_func_literal,
            } => Self::LocalBind {
                name,
                explicit_type,
                inferred_type,
                is_func_literal,
            },
            GoBodyEventDto::LocalTypeBind { name } => Self::LocalTypeBind { name },
            GoBodyEventDto::CallSite { callee_expr, line } => {
                Self::CallSite { callee_expr, line }
            }
            GoBodyEventDto::ValueRef { ident_expr, line } => Self::ValueRef { ident_expr, line },
            GoBodyEventDto::TypeRef { type_expr, line } => Self::TypeRef { type_expr, line },
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoFunctionBodyEventsDto {
    enclosing_key: String,
    receiver_var: Option<String>,
    receiver_base_type: Option<String>,
    params: Vec<(String, String)>,
    type_params: Vec<String>,
    events: Vec<GoBodyEventDto>,
}

impl From<&GoFunctionBodyEvents> for GoFunctionBodyEventsDto {
    fn from(b: &GoFunctionBodyEvents) -> Self {
        Self {
            enclosing_key: b.enclosing_key.clone(),
            receiver_var: b.receiver_var.clone(),
            receiver_base_type: b.receiver_base_type.clone(),
            params: b.params.clone(),
            type_params: b.type_params.clone(),
            events: b.events.iter().map(Into::into).collect(),
        }
    }
}

impl From<GoFunctionBodyEventsDto> for GoFunctionBodyEvents {
    fn from(d: GoFunctionBodyEventsDto) -> Self {
        Self {
            enclosing_key: d.enclosing_key,
            receiver_var: d.receiver_var,
            receiver_base_type: d.receiver_base_type,
            params: d.params,
            type_params: d.type_params,
            events: d.events.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoParsedFileDto {
    rel_path: String,
    package_name: String,
    module_name: String,
    build_meta: GoFileBuildMetaDto,
    parse_status: u8,
    parse_error_count: u32,
    imports: Vec<GoImportSpecDto>,
    symbols: Vec<GoSymbolDto>,
    embeds: Vec<GoEmbedEdgeSpecDto>,
    struct_fields: Vec<GoStructFieldTypeDto>,
    interface_assertions: Vec<GoExplicitIfaceAssertionDto>,
    type_refs: Vec<GoTypeRefSiteDto>,
    body_events: Vec<GoFunctionBodyEventsDto>,
    decl_type_params: Vec<(String, Vec<String>)>,
    capability: GoFileCapabilityDto,
    content_blake3: String,
    body_fp: String,
    file_resolution_fp: String,
    effective_manifest_fp: String,
}

impl From<&GoParsedFile> for GoParsedFileDto {
    fn from(p: &GoParsedFile) -> Self {
        Self {
            rel_path: p.extraction.rel_path.clone(),
            package_name: p.extraction.package_name.clone(),
            module_name: p.extraction.module_name.clone(),
            build_meta: (&p.extraction.build_meta).into(),
            parse_status: encode_parse_status_u8(p.extraction.parse_status),
            parse_error_count: p.extraction.parse_error_count,
            imports: p.extraction.imports.iter().map(Into::into).collect(),
            symbols: p.extraction.symbols.iter().map(Into::into).collect(),
            embeds: p.extraction.embeds.iter().map(Into::into).collect(),
            struct_fields: p.extraction.struct_fields.iter().map(Into::into).collect(),
            interface_assertions: p
                .extraction
                .interface_assertions
                .iter()
                .map(Into::into)
                .collect(),
            type_refs: p.extraction.type_refs.iter().map(Into::into).collect(),
            body_events: p.extraction.body_events.iter().map(Into::into).collect(),
            decl_type_params: p
                .extraction
                .decl_type_params
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            capability: (&p.extraction.capability).into(),
            content_blake3: p.content_blake3.clone(),
            body_fp: p.body_fp.clone(),
            file_resolution_fp: p.file_resolution_fp.clone(),
            effective_manifest_fp: p.effective_manifest_fp.clone(),
        }
    }
}

impl GoParsedFileDto {
    fn try_into_parsed(self) -> Result<GoParsedFile, IrCacheError> {
        let mut symbols = Vec::with_capacity(self.symbols.len());
        for s in self.symbols {
            symbols.push(s.try_into_symbol()?);
        }
        Ok(GoParsedFile {
            extraction: GoFileExtraction {
                rel_path: self.rel_path,
                package_name: self.package_name,
                module_name: self.module_name,
                build_meta: self.build_meta.into(),
                parse_status: decode_parse_status_u8(self.parse_status),
                parse_error_count: self.parse_error_count,
                imports: self.imports.into_iter().map(Into::into).collect(),
                symbols,
                embeds: self.embeds.into_iter().map(Into::into).collect(),
                struct_fields: self.struct_fields.into_iter().map(Into::into).collect(),
                interface_assertions: self
                    .interface_assertions
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                type_refs: self.type_refs.into_iter().map(Into::into).collect(),
                body_events: self.body_events.into_iter().map(Into::into).collect(),
                decl_type_params: self.decl_type_params.into_iter().collect(),
                capability: self.capability.into(),
            },
            content_blake3: self.content_blake3,
            body_fp: self.body_fp,
            file_resolution_fp: self.file_resolution_fp,
            effective_manifest_fp: self.effective_manifest_fp,
        })
    }
}

// Exact frozen c65ab2f unframed Go v1 DTOs for strict legacy payload verification
#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[allow(dead_code)]
enum GoBodyEventV1LegacyDto {
    ScopeEnter,
    ScopeExit,
    LocalBind {
        name: String,
        explicit_type: Option<String>,
        inferred_type: Option<String>,
        is_func_literal: bool,
    },
    CallSite {
        callee_expr: String,
        line: u32,
    },
    ValueRef {
        ident_expr: String,
        line: u32,
    },
    TypeRef {
        type_expr: String,
        line: u32,
    },
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[allow(dead_code)]
struct GoFunctionBodyEventsV1LegacyDto {
    enclosing_key: String,
    receiver_var: Option<String>,
    receiver_base_type: Option<String>,
    params: Vec<(String, String)>,
    events: Vec<GoBodyEventV1LegacyDto>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[allow(dead_code)]
struct GoParsedFileV1LegacyDto {
    rel_path: String,
    package_name: String,
    module_name: String,
    build_meta: GoFileBuildMetaDto,
    parse_status: u8,
    parse_error_count: u32,
    imports: Vec<GoImportSpecDto>,
    symbols: Vec<GoSymbolDto>,
    embeds: Vec<GoEmbedEdgeSpecDto>,
    struct_fields: Vec<GoStructFieldTypeDto>,
    interface_assertions: Vec<GoExplicitIfaceAssertionDto>,
    type_refs: Vec<GoTypeRefSiteDto>,
    body_events: Vec<GoFunctionBodyEventsV1LegacyDto>,
    capability: GoFileCapabilityDto,
    content_blake3: String,
    body_fp: String,
    file_resolution_fp: String,
    effective_manifest_fp: String,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoResolvedFileDto {
    summary: FileIrSummaryDto,
    nodes: Vec<IrNodeDto>,
    edges: Vec<crate::ir_cache::IrEdgeDto>,
    unresolved: Vec<UnresolvedReferenceDto>,
    forward_file_deps: Vec<String>,
    unresolved_waiters: Vec<String>,
    probed_targets: Vec<ProbedTargetDto>,
}

impl From<&GoResolvedFile> for GoResolvedFileDto {
    fn from(r: &GoResolvedFile) -> Self {
        Self {
            summary: (&r.summary).into(),
            nodes: r.nodes.iter().map(Into::into).collect(),
            edges: r.edges.iter().map(Into::into).collect(),
            unresolved: r.unresolved.iter().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.iter().cloned().collect(),
            unresolved_waiters: r.unresolved_waiters.iter().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
        }
    }
}

impl From<GoResolvedFileDto> for GoResolvedFile {
    fn from(d: GoResolvedFileDto) -> Self {
        Self {
            summary: d.summary.into(),
            nodes: d.nodes.into_iter().map(Into::into).collect(),
            edges: d.edges.into_iter().map(Into::into).collect(),
            unresolved: d.unresolved.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
mod go_native_config_observation_tests {
    use super::*;
    use crate::scanner::{scan_workspace_worktree_with_options, ScanHooks, ScanOptions, LANG_MASK_GO};
    use serde_json::{json, Value};
    use std::fs;
    use std::path::PathBuf;

    fn source_inv_digest(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
    ) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"jev-source-inventory-v1\0");
        for (rel, bytes) in sources {
            h.update(b"S\0");
            h.update(normalize_go_rel_path(rel).as_bytes());
            h.update(b"\0");
            h.update(blake3::hash(bytes).as_bytes());
        }
        for (rel, bytes) in manifests {
            h.update(b"M\0");
            h.update(normalize_go_rel_path(rel).as_bytes());
            h.update(b"\0");
            h.update(blake3::hash(bytes).as_bytes());
        }
        hex::encode(h.finalize().as_bytes())
    }

    fn export_go_builder_native_config_json(
        builder: &GoGraphBuilder,
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        dirty_sig_hex: Option<&str>,
    ) -> Value {
        let inv_digest = source_inv_digest(sources, manifests);
        let mut h = blake3::Hasher::new();
        h.update(b"jev-native-go-config-v1\0");
        h.update(inv_digest.as_bytes());
        h.update(b"\0");
        h.update(dirty_sig_hex.unwrap_or("").as_bytes());
        let exec_id = hex::encode(&h.finalize().as_bytes()[..16]);

        let go_mods: Vec<Value> = builder
            .ws_model
            .mods_by_dir
            .values()
            .map(|m| {
                json!({
                    "rel_path": m.rel_path,
                    "dir": m.dir,
                    "module_path": m.module_path,
                    "malformed": m.malformed,
                    "replaces": m.replaces.iter().map(|r| json!({
                        "old_module": r.old_module,
                        "raw_target": r.raw_target,
                        "target_rel": r.target_rel,
                        "unsafe_escape": r.unsafe_escape,
                        "version_qualified": r.version_qualified,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();

        let go_works: Vec<Value> = builder
            .ws_model
            .works
            .iter()
            .map(|w| {
                json!({
                    "rel_path": w.rel_path,
                    "dir": w.dir,
                    "malformed": w.malformed,
                    "uses": w.uses.iter().map(|(d, esc)| json!({
                        "normalized_dir": d,
                        "unsafe_escape": esc,
                    })).collect::<Vec<_>>(),
                    "replaces": w.replaces.iter().map(|r| json!({
                        "old_module": r.old_module,
                        "raw_target": r.raw_target,
                        "target_rel": r.target_rel,
                        "unsafe_escape": r.unsafe_escape,
                        "version_qualified": r.version_qualified,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();

        let mut per_file_build_meta = serde_json::Map::new();
        let mut per_file_probed_targets = serde_json::Map::new();
        let mut per_file_config_unresolved = serde_json::Map::new();
        for (rel, entry) in &builder.files {
            per_file_build_meta.insert(
                rel.clone(),
                json!({
                    "build_meta": entry.parsed.extraction.build_meta,
                    "file_resolution_fp": entry.parsed.file_resolution_fp,
                    "effective_manifest_fp": entry.parsed.effective_manifest_fp,
                    "resolution_completeness": entry.resolved.summary.resolution_completeness,
                }),
            );
            per_file_probed_targets.insert(
                rel.clone(),
                serde_json::to_value(&entry.resolved.probed_targets).unwrap(),
            );
            let cfg_unres: Vec<&UnresolvedReference> = entry
                .resolved
                .unresolved
                .iter()
                .filter(|u| {
                    u.kind == UnresolvedRefKind::Import
                        || matches!(
                            u.reason,
                            UnresolvedRefReason::UnsupportedBuildConfig { .. }
                                | UnresolvedRefReason::AmbiguousTarget { .. }
                        )
                })
                .collect();
            per_file_config_unresolved.insert(rel.clone(), serde_json::to_value(cfg_unres).unwrap());
        }

        let imports_from_edges: Vec<Value> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.relation == RelationKind::ImportsFrom)
            .map(|e| serde_json::to_value(e).unwrap())
            .collect();

        json!({
            "schema_version": 1,
            "availability": "available",
            "execution_identity": {
                "execution_id": exec_id,
                "observation_mode": "native_go_config",
                "graph_origin": "go_graph_builder",
                "source_inventory_digest_blake3": inv_digest,
                "dirty_sig_hex": dirty_sig_hex,
                "enabled_langs_mask": LANG_MASK_GO,
            },
            "parsed_declarations": {
                "global_manifest_fp": builder.ws_model.global_manifest_fp,
                "go_mod_manifests": go_mods,
                "go_work_manifests": go_works,
            },
            "effective_resolution_outcomes": {
                "per_file_build_meta": per_file_build_meta,
                "per_file_probed_targets": per_file_probed_targets,
                "per_file_config_unresolved": per_file_config_unresolved,
                "effective_imports_from_edges": imports_from_edges,
            },
            "not_represented_by_implementation": [
                {
                    "construct": "manifest_line_and_byte_spans",
                    "reason": "GoModManifest/GoWorkManifest/GoReplaceRule do not retain line numbers or byte offsets",
                },
                {
                    "construct": "non_local_non_version_qualified_replace",
                    "reason": "parse_replace_line skips remote non-version-qualified replace targets without recording a rule",
                },
                {
                    "construct": "missing_non_escaping_go_work_use_directory",
                    "reason": "GoWorkspaceModel records (normalized_dir, unsafe_escape=false) without checking filesystem existence when no go.mod is present",
                },
                {
                    "construct": "ignored_go_mod_directives",
                    "reason": "toolchain, godebug, require, exclude, retract blocks are skipped during parse_go_mod",
                },
                {
                    "construct": "active_goos_goarch_tag_evaluation",
                    "reason": "unfiltered build-variant indexing indexes all .go files regardless of tag evaluation",
                },
                {
                    "construct": "unimported_malformed_or_unsupported_manifest_rows",
                    "reason": "malformed/unsafe_escape/version_qualified flags are recorded in parsed_declarations but only emit UnresolvedReference rows when matched by an import",
                }
            ]
        })
    }

    #[test]
    #[ignore]
    fn ckpt2b1a_go_native_config_observation_cli() {
        let ws_dir = std::env::var_os("JEV_GO_CONFIG_OBS_WORKSPACE_DIR")
            .map(PathBuf::from)
            .expect("JEV_GO_CONFIG_OBS_WORKSPACE_DIR must be set");
        let out_dir = std::env::var_os("JEV_GO_CONFIG_OBS_OUT_DIR")
            .map(PathBuf::from)
            .expect("JEV_GO_CONFIG_OBS_OUT_DIR must be set");
        fs::create_dir_all(&out_dir).expect("create out_dir");

        let snap = scan_workspace_worktree_with_options(
            &ws_dir,
            &ScanHooks::default(),
            ScanOptions {
                enabled_langs_mask: LANG_MASK_GO,
                ..ScanOptions::default()
            },
        )
        .expect("scan workspace");
        let builder = GoGraphBuilder::build_full_from_map_with_manifests(&snap.sources, &snap.manifests)
            .expect("build GoGraphBuilder");
        let dirty_hex = hex::encode(snap.digest.dirty_sig);
        let cfg_json =
            export_go_builder_native_config_json(&builder, &snap.sources, &snap.manifests, Some(&dirty_hex));
        fs::write(
            out_dir.join("go_native_config_observation.json"),
            serde_json::to_vec_pretty(&cfg_json).unwrap(),
        )
        .unwrap();
        fs::write(
            out_dir.join("go_native_config_graph_ir.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": 2,
                "availability": "available",
                "execution_identity": cfg_json["execution_identity"],
                "graph_ir": builder.graph(),
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn ckpt2b1a_go_native_config_observation_controls() {
        // 1. Valid go.work + go.mod local replace
        let mut mans_ok = BTreeMap::new();
        mans_ok.insert("go.work".to_string(), b"go 1.22\nuse ./app\nreplace example.com/ext => ./lib\n".to_vec());
        mans_ok.insert("app/go.mod".to_string(), b"module example.com/app\n\ngo 1.22\n".to_vec());
        let mut srcs_ok = BTreeMap::new();
        srcs_ok.insert("lib/l.go".to_string(), b"package lib\nfunc L() {}\n".to_vec());
        srcs_ok.insert("app/main.go".to_string(), b"package main\nimport \"example.com/ext\"\nfunc main() { ext.L() }\n".to_vec());
        let b_ok = GoGraphBuilder::build_full_from_map_with_manifests(&srcs_ok, &mans_ok).unwrap();
        let j_ok = export_go_builder_native_config_json(&b_ok, &srcs_ok, &mans_ok, None);
        assert_eq!(j_ok["parsed_declarations"]["go_mod_manifests"][0]["malformed"], json!(false));
        assert_eq!(j_ok["parsed_declarations"]["go_work_manifests"][0]["malformed"], json!(false));
        assert_eq!(
            j_ok["effective_resolution_outcomes"]["per_file_probed_targets"]["app/main.go"][0]["outcome"],
            json!("positive")
        );
        assert_eq!(
            j_ok["effective_resolution_outcomes"]["effective_imports_from_edges"].as_array().unwrap().len(),
            1
        );

        // 2. Malformed go.mod WITHOUT matching import -> malformed=true in parsed_declarations, 0 UnresolvedReference rows
        let mut mans_unimp = BTreeMap::new();
        mans_unimp.insert("go.mod".to_string(), b"go 1.22\n".to_vec()); // missing module directive -> malformed=true
        let mut srcs_unimp = BTreeMap::new();
        srcs_unimp.insert("main.go".to_string(), b"package main\nfunc main() {}\n".to_vec());
        let b_unimp = GoGraphBuilder::build_full_from_map_with_manifests(&srcs_unimp, &mans_unimp).unwrap();
        let j_unimp = export_go_builder_native_config_json(&b_unimp, &srcs_unimp, &mans_unimp, None);
        assert_eq!(j_unimp["parsed_declarations"]["go_mod_manifests"][0]["malformed"], json!(true));
        assert!(b_unimp.graph().unresolved_references.is_empty());

        // 3. Escaping go.work use + version-qualified replace + non-local non-version-qualified replace
        let mut mans_bad = BTreeMap::new();
        mans_bad.insert(
            "go.work".to_string(),
            b"go 1.22\nuse ../escape\nreplace example.com/vq v1.0.0 => ./lib\nreplace example.com/remote => example.com/other\n".to_vec(),
        );
        mans_bad.insert("go.mod".to_string(), b"module example.com/root\n\ngo 1.22\n".to_vec());
        let mut srcs_bad = BTreeMap::new();
        srcs_bad.insert("main.go".to_string(), b"package main\nimport \"example.com/vq\"\nfunc main() {}\n".to_vec());
        let b_bad = GoGraphBuilder::build_full_from_map_with_manifests(&srcs_bad, &mans_bad).unwrap();
        let j_bad = export_go_builder_native_config_json(&b_bad, &srcs_bad, &mans_bad, None);
        assert_eq!(j_bad["parsed_declarations"]["go_work_manifests"][0]["uses"][0]["unsafe_escape"], json!(true));
        let reps = j_bad["parsed_declarations"]["go_work_manifests"][0]["replaces"].as_array().unwrap();
        assert_eq!(reps.len(), 1, "non-local non-version-qualified replace is not represented");
        assert_eq!(reps[0]["version_qualified"], json!(true));
        assert!(b_bad.graph().unresolved_references.iter().any(|u| matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })));

        // 4. Conflicting same-tier replace -> AmbiguousTarget
        let mut mans_amb = BTreeMap::new();
        mans_amb.insert(
            "go.mod".to_string(),
            b"module example.com/amb\nreplace example.com/x => ./a\nreplace example.com/x => ./b\n".to_vec(),
        );
        let mut srcs_amb = BTreeMap::new();
        srcs_amb.insert("main.go".to_string(), b"package main\nimport \"example.com/x\"\nfunc main() {}\n".to_vec());
        let b_amb = GoGraphBuilder::build_full_from_map_with_manifests(&srcs_amb, &mans_amb).unwrap();
        assert!(b_amb.graph().unresolved_references.iter().any(|u| matches!(u.reason, UnresolvedRefReason::AmbiguousTarget { .. })));
    }
}
