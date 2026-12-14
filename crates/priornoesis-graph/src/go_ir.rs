use crate::compact_ir::PartitionEdge;
use crate::export_index::SummaryLookup;
use crate::partition_driver::{DependencyKeyRows, DependencyKeySet, ResolverVec};
use crate::resource::{BudgetedVec, CapacityClass, ResourceBudgetError, ResourceGovernor};
use crate::go_lang::{
    extract_go_file_with_parser, extract_named_type_ref_allow_predeclared, go_dir_of,
    is_go_builtin_type_name, new_go_parser, normalize_go_rel_path, GoBodyEvent, GoEmbedEdgeSpec,
    GoExplicitIfaceAssertion, GoFileBuildMeta, GoFileExtraction, GoFunctionBodyEvents,
    GoImportSpec, GoParseStatus, GoStructFieldType, GoSymbol, GoTypeRefSite,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir::GraphIr;
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, IncrementalUpdateReport,
    InvalidationReason, IrIdentityStability, IrInvariantError,
    IrResolutionCompleteness, NodeIdentityKind, ProbeOutcome, ProbedTarget,
    ReverseDependencyIndex, UnresolvedRefKind, UnresolvedRefReason, UnresolvedReference,
    verify_p1_ir_01_postcondition,
};
use crate::ir_cache::{
    completeness_str, ExportedPartitionFile, FileIrSummaryDto,
    HydratedPartitionFile, IrCacheError, IrNodeDto, ProbedTargetDto, UnresolvedReferenceDto,
};
#[cfg(any(test, feature = "compact-test-support"))]
use crate::ir_cache::decode_rkyv;
use crate::scanner::{scan_workspace_worktree, GO_SEMANTICS_COMPAT_VER};
use crate::{FileCapability, RelationKind};
use priornoesis_symbol::{Fingerprint, SymbolKey};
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

type ReplaceRuleMap = BTreeMap<String, Vec<GoReplaceRule>>;

#[derive(Debug, Clone)]
struct GoWorkPrecomputed {
    use_dirs: BTreeSet<String>,
    enrolled_mod_dirs: Vec<String>,
    work_manifest_error: Option<String>,
    work_member_error: Option<String>,
    effective_replaces: ReplaceRuleMap,
    replace_limitation_error: Option<String>,
}

#[derive(Debug, Clone)]
struct GoWorkspaceModel {
    mods_by_dir: BTreeMap<String, GoModManifest>,
    works: Vec<GoWorkManifest>,
    global_manifest_fp: String,
    work_precomputed: BTreeMap<String, GoWorkPrecomputed>,
    standalone_replaces: BTreeMap<String, ReplaceRuleMap>,
    standalone_mod_limitation: BTreeMap<String, String>,
    contradictory_replace_target_errors: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
enum ImportPackageResolution {
    Unique {
        dir: String,
        competing_potential_dirs: Vec<String>,
    },
    AmbiguousProviders {
        candidates: Vec<String>,
        all_potential_dirs: Vec<String>,
    },
    UnsupportedConfig {
        detail: String,
        rejected_provider_dirs: Vec<String>,
        potential_dirs: Vec<String>,
    },
    ExternalOrMissing {
        potential_dirs: Vec<String>,
    },
}

impl GoWorkspaceModel {
    fn from_manifests(manifests: &BTreeMap<String, Vec<u8>>) -> Self {
        Self::from_manifest_entries(manifests.iter().map(|(path, bytes)| (path.as_str(), bytes.as_slice())))
    }

    fn from_manifest_entries<'a>(manifests: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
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
        works.sort_by(|a, b| a.dir.cmp(&b.dir).then_with(|| a.rel_path.cmp(&b.rel_path)));
        let mut standalone_replaces: BTreeMap<String, BTreeMap<String, Vec<GoReplaceRule>>> =
            BTreeMap::new();
        let mut standalone_mod_limitation: BTreeMap<String, String> = BTreeMap::new();
        for (mdir, m) in &mods_by_dir {
            if m.malformed {
                standalone_mod_limitation.insert(mdir.clone(), format!("malformed {}", m.rel_path));
                continue;
            }
            let mut by_old: BTreeMap<String, Vec<GoReplaceRule>> = BTreeMap::new();
            for r in &m.replaces {
                by_old.entry(r.old_module.clone()).or_default().push(r.clone());
            }
            for (old_m, rules) in &by_old {
                let refs: Vec<&GoReplaceRule> = rules.iter().collect();
                if let Err(detail) = Self::validate_replace_rules(old_m, &refs) {
                    standalone_mod_limitation.insert(mdir.clone(), detail);
                    break;
                }
            }
            standalone_replaces.insert(mdir.clone(), by_old);
        }

        let mut work_precomputed: BTreeMap<String, GoWorkPrecomputed> = BTreeMap::new();
        let mut contradictory_replace_target_errors: BTreeMap<String, String> = BTreeMap::new();
        for w in &works {
            let mut use_dirs: BTreeSet<String> = BTreeSet::new();
            for (udir, esc) in &w.uses {
                if !*esc {
                    use_dirs.insert(udir.clone());
                }
            }
            let work_manifest_error = if w.malformed {
                Some(format!("malformed {}", w.rel_path))
            } else {
                w.uses
                    .iter()
                    .find(|(_, esc)| *esc)
                    .map(|(udir, _)| format!("go.work use '{udir}' escapes worktree root"))
            };

            let mut enrolled_mod_dirs: Vec<String> = Vec::new();
            let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
            let mut work_member_error: Option<String> = None;
            for (udir, esc) in &w.uses {
                if *esc {
                    continue;
                }
                if let Some(m) = mods_by_dir.get(udir) {
                    if m.malformed {
                        work_member_error
                            .get_or_insert_with(|| format!("malformed {}", m.rel_path));
                    } else if seen_dirs.insert(m.dir.clone()) {
                        enrolled_mod_dirs.push(m.dir.clone());
                    }
                }
            }

            if work_member_error.is_none() {
                let mut by_mod_path: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
                for mdir in &enrolled_mod_dirs {
                    if let Some(m) = mods_by_dir.get(mdir) {
                        if !m.module_path.is_empty() {
                            by_mod_path
                                .entry(m.module_path.as_str())
                                .or_default()
                                .insert(m.dir.as_str());
                        }
                    }
                }
                for (mp, dirs) in by_mod_path {
                    if dirs.len() > 1 {
                        let list: Vec<&str> = dirs.into_iter().collect();
                        work_member_error = Some(format!(
                            "duplicate enrolled module path '{mp}' across workspace roots: {}",
                            list.join(", ")
                        ));
                        break;
                    }
                }
            }

            let mut effective_replaces: BTreeMap<String, Vec<GoReplaceRule>> = BTreeMap::new();
            for mdir in &enrolled_mod_dirs {
                if let Some(m) = mods_by_dir.get(mdir) {
                    for r in &m.replaces {
                        effective_replaces
                            .entry(r.old_module.clone())
                            .or_default()
                            .push(r.clone());
                    }
                }
            }
            if !w.malformed {
                let mut work_by_old: BTreeMap<String, Vec<GoReplaceRule>> = BTreeMap::new();
                for r in &w.replaces {
                    work_by_old
                        .entry(r.old_module.clone())
                        .or_default()
                        .push(r.clone());
                }
                for (old_m, rules) in work_by_old {
                    // Explicit go.work replace overrides module-level replaces for that old_module.
                    effective_replaces.insert(old_m, rules);
                }
            }

            let mut replace_limitation_error: Option<String> = None;
            for (old_m, rules) in &effective_replaces {
                let refs: Vec<&GoReplaceRule> = rules.iter().collect();
                if let Err(detail) = Self::validate_replace_rules(old_m, &refs) {
                    if replace_limitation_error.is_none() {
                        replace_limitation_error = Some(detail);
                    }
                }
                if !w.malformed {
                    let mut local_targets: BTreeSet<&str> = BTreeSet::new();
                    for r in rules {
                        if !r.unsafe_escape && is_local_replace_target(&r.raw_target) {
                            local_targets.insert(r.target_rel.as_str());
                        }
                    }
                    if local_targets.len() > 1 {
                        let list: Vec<&str> = local_targets.iter().copied().collect();
                        let detail = format!(
                            "contradictory workspace replace directives for '{old_m}': {}",
                            list.join(", ")
                        );
                        for t in local_targets {
                            contradictory_replace_target_errors
                                .entry(t.to_string())
                                .or_insert_with(|| detail.clone());
                        }
                    }
                }
            }

            work_precomputed.insert(
                w.dir.clone(),
                GoWorkPrecomputed {
                    use_dirs,
                    enrolled_mod_dirs,
                    work_manifest_error,
                    work_member_error,
                    effective_replaces,
                    replace_limitation_error,
                },
            );
        }

        Self {
            mods_by_dir,
            works,
            global_manifest_fp: hex::encode(&h.finalize().as_bytes()[..16]),
            work_precomputed,
            standalone_replaces,
            standalone_mod_limitation,
            contradictory_replace_target_errors,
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

    fn nearest_enclosing_work(&self, dir: &str) -> Option<&GoWorkManifest> {
        let mut cur = dir.to_string();
        loop {
            if let Some(w) = self.works.iter().find(|w| w.dir == cur) {
                return Some(w);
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

    fn join_replace_dir(target_rel: &str, suffix: &str) -> String {
        if target_rel.is_empty() {
            suffix.to_string()
        } else if suffix.is_empty() {
            target_rel.to_string()
        } else {
            format!("{target_rel}/{suffix}")
        }
    }

    /// Returns true iff `dir` (which is `target_rel` or a descendant of `target_rel`)
    /// has not crossed into a deeper nested `go.mod` boundary below `target_rel`.
    fn replace_target_owns_dir(&self, target_rel: &str, dir: &str) -> bool {
        self.nearest_mod_for_dir(dir).map(|nm| nm.dir.as_str())
            == self.nearest_mod_for_dir(target_rel).map(|nm| nm.dir.as_str())
    }

    fn contradictory_replace_target_for_dir(
        &self,
        caller_dir: &str,
        caller_mod: Option<&GoModManifest>,
    ) -> Option<String> {
        if self.contradictory_replace_target_errors.is_empty() {
            return None;
        }
        // Walk ancestors of `caller_dir`, stopping at `caller_mod.dir` so a nested
        // standalone module never inherits a parent replacement target's error.
        let stop_dir = caller_mod.map(|m| m.dir.as_str());
        let mut cur = caller_dir.to_string();
        loop {
            if let Some(detail) = self.contradictory_replace_target_errors.get(&cur) {
                return Some(detail.clone());
            }
            if stop_dir == Some(cur.as_str()) || cur.is_empty() {
                break;
            }
            cur = match cur.rsplit_once('/') {
                Some((parent, _)) => parent.to_string(),
                None => String::new(),
            };
        }
        None
    }

    /// Returns `(effective_replaces, active_modules, scope_error)` for `caller_dir`
    /// using precomputed workspace/module metadata while enforcing D02 workspace membership.
    fn resolve_scope_for_dir<'a>(
        &'a self,
        caller_dir: &str,
    ) -> (
        Option<&'a ReplaceRuleMap>,
        Vec<&'a GoModManifest>,
        Option<String>,
    ) {
        let caller_mod = self.nearest_mod_for_dir(caller_dir);
        let enclosing_work = self.nearest_enclosing_work(caller_dir);

        if let Some(w) = enclosing_work {
            if let Some(wp) = self.work_precomputed.get(&w.dir) {
                let is_member = caller_mod.is_some_and(|cm| wp.use_dirs.contains(&cm.dir));
                let check_work_validity = is_member
                    || caller_mod.is_none()
                    || caller_mod.is_some_and(|cm| cm.dir == w.dir);
                if is_member {
                    let active_mods: Vec<&GoModManifest> = wp
                        .enrolled_mod_dirs
                        .iter()
                        .filter_map(|d| self.mods_by_dir.get(d))
                        .collect();
                    let scope_err = wp
                        .work_manifest_error
                        .clone()
                        .or_else(|| {
                            caller_mod
                                .filter(|cm| cm.malformed)
                                .map(|cm| format!("malformed {}", cm.rel_path))
                        })
                        .or_else(|| wp.work_member_error.clone());
                    return (Some(&wp.effective_replaces), active_mods, scope_err);
                }
                if check_work_validity {
                    if let Some(err) = &wp.work_manifest_error {
                        let active_mods: Vec<&GoModManifest> =
                            caller_mod.into_iter().filter(|cm| !cm.malformed).collect();
                        let replaces = caller_mod
                            .filter(|cm| !cm.malformed)
                            .and_then(|cm| self.standalone_replaces.get(&cm.dir));
                        return (replaces, active_mods, Some(err.clone()));
                    }
                }
            }
        }

        if let Some(cm) = caller_mod {
            if cm.malformed {
                return (None, Vec::new(), Some(format!("malformed {}", cm.rel_path)));
            }
            return (
                self.standalone_replaces.get(&cm.dir),
                vec![cm],
                None,
            );
        }
        (None, Vec::new(), None)
    }

    fn validate_replace_rules(
        old_mod: &str,
        rules: &[&GoReplaceRule],
    ) -> Result<String, String> {
        for r in rules {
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
        }
        let mut targets: BTreeSet<&str> = BTreeSet::new();
        for r in rules {
            targets.insert(r.target_rel.as_str());
        }
        if targets.len() > 1 {
            let list: Vec<&str> = targets.into_iter().collect();
            return Err(format!(
                "contradictory replace directives for '{}': {}",
                old_mod,
                list.join(", ")
            ));
        }
        Ok(rules[0].target_rel.clone())
    }

    fn effective_config_limitation(&self, caller_dir: &str) -> Option<String> {
        let caller_mod = self.nearest_mod_for_dir(caller_dir);
        if let Some(w) = self.nearest_enclosing_work(caller_dir) {
            if let Some(wp) = self.work_precomputed.get(&w.dir) {
                let is_member = caller_mod.is_some_and(|cm| wp.use_dirs.contains(&cm.dir));
                let check_work_validity = is_member
                    || caller_mod.is_none()
                    || caller_mod.is_some_and(|cm| cm.dir == w.dir);
                if is_member {
                    return wp
                        .work_manifest_error
                        .clone()
                        .or_else(|| {
                            caller_mod
                                .filter(|cm| cm.malformed)
                                .map(|cm| format!("malformed {}", cm.rel_path))
                        })
                        .or_else(|| wp.work_member_error.clone())
                        .or_else(|| wp.replace_limitation_error.clone())
                        .or_else(|| self.contradictory_replace_target_for_dir(caller_dir, caller_mod));
                }
                if check_work_validity {
                    if let Some(err) = &wp.work_manifest_error {
                        return Some(err.clone());
                    }
                }
            }
        }

        if let Some(cm) = caller_mod {
            if let Some(err) = self.standalone_mod_limitation.get(&cm.dir) {
                return Some(err.clone());
            }
        }
        self.contradictory_replace_target_for_dir(caller_dir, caller_mod)
    }

    fn collect_unsupported_config_dirs(
        &self,
        import_path: &str,
        effective_replaces: Option<&ReplaceRuleMap>,
        active_mods: &[&GoModManifest],
        catalog: &GoPackageCatalog,
    ) -> (Vec<String>, Vec<String>) {
        let mut eligible_dirs: BTreeSet<String> = BTreeSet::new();
        let mut superseded_mod_prefixes: BTreeSet<&str> = BTreeSet::new();

        if let Some(by_old) = effective_replaces {
            for (old_m, rules) in by_old {
                if import_path == old_m || import_path.starts_with(&format!("{old_m}/")) {
                    if rules.iter().any(|r| !r.version_qualified) {
                        superseded_mod_prefixes.insert(old_m.as_str());
                    }
                    let suffix = import_path
                        .strip_prefix(old_m.as_str())
                        .unwrap_or("")
                        .trim_start_matches('/');
                    for r in rules {
                        if !r.unsafe_escape && is_local_replace_target(&r.raw_target) {
                            let dir = Self::join_replace_dir(&r.target_rel, suffix);
                            if self.replace_target_owns_dir(&r.target_rel, &dir) {
                                eligible_dirs.insert(dir);
                            }
                        }
                    }
                }
            }
        }
        for m in active_mods {
            if m.malformed
                || m.module_path.is_empty()
                || superseded_mod_prefixes.contains(m.module_path.as_str())
            {
                continue;
            }
            if import_path == m.module_path
                || import_path.starts_with(&format!("{}/", m.module_path))
            {
                let suffix = import_path
                    .strip_prefix(&m.module_path)
                    .unwrap_or("")
                    .trim_start_matches('/');
                let dir = Self::join_replace_dir(&m.dir, suffix);
                if self.nearest_mod_for_dir(&dir).map(|nm| nm.dir.as_str())
                    == Some(m.dir.as_str())
                {
                    eligible_dirs.insert(dir);
                }
            }
        }

        let mut rejected_provider_dirs: Vec<String> = Vec::new();
        let mut potential_dirs: Vec<String> = Vec::new();
        for d in eligible_dirs {
            if !catalog.imported_package_files(&d).is_empty() {
                rejected_provider_dirs.push(d.clone());
            }
            potential_dirs.push(d);
        }
        (rejected_provider_dirs, potential_dirs)
    }

    /// Resolve an import path for a file in `caller_dir` using active workspace membership,
    /// effective replacement rules (with `go.work` override), and actual populated package providers.
    fn resolve_import_package(
        &self,
        caller_dir: &str,
        import_path: &str,
        catalog: &GoPackageCatalog,
    ) -> ImportPackageResolution {
        let (effective_replaces, active_mods, scope_err) = self.resolve_scope_for_dir(caller_dir);
        if let Some(detail) = scope_err {
            let (rejected_provider_dirs, potential_dirs) = self.collect_unsupported_config_dirs(
                import_path,
                effective_replaces,
                &active_mods,
                catalog,
            );
            return ImportPackageResolution::UnsupportedConfig {
                detail,
                rejected_provider_dirs,
                potential_dirs,
            };
        }

        let mut candidates: Vec<(usize, String, bool)> = Vec::new();
        let mut replaced_prefixes: BTreeSet<&str> = BTreeSet::new();

        if let Some(by_old) = effective_replaces {
            for (old_m, rules) in by_old {
                if import_path == old_m || import_path.starts_with(&format!("{old_m}/")) {
                    let refs: Vec<&GoReplaceRule> = rules.iter().collect();
                    match Self::validate_replace_rules(old_m, &refs) {
                        Ok(target_rel) => {
                            replaced_prefixes.insert(old_m.as_str());
                            let suffix = import_path
                                .strip_prefix(old_m.as_str())
                                .unwrap_or("")
                                .trim_start_matches('/');
                            let dir = Self::join_replace_dir(&target_rel, suffix);
                            if self.replace_target_owns_dir(&target_rel, &dir) {
                                candidates.push((old_m.len(), dir, true));
                            }
                        }
                        Err(detail) => {
                            let (rejected_provider_dirs, potential_dirs) = self
                                .collect_unsupported_config_dirs(
                                    import_path,
                                    effective_replaces,
                                    &active_mods,
                                    catalog,
                                );
                            return ImportPackageResolution::UnsupportedConfig {
                                detail,
                                rejected_provider_dirs,
                                potential_dirs,
                            };
                        }
                    }
                }
            }
        }

        for m in &active_mods {
            if m.module_path.is_empty() || replaced_prefixes.contains(m.module_path.as_str()) {
                continue;
            }
            if import_path == m.module_path
                || import_path.starts_with(&format!("{}/", m.module_path))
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
                // Submodule boundary: a parent module cannot own a directory inside a nested go.mod.
                if self.nearest_mod_for_dir(&dir).map(|nm| nm.dir.as_str())
                    == Some(m.dir.as_str())
                {
                    candidates.push((m.module_path.len(), dir, false));
                }
            }
        }

        if candidates.is_empty() {
            return ImportPackageResolution::ExternalOrMissing {
                potential_dirs: Vec::new(),
            };
        }

        let mut all_dirs_set: BTreeSet<String> = BTreeSet::new();
        for (_, d, _) in &candidates {
            all_dirs_set.insert(d.clone());
        }
        let all_potential_dirs: Vec<String> = all_dirs_set.into_iter().collect();

        let mut populated_by_dir: BTreeMap<String, usize> = BTreeMap::new();
        for (plen, d, _) in &candidates {
            if !catalog.imported_package_files(d).is_empty() {
                let entry = populated_by_dir.entry(d.clone()).or_insert(*plen);
                *entry = (*entry).max(*plen);
            }
        }

        if populated_by_dir.is_empty() {
            return ImportPackageResolution::ExternalOrMissing {
                potential_dirs: all_potential_dirs,
            };
        }
        if populated_by_dir.len() == 1 {
            let dir = populated_by_dir.keys().next().unwrap().clone();
            let competing_potential_dirs = all_potential_dirs
                .into_iter()
                .filter(|d| d != &dir)
                .collect();
            return ImportPackageResolution::Unique {
                dir,
                competing_potential_dirs,
            };
        }

        // Multiple distinct populated provider directories -> check longest-prefix vs true multi-provider ambiguity.
        // If two distinct modules both provide the package, report AmbiguousProviders (D01).
        let populated_dirs: Vec<String> = populated_by_dir.keys().cloned().collect();
        ImportPackageResolution::AmbiguousProviders {
            candidates: populated_dirs,
            all_potential_dirs,
        }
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoResolvedFile<E = Vec<PartitionEdge>, U = Vec<UnresolvedReference>, D = BTreeSet<String>> {
    summary: FileIrSummary,
    nodes: Vec<IrNodeDto>,
    edges: E,
    unresolved: U,
    forward_file_deps: D,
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
    fn from_parsed(parsed_files: &impl SummaryLookup<GoParsedFile>) -> Self {
        let mut cat = Self::default();
        for (rel, pf) in parsed_files.iter_items() {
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
        rh.update(&[
            s.exported as u8,
            s.has_build_constraint as u8,
            s.receiver_is_pointer as u8,
        ]);
        rh.update(s.return_type.as_deref().unwrap_or("").as_bytes());
    }
    for sf in &ext.struct_fields {
        rh.update(sf.struct_name.as_bytes());
        rh.update(sf.field_name.as_bytes());
        rh.update(sf.type_expr.as_bytes());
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
    Ambiguous(Vec<GoSymbol>),
    NotFound,
}

#[derive(Debug, Clone)]
enum ResolvedImportAlias {
    Unique {
        imp_path: String,
        target_dir: String,
        files: Vec<String>,
    },
    Ambiguous {
        candidates: Vec<String>,
    },
    UnsupportedConfig {
        detail: String,
    },
    External {
        imp_path: String,
    },
}

fn is_go_type_kind(kind: &str) -> bool {
    matches!(kind, "struct" | "interface" | "type" | "type_alias")
}

fn is_symbol_available_to_caller(caller_rel: &str, sym: &GoSymbol) -> bool {
    !sym.has_build_constraint || sym.key.rel_path == caller_rel
}

fn resolve_file_import_aliases(
    pf: &GoParsedFile,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
) -> BTreeMap<String, ResolvedImportAlias> {
    let caller_dir = go_dir_of(&pf.extraction.rel_path);
    let mut out: BTreeMap<String, ResolvedImportAlias> = BTreeMap::new();
    for imp in &pf.extraction.imports {
        if imp.is_dot || imp.is_blank {
            continue;
        }
        let default_alias = imp
            .alias
            .clone()
            .unwrap_or_else(|| imp.path.rsplit('/').next().unwrap_or(&imp.path).to_string());
        let next = match ws_model.resolve_import_package(&caller_dir, &imp.path, catalog) {
            ImportPackageResolution::UnsupportedConfig { detail, .. } => {
                (default_alias, ResolvedImportAlias::UnsupportedConfig { detail })
            }
            ImportPackageResolution::AmbiguousProviders { candidates, .. } => {
                (default_alias, ResolvedImportAlias::Ambiguous { candidates })
            }
            ImportPackageResolution::ExternalOrMissing { .. } => (
                default_alias,
                ResolvedImportAlias::External {
                    imp_path: imp.path.clone(),
                },
            ),
            ImportPackageResolution::Unique { dir, .. } => {
                let pkg_files = catalog.imported_package_files(&dir);
                let distinct_pkgs: BTreeSet<&str> =
                    pkg_files.iter().map(|(p, _)| p.as_str()).collect();
                if distinct_pkgs.len() > 1 {
                    let cands = distinct_pkgs
                        .iter()
                        .map(|p| format!("{dir} (package {p})"))
                        .collect();
                    (
                        default_alias,
                        ResolvedImportAlias::Ambiguous { candidates: cands },
                    )
                } else {
                    let pkg_name = imp.alias.clone().unwrap_or_else(|| {
                        (*distinct_pkgs.iter().next().unwrap()).to_string()
                    });
                    let files: Vec<String> = pkg_files.into_iter().map(|(_, f)| f).collect();
                    (
                        pkg_name,
                        ResolvedImportAlias::Unique {
                            imp_path: imp.path.clone(),
                            target_dir: dir,
                            files,
                        },
                    )
                }
            }
        };
        let (alias_key, val) = next;
        match out.get_mut(&alias_key) {
            None => {
                out.insert(alias_key, val);
            }
            Some(existing) => {
                let mut cands = Vec::new();
                match existing {
                    ResolvedImportAlias::Unique { imp_path, .. }
                    | ResolvedImportAlias::External { imp_path } => cands.push(imp_path.clone()),
                    ResolvedImportAlias::Ambiguous { candidates } => {
                        cands.extend(candidates.iter().cloned())
                    }
                    ResolvedImportAlias::UnsupportedConfig { detail } => cands.push(detail.clone()),
                }
                match &val {
                    ResolvedImportAlias::Unique { imp_path, .. }
                    | ResolvedImportAlias::External { imp_path } => cands.push(imp_path.clone()),
                    ResolvedImportAlias::Ambiguous { candidates } => {
                        cands.extend(candidates.iter().cloned())
                    }
                    ResolvedImportAlias::UnsupportedConfig { detail } => cands.push(detail.clone()),
                }
                cands.sort();
                cands.dedup();
                *existing = ResolvedImportAlias::Ambiguous { candidates: cands };
            }
        }
    }
    out
}

fn resolve_named_symbol_in_files(
    files: &[String],
    parsed_files: &dyn SummaryLookup<GoParsedFile>,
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
        _ => LookupResult::Ambiguous(matches),
    }
}

#[derive(Debug, Clone)]
enum IncompletePromotedCause {
    ExternalModule,
    UnsupportedConfig(String),
    Ambiguous(Vec<String>),
    Dynamic,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum PromotedLookupResult {
    Unique(GoSymbol),
    Ambiguous(Vec<String>),
    UnavailableBuild(String, Vec<String>),
    Incomplete(IncompletePromotedCause, Vec<String>),
    NotFound,
}

const MAX_EMBED_DEPTH: usize = 16;

/// Resolve a promoted method across embedded struct/interface DAG WITHOUT deduplicating targets
/// before assessing multi-path ambiguity (diamond embedding must remain AmbiguousTarget!),
/// using each embedding declaration file's own import table, per-path cycle detection, D03
/// availability checks, and D06 non-fabrication on bounded/incomplete traversal.
#[allow(clippy::too_many_arguments)]
fn resolve_promoted_method(
    caller_rel: &str,
    caller_dir: &str,
    owner_dir: &str,
    owner_pkg_files: &[String],
    owner_type: &str,
    method_name: &str,
    initial_has_ptr: bool,
    enforce_method_set: bool,
    parsed_files: &dyn SummaryLookup<GoParsedFile>,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
) -> PromotedLookupResult {
    #[derive(Clone)]
    struct Frame {
        depth: usize,
        cur_dir: String,
        cur_files: Vec<String>,
        cur_type: String,
        has_ptr: bool,
        path_sig: String,
        ancestry: Vec<(String, String)>,
    }

    let mut queue: std::collections::VecDeque<Frame> = std::collections::VecDeque::new();
    let mut found_at_depth: Option<usize> = None;
    let mut paths_found: Vec<(String, GoSymbol)> = Vec::new();
    let mut incomplete_at_depth: Option<(usize, IncompletePromotedCause)> = None;
    let mut touched_files: Vec<String> = Vec::new();
    let mut record_incomplete = |depth: usize, cause: IncompletePromotedCause| {
        if incomplete_at_depth
            .as_ref()
            .is_none_or(|(d, _)| depth < *d)
        {
            incomplete_at_depth = Some((depth, cause));
        }
    };

    queue.push_back(Frame {
        depth: 0,
        cur_dir: owner_dir.to_string(),
        cur_files: owner_pkg_files.to_vec(),
        cur_type: owner_type.to_string(),
        has_ptr: initial_has_ptr,
        path_sig: owner_type.to_string(),
        ancestry: vec![(owner_dir.to_string(), owner_type.to_string())],
    });

    while let Some(frame) = queue.pop_front() {
        let depth = frame.depth;
        if let Some(fd) = found_at_depth {
            if depth > fd {
                break;
            }
        }
        let exported_only = frame.cur_dir != caller_dir;
        match resolve_named_symbol_in_files(
            &frame.cur_files,
            parsed_files,
            method_name,
            Some(&frame.cur_type),
            exported_only,
        ) {
            LookupResult::Unique(sym) => {
                if enforce_method_set && sym.receiver_is_pointer && !frame.has_ptr {
                    // Go method-set rule: a non-addressable value cannot call a pointer-receiver method;
                    // a direct method at depth 0 also shadows embedded methods of the same name.
                    if depth == 0 {
                        return PromotedLookupResult::NotFound;
                    }
                    continue;
                }
                if !is_symbol_available_to_caller(caller_rel, &sym) {
                    touched_files.push(sym.key.rel_path.clone());
                    return PromotedLookupResult::UnavailableBuild(
                        format!(
                            "conditional build-constrained method '{}' requires build-tag evaluation",
                            sym.key.to_canonical_string()
                        ),
                        touched_files,
                    );
                }
                if depth > 0 {
                    found_at_depth = Some(depth);
                    paths_found.push((frame.path_sig.clone(), sym));
                } else {
                    return PromotedLookupResult::Unique(sym);
                }
                continue;
            }
            LookupResult::Ambiguous(syms) => {
                let cands: Vec<String> = syms
                    .iter()
                    .map(|s| s.key.to_canonical_string())
                    .collect();
                for s in &syms {
                    touched_files.push(s.key.rel_path.clone());
                }
                if syms.iter().any(|s| s.has_build_constraint) {
                    return PromotedLookupResult::UnavailableBuild(
                        format!(
                            "conditional build-constrained method candidates for '{}.{}': {}",
                            frame.cur_type,
                            method_name,
                            cands.join(", ")
                        ),
                        touched_files,
                    );
                }
                return PromotedLookupResult::Ambiguous(cands);
            }
            LookupResult::NotFound => {}
        }

        if depth >= MAX_EMBED_DEPTH {
            record_incomplete(depth + 1, IncompletePromotedCause::Dynamic);
            continue;
        }

        for f in &frame.cur_files {
            let Some(pf) = parsed_files.get(f) else {
                continue;
            };
            let mut file_aliases_opt: Option<BTreeMap<String, ResolvedImportAlias>> = None;
            for emb in &pf.extraction.embeds {
                if emb.owner_name != frame.cur_type {
                    continue;
                }
                let emb_ptr = emb.embedded_type_expr.trim().starts_with('*');
                let Some(named) = extract_named_type_ref_allow_predeclared(&emb.embedded_type_expr)
                else {
                    continue;
                };
                if let Some((pkg_alias, tname)) = named.split_once('.') {
                    let aliases = file_aliases_opt
                        .get_or_insert_with(|| resolve_file_import_aliases(pf, catalog, ws_model));
                    match aliases.get(pkg_alias) {
                        Some(ResolvedImportAlias::Unique {
                            target_dir, files, ..
                        }) => {
                            if let LookupResult::Unique(emb_sym) = resolve_named_symbol_in_files(
                                files,
                                parsed_files,
                                tname,
                                None,
                                target_dir != caller_dir,
                            ) {
                                if !is_symbol_available_to_caller(caller_rel, &emb_sym) {
                                    touched_files.push(emb_sym.key.rel_path.clone());
                                    record_incomplete(
                                        depth + 1,
                                        IncompletePromotedCause::UnsupportedConfig(format!(
                                            "conditional build-constrained embedded type '{}' requires build-tag evaluation",
                                            emb_sym.key.to_canonical_string()
                                        )),
                                    );
                                    continue;
                                }
                            }
                            let key = (target_dir.clone(), tname.to_string());
                            if frame.ancestry.contains(&key) {
                                continue;
                            }
                            let mut next_ancestry = frame.ancestry.clone();
                            next_ancestry.push(key);
                            queue.push_back(Frame {
                                depth: depth + 1,
                                cur_dir: target_dir.clone(),
                                cur_files: files.clone(),
                                cur_type: tname.to_string(),
                                has_ptr: frame.has_ptr || emb_ptr,
                                path_sig: format!("{}->{}.{}", frame.path_sig, target_dir, tname),
                                ancestry: next_ancestry,
                            });
                        }
                        Some(ResolvedImportAlias::External { .. }) => {
                            record_incomplete(depth + 1, IncompletePromotedCause::ExternalModule);
                        }
                        Some(ResolvedImportAlias::UnsupportedConfig { detail }) => {
                            record_incomplete(
                                depth + 1,
                                IncompletePromotedCause::UnsupportedConfig(detail.clone()),
                            );
                        }
                        Some(ResolvedImportAlias::Ambiguous { candidates }) => {
                            record_incomplete(
                                depth + 1,
                                IncompletePromotedCause::Ambiguous(candidates.clone()),
                            );
                        }
                        None => {
                            record_incomplete(depth + 1, IncompletePromotedCause::Dynamic);
                        }
                    }
                } else {
                    if let LookupResult::Unique(emb_sym) = resolve_named_symbol_in_files(
                        &frame.cur_files,
                        parsed_files,
                        &named,
                        None,
                        false,
                    ) {
                        if !is_symbol_available_to_caller(caller_rel, &emb_sym) {
                            touched_files.push(emb_sym.key.rel_path.clone());
                            record_incomplete(
                                depth + 1,
                                IncompletePromotedCause::UnsupportedConfig(format!(
                                    "conditional build-constrained embedded type '{}' requires build-tag evaluation",
                                    emb_sym.key.to_canonical_string()
                                )),
                            );
                            continue;
                        }
                    }
                    let key = (frame.cur_dir.clone(), named.clone());
                    if frame.ancestry.contains(&key) {
                        continue;
                    }
                    let mut next_ancestry = frame.ancestry.clone();
                    next_ancestry.push(key);
                    queue.push_back(Frame {
                        depth: depth + 1,
                        cur_dir: frame.cur_dir.clone(),
                        cur_files: frame.cur_files.clone(),
                        cur_type: named.clone(),
                        has_ptr: frame.has_ptr || emb_ptr,
                        path_sig: format!("{}->{}", frame.path_sig, named),
                        ancestry: next_ancestry,
                    });
                }
            }
        }
    }

    match paths_found.len() {
        0 => {
            if let Some((_, cause)) = incomplete_at_depth {
                PromotedLookupResult::Incomplete(cause, touched_files)
            } else {
                PromotedLookupResult::NotFound
            }
        }
        1 => {
            if let Some((inc_depth, cause)) = incomplete_at_depth {
                if inc_depth <= found_at_depth.unwrap_or(usize::MAX) {
                    return PromotedLookupResult::Incomplete(cause, touched_files);
                }
            }
            PromotedLookupResult::Unique(paths_found.into_iter().next().unwrap().1)
        }
        _ => PromotedLookupResult::Ambiguous(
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
enum LocalTypeState {
    Resolved {
        files: Vec<String>,
        type_name: String,
        dir: String,
    },
    ExternalModule,
    BlockedConfig(String),
    AmbiguousImport(Vec<String>),
    UnavailableBuild(String, Vec<String>),
    DynamicOrUnknown,
}

#[derive(Debug, Clone)]
struct LocalBinding {
    #[allow(dead_code)]
    kind: LocalBindingKind,
    type_state: LocalTypeState,
}

#[allow(clippy::too_many_arguments)]
fn resolve_type_ref_target(
    caller_rel: &str,
    type_expr: &str,
    same_pkg_files: &[String],
    caller_dir: &str,
    parsed_files: &dyn SummaryLookup<GoParsedFile>,
    catalog: &GoPackageCatalog,
    import_aliases: &BTreeMap<String, ResolvedImportAlias>,
    dot_import_dirs: &[String],
) -> LocalTypeState {
    let Some(named) = extract_named_type_ref_allow_predeclared(type_expr) else {
        return LocalTypeState::DynamicOrUnknown;
    };
    if let Some((alias, tname)) = named.split_once('.') {
        return match import_aliases.get(alias) {
            Some(ResolvedImportAlias::Unique {
                target_dir, files, ..
            }) => {
                match resolve_named_symbol_in_files(files, parsed_files, tname, None, true) {
                    LookupResult::Unique(sym) => {
                        if !is_symbol_available_to_caller(caller_rel, &sym) {
                            return LocalTypeState::UnavailableBuild(
                                format!(
                                    "conditional build-constrained type '{}' requires build-tag evaluation",
                                    sym.key.to_canonical_string()
                                ),
                                vec![sym.key.rel_path.clone()],
                            );
                        }
                    }
                    LookupResult::Ambiguous(syms) => {
                        let mut cands: Vec<String> =
                            syms.iter().map(|s| s.key.to_canonical_string()).collect();
                        cands.sort();
                        cands.dedup();
                        let files_t: Vec<String> =
                            syms.iter().map(|s| s.key.rel_path.clone()).collect();
                        if syms.iter().any(|s| s.has_build_constraint) {
                            return LocalTypeState::UnavailableBuild(
                                format!(
                                    "conditional build-constrained type candidates for '{named}': {}",
                                    cands.join(", ")
                                ),
                                files_t,
                            );
                        }
                        return LocalTypeState::AmbiguousImport(cands);
                    }
                    LookupResult::NotFound => {}
                }
                LocalTypeState::Resolved {
                    files: files.clone(),
                    type_name: tname.to_string(),
                    dir: target_dir.clone(),
                }
            }
            Some(ResolvedImportAlias::External { .. }) => LocalTypeState::ExternalModule,
            Some(ResolvedImportAlias::UnsupportedConfig { detail }) => {
                LocalTypeState::BlockedConfig(detail.clone())
            }
            Some(ResolvedImportAlias::Ambiguous { candidates }) => {
                LocalTypeState::AmbiguousImport(candidates.clone())
            }
            None => LocalTypeState::DynamicOrUnknown,
        };
    }
    if is_go_builtin_type_name(&named) && !import_aliases.contains_key(&named) {
        if let LookupResult::Unique(sym) =
            resolve_named_symbol_in_files(same_pkg_files, parsed_files, &named, None, false)
        {
            if is_go_type_kind(&sym.kind) {
                if !is_symbol_available_to_caller(caller_rel, &sym) {
                    return LocalTypeState::UnavailableBuild(
                        format!(
                            "conditional build-constrained type '{}' requires build-tag evaluation",
                            sym.key.to_canonical_string()
                        ),
                        vec![sym.key.rel_path.clone()],
                    );
                }
                return LocalTypeState::Resolved {
                    files: same_pkg_files.to_vec(),
                    type_name: named,
                    dir: caller_dir.to_string(),
                };
            }
        }
        return LocalTypeState::DynamicOrUnknown;
    }
    match resolve_named_symbol_in_files(same_pkg_files, parsed_files, &named, None, false) {
        LookupResult::Unique(sym) if is_go_type_kind(&sym.kind) => {
            if !is_symbol_available_to_caller(caller_rel, &sym) {
                return LocalTypeState::UnavailableBuild(
                    format!(
                        "conditional build-constrained type '{}' requires build-tag evaluation",
                        sym.key.to_canonical_string()
                    ),
                    vec![sym.key.rel_path.clone()],
                );
            }
            return LocalTypeState::Resolved {
                files: same_pkg_files.to_vec(),
                type_name: named,
                dir: caller_dir.to_string(),
            };
        }
        LookupResult::Ambiguous(syms) => {
            let mut cands: Vec<String> =
                syms.iter().map(|s| s.key.to_canonical_string()).collect();
            cands.sort();
            cands.dedup();
            let files_t: Vec<String> = syms.iter().map(|s| s.key.rel_path.clone()).collect();
            if syms.iter().any(|s| s.has_build_constraint) {
                return LocalTypeState::UnavailableBuild(
                    format!(
                        "conditional build-constrained type candidates for '{named}': {}",
                        cands.join(", ")
                    ),
                    files_t,
                );
            }
            return LocalTypeState::AmbiguousImport(cands);
        }
        _ => {}
    }
    for d in dot_import_dirs {
        let files: Vec<String> = catalog
            .imported_package_files(d)
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        match resolve_named_symbol_in_files(&files, parsed_files, &named, None, true) {
            LookupResult::Unique(sym) if is_go_type_kind(&sym.kind) => {
                if !is_symbol_available_to_caller(caller_rel, &sym) {
                    return LocalTypeState::UnavailableBuild(
                        format!(
                            "conditional build-constrained type '{}' requires build-tag evaluation",
                            sym.key.to_canonical_string()
                        ),
                        vec![sym.key.rel_path.clone()],
                    );
                }
                return LocalTypeState::Resolved {
                    files,
                    type_name: named,
                    dir: d.clone(),
                };
            }
            LookupResult::Ambiguous(syms) => {
                let mut cands: Vec<String> =
                    syms.iter().map(|s| s.key.to_canonical_string()).collect();
                cands.sort();
                cands.dedup();
                let files_t: Vec<String> = syms.iter().map(|s| s.key.rel_path.clone()).collect();
                if syms.iter().any(|s| s.has_build_constraint) {
                    return LocalTypeState::UnavailableBuild(
                        format!(
                            "conditional build-constrained type candidates for '{named}': {}",
                            cands.join(", ")
                        ),
                        files_t,
                    );
                }
                return LocalTypeState::AmbiguousImport(cands);
            }
            _ => {}
        }
    }
    LocalTypeState::DynamicOrUnknown
}

fn resolve_single_go_file(
    pf: &GoParsedFile,
    parsed_files: &dyn SummaryLookup<GoParsedFile>,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
) -> GoResolvedFile {
    let mut waiters = BTreeSet::new();
    let mut resolved = resolve_go_file_with_waiters(pf, parsed_files, catalog, ws_model, &mut waiters)
        .expect("unmetered Go resolution")
        .into_unmetered();
    resolved.unresolved_waiters = waiters;
    resolved
}

trait GoWaiterSink {
    fn record(&mut self, key_parts: &[&str]) -> Result<(), ResourceBudgetError>;

    const GROUPED: bool = false;

    fn row_governor(&self) -> Option<&ResourceGovernor> {
        None
    }
}

impl GoWaiterSink for BTreeSet<String> {
    fn record(&mut self, key_parts: &[&str]) -> Result<(), ResourceBudgetError> {
        self.insert(key_parts.concat());
        Ok(())
    }
}

type CompactGoResolution = GoResolvedFile<ResolverVec<PartitionEdge>, ResolverVec<UnresolvedReference>, DependencyKeySet>;

impl CompactGoResolution {
    fn into_unmetered(self) -> GoResolvedFile {
        GoResolvedFile {
            summary: self.summary,
            nodes: self.nodes,
            edges: self.edges.into_unmetered_rows(),
            unresolved: self.unresolved.into_unmetered_rows(),
            forward_file_deps: self.forward_file_deps.into_unmetered_keys(),
            unresolved_waiters: self.unresolved_waiters,
            probed_targets: self.probed_targets,
        }
    }
}

struct BudgetedWaiterSink<'a> {
    governor: &'a ResourceGovernor,
    prefix: &'static str,
    keys: BudgetedVec<BudgetedVec<u8>>,
}

impl<'a> BudgetedWaiterSink<'a> {
    fn new(governor: &'a ResourceGovernor, prefix: &'static str) -> Result<Self, ResourceBudgetError> {
        let keys = governor.budgeted_vec(
            CapacityClass::TransientWorking, "go-resolution", "waiter-key-rows",
        )?;
        Ok(Self { governor, prefix, keys })
    }
}

impl GoWaiterSink for BudgetedWaiterSink<'_> {
    fn record(&mut self, key_parts: &[&str]) -> Result<(), ResourceBudgetError> {
        let byte_count = key_parts.iter().try_fold(self.prefix.len(), |count, part| {
            count.checked_add(part.len()).ok_or(ResourceBudgetError::CapacityArithmeticOverflow {
                phase: "go-resolution", resource: "waiter-key-bytes",
            })
        })?;
        let mut key = self.governor.budgeted_vec_with_capacity(
            byte_count, CapacityClass::TransientWorking, "go-resolution", "waiter-key-bytes",
        )?;
        key.try_extend_from_slice(self.prefix.as_bytes())?;
        for part in key_parts {
            key.try_extend_from_slice(part.as_bytes())?;
        }
        self.keys.try_push(key)
    }
}

fn go_node_fields<'a>(
    parsed: &'a GoParsedFile,
    key: &'a str,
    symbol: Option<&'a crate::go_lang::GoSymbol>,
    fingerprint: Option<&'a str>,
) -> crate::compact_ir::CompactNodeFields<'a> {
    use crate::compact_ir::CompactNodeFields;
    let ext = &parsed.extraction;
    if let Some(symbol) = symbol {
        CompactNodeFields {
            canonical_key: key,
            module_name: &ext.module_name,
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
            resolution_fp: &parsed.file_resolution_fp,
            docstring: symbol.docstring.as_deref(),
        }
    } else {
        let (start_line, end_line) = ext.package_line_span.unwrap_or((1, 1));
        CompactNodeFields {
            canonical_key: key,
            module_name: &ext.module_name,
            container: None,
            name: "<module>",
            qualified_name: "<module>",
            kind: "module",
            start_line,
            end_line,
            identity_kind: NodeIdentityKind::Module,
            identity_stability: IrIdentityStability::DurableCanonical,
            has_parse_error: ext.parse_status != GoParseStatus::Ok,
            ast_v2_fp: None,
            resolution_fp: &parsed.file_resolution_fp,
            docstring: None,
        }
    }
}

fn go_declaration_nodes(parsed: &GoParsedFile) -> impl Iterator<Item = IrNodeDto> + '_ {
    let path = &parsed.extraction.rel_path;
    std::iter::once(None)
        .chain(parsed.extraction.symbols.iter().map(Some))
        .map(move |symbol| {
            let key = symbol.map(|symbol| symbol.key.to_canonical_string())
                .unwrap_or_else(|| format!("{path}::<module>#module"));
            let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| value.as_storage_string());
            IrNodeDto::from_compact_fields(path, go_node_fields(parsed, &key, symbol, fingerprint.as_deref()))
        })
}

/// Hash the exact sorted set seen by the legacy resolver without storing a
/// second copy of the implicit dependencies in the compact partition.
fn go_resolution_fingerprint(
    file_fingerprint: &str, explicit: &impl DependencyKeyRows, peers: &[String], rel: &str,
) -> String {
    use std::cmp::Ordering;
    let mut hash = blake3::Hasher::new();
    hash.update(file_fingerprint.as_bytes());
    let mut explicit = explicit.keys().peekable();
    for peer in peers.iter().filter(|peer| *peer != rel) {
        while let Some(path) = explicit.peek() {
            match path.as_str().cmp(peer.as_str()) {
                Ordering::Less => {
                    hash.update(path.as_bytes());
                    explicit.next();
                }
                Ordering::Equal => {
                    explicit.next();
                    break;
                }
                Ordering::Greater => break,
            }
        }
        hash.update(peer.as_bytes());
    }
    for path in explicit {
        hash.update(path.as_bytes());
    }
    hex::encode(&hash.finalize().as_bytes()[..16])
}

fn resolve_go_file_with_waiters<S: GoWaiterSink>(
    pf: &GoParsedFile,
    parsed_files: &dyn SummaryLookup<GoParsedFile>,
    catalog: &GoPackageCatalog,
    ws_model: &GoWorkspaceModel,
    unresolved_waiters: &mut S,
) -> Result<CompactGoResolution, ResourceBudgetError> {
    let ext = &pf.extraction;
    let rel = &ext.rel_path;
    let caller_dir = go_dir_of(rel);
    let same_pkg_files = catalog.visible_same_package_files(pf);

    let mut nodes = if S::GROUPED { Vec::new() } else { go_declaration_nodes(pf).collect::<Vec<_>>() };
    let mut governor = unresolved_waiters.row_governor().cloned();
    let mut edges = ResolverVec::new(governor.as_mut(), "resolver-edges")?;
    let mut unresolved = ResolverVec::new(governor.as_mut(), "resolver-unresolved")?;
    let mut forward_file_deps = DependencyKeySet::new(governor.as_mut(), "resolver-dependency-files")?;
    let mut probed_targets: Vec<ProbedTarget> = Vec::new();
    let mut approx = ext.parse_status != GoParseStatus::Ok;

    let mod_key = format!("{rel}::<module>#module");

    // Add same-package sibling dependencies so unexported/exported edits propagate via P1-IR-01
    if !S::GROUPED {
        for sib in &same_pkg_files {
            if sib != rel {
                forward_file_deps.record(&[&sib])?;
            }
        }
    }

    // 3. Resolve imports using unified per-alias state and actual package-provider resolution
    let mut import_aliases: BTreeMap<String, ResolvedImportAlias> = BTreeMap::new();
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
        let mut insert_alias = |alias_key: String, val: ResolvedImportAlias| {
            if imp.is_blank || imp.is_dot {
                return;
            }
            match import_aliases.get_mut(&alias_key) {
                None => {
                    import_aliases.insert(alias_key, val);
                }
                Some(existing) => {
                    let mut cands = Vec::new();
                    match existing {
                        ResolvedImportAlias::Unique { imp_path, .. }
                        | ResolvedImportAlias::External { imp_path } => {
                            cands.push(imp_path.clone())
                        }
                        ResolvedImportAlias::Ambiguous { candidates } => {
                            cands.extend(candidates.iter().cloned())
                        }
                        ResolvedImportAlias::UnsupportedConfig { detail } => {
                            cands.push(detail.clone())
                        }
                    }
                    match &val {
                        ResolvedImportAlias::Unique { imp_path, .. }
                        | ResolvedImportAlias::External { imp_path } => {
                            cands.push(imp_path.clone())
                        }
                        ResolvedImportAlias::Ambiguous { candidates } => {
                            cands.extend(candidates.iter().cloned())
                        }
                        ResolvedImportAlias::UnsupportedConfig { detail } => {
                            cands.push(detail.clone())
                        }
                    }
                    cands.sort();
                    cands.dedup();
                    *existing = ResolvedImportAlias::Ambiguous { candidates: cands };
                }
            }
        };

        match ws_model.resolve_import_package(&caller_dir, &imp.path, catalog) {
            ImportPackageResolution::UnsupportedConfig {
                detail,
                rejected_provider_dirs,
                potential_dirs,
            } => {
                approx = true;
                for pd in &potential_dirs {
                    unresolved_waiters.record(&["go:pkg_dir:", &pd])?;
                }
                for rpd in &rejected_provider_dirs {
                    unresolved_waiters.record(&["go:pkg_dir:", &rpd])?;
                    let pkg_files = catalog.imported_package_files(rpd);
                    let mut seen_pkg_rep: BTreeSet<&str> = BTreeSet::new();
                    for (pkg, tf) in &pkg_files {
                        if tf != rel {
                            forward_file_deps.record(&[&tf])?;
                        }
                        if seen_pkg_rep.insert(pkg.as_str()) {
                            probed_targets.push(ProbedTarget {
                                specifier: imp.path.clone(),
                                probed_rel_path: tf.clone(),
                                outcome: ProbeOutcome::Rejected,
                            });
                        }
                    }
                }
                unresolved_waiters.record(&["go:pkg:", &imp.path])?;
                insert_alias(
                    default_alias,
                    ResolvedImportAlias::UnsupportedConfig {
                        detail: detail.clone(),
                    },
                );
                unresolved.try_push(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: None,
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.path.clone(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig { detail },
                })?;
            }
            ImportPackageResolution::AmbiguousProviders {
                candidates,
                all_potential_dirs,
            } => {
                approx = true;
                for pd in &all_potential_dirs {
                    unresolved_waiters.record(&["go:pkg_dir:", &pd])?;
                    for (_, tf) in catalog.imported_package_files(pd) {
                        if tf != *rel {
                            forward_file_deps.record(&[&tf])?;
                        }
                    }
                }
                unresolved_waiters.record(&["go:pkg:", &imp.path])?;
                insert_alias(
                    default_alias,
                    ResolvedImportAlias::Ambiguous {
                        candidates: candidates.clone(),
                    },
                );
                unresolved.try_push(UnresolvedReference {
                    file: rel.clone(),
                    enclosing_symbol: None,
                    line: imp.line,
                    kind: UnresolvedRefKind::Import,
                    raw_target: imp.path.clone(),
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                })?;
            }
            ImportPackageResolution::ExternalOrMissing { potential_dirs } => {
                unresolved_waiters.record(&["go:pkg:", &imp.path])?;
                for pd in &potential_dirs {
                    unresolved_waiters.record(&["go:pkg_dir:", &pd])?;
                }
                insert_alias(
                    default_alias,
                    ResolvedImportAlias::External {
                        imp_path: imp.path.clone(),
                    },
                );
                if imp.is_dot {
                    unresolved.try_push(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: None,
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: imp.path.clone(),
                        reason: UnresolvedRefReason::WildcardSourceUnavailable,
                    })?;
                } else {
                    unresolved.try_push(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: None,
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: imp.path.clone(),
                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                    })?;
                }
                probed_targets.push(ProbedTarget {
                    specifier: imp.path.clone(),
                    probed_rel_path: imp.path.clone(),
                    outcome: ProbeOutcome::Negative,
                });
            }
            ImportPackageResolution::Unique {
                dir: target_dir,
                competing_potential_dirs,
            } => {
                for pd in &competing_potential_dirs {
                    unresolved_waiters.record(&["go:pkg_dir:", &pd])?;
                }
                let pkg_files = catalog.imported_package_files(&target_dir);
                let distinct_pkgs: BTreeSet<&str> =
                    pkg_files.iter().map(|(p, _)| p.as_str()).collect();
                if distinct_pkgs.len() > 1 {
                    approx = true;
                    let cands: Vec<String> = distinct_pkgs
                        .iter()
                        .map(|p| format!("{target_dir} (package {p})"))
                        .collect();
                    for (_, tf) in &pkg_files {
                        if tf != rel {
                            forward_file_deps.record(&[&tf])?;
                        }
                    }
                    insert_alias(
                        default_alias,
                        ResolvedImportAlias::Ambiguous {
                            candidates: cands.clone(),
                        },
                    );
                    unresolved.try_push(UnresolvedReference {
                        file: rel.clone(),
                        enclosing_symbol: None,
                        line: imp.line,
                        kind: UnresolvedRefKind::Import,
                        raw_target: imp.path.clone(),
                        reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                    })?;
                    continue;
                }
                let pkg_name = if let Some(ref al) = imp.alias {
                    al.clone()
                } else {
                    (*distinct_pkgs.iter().next().unwrap()).to_string()
                };
                let files: Vec<String> = pkg_files.iter().map(|(_, f)| f.clone()).collect();
                if imp.is_dot {
                    dot_import_dirs.push(target_dir.clone());
                } else if !imp.is_blank {
                    insert_alias(
                        pkg_name,
                        ResolvedImportAlias::Unique {
                            imp_path: imp.path.clone(),
                            target_dir: target_dir.clone(),
                            files: files.clone(),
                        },
                    );
                }

                for (_, tf) in &pkg_files {
                    if tf != rel {
                        forward_file_deps.record(&[&tf])?;
                    }
                }
                if let Some((_, rep_tf)) = pkg_files.first() {
                    edges.try_push(PartitionEdge::new(
                        mod_key.clone(),
                        format!("{rep_tf}::<module>#module"),
                        RelationKind::ImportsFrom,
                        EdgeProvenanceKind::ExplicitImportModule,
                        rel.clone(),
                        imp.line,
                        vec![format!("go_import:{}", imp.path)],
                    ))?;
                    probed_targets.push(ProbedTarget {
                        specifier: imp.path.clone(),
                        probed_rel_path: rep_tf.clone(),
                        outcome: ProbeOutcome::Positive,
                    });
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_ambiguous_symbols_unresolved(
        caller_rel: &str,
        enclosing: Option<&str>,
        line: u32,
        kind: UnresolvedRefKind,
        raw_target: String,
        syms: &[GoSymbol],
        approx: &mut bool,
        forward_file_deps: &mut DependencyKeySet,
        unresolved: &mut ResolverVec<UnresolvedReference>,
    ) -> Result<(), ResourceBudgetError> {
        *approx = true;
        let mut cands: Vec<String> = Vec::with_capacity(syms.len());
        for s in syms {
            if s.key.rel_path != caller_rel {
                forward_file_deps.record(&[&s.key.rel_path])?;
            }
            cands.push(s.key.to_canonical_string());
        }
        cands.sort();
        cands.dedup();
        let reason = if syms.iter().any(|s| s.has_build_constraint) {
            UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!(
                    "conditional build-constrained candidates for '{}': {}",
                    raw_target,
                    cands.join(", ")
                ),
            }
        } else {
            UnresolvedRefReason::AmbiguousTarget { candidates: cands }
        };
        unresolved.try_push(UnresolvedReference {
            file: caller_rel.to_string(),
            enclosing_symbol: enclosing.map(str::to_string),
            line,
            kind,
            raw_target,
            reason,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn check_symbol_availability_or_withhold(
        caller_rel: &str,
        enclosing: Option<&str>,
        line: u32,
        kind: UnresolvedRefKind,
        raw_target: &str,
        tgt: &GoSymbol,
        approx: &mut bool,
        forward_file_deps: &mut DependencyKeySet,
        unresolved: &mut ResolverVec<UnresolvedReference>,
    ) -> Result<bool, ResourceBudgetError> {
        if tgt.key.rel_path != caller_rel {
            forward_file_deps.record(&[&tgt.key.rel_path])?;
        }
        if is_symbol_available_to_caller(caller_rel, tgt) {
            return Ok(true);
        }
        *approx = true;
        unresolved.try_push(UnresolvedReference {
            file: caller_rel.to_string(),
            enclosing_symbol: enclosing.map(str::to_string),
            line,
            kind,
            raw_target: raw_target.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: format!(
                    "conditional build-constrained target '{}' requires build-tag evaluation",
                    tgt.key.to_canonical_string()
                ),
            },
        })?;
        Ok(false)
    }

    struct ResolveTypeCtx<'a> {
        rel: &'a str,
        import_aliases: &'a BTreeMap<String, ResolvedImportAlias>,
        dot_import_dirs: &'a [String],
        same_pkg_files: &'a [String],
        catalog: &'a GoPackageCatalog,
        parsed_files: &'a dyn SummaryLookup<GoParsedFile>,
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_type_sym_ctx<S: GoWaiterSink>(
        ctx: &ResolveTypeCtx<'_>,
        type_expr: &str,
        enclosing: Option<&str>,
        line: u32,
        kind: UnresolvedRefKind,
        type_params: &BTreeSet<String>,
        local_type_shadows: &BTreeSet<String>,
        local_value_shadows: &BTreeSet<String>,
        approx: &mut bool,
        forward_file_deps: &mut DependencyKeySet,
        unresolved: &mut ResolverVec<UnresolvedReference>,
        unresolved_waiters: &mut S,
    ) -> Result<Option<GoSymbol>, ResourceBudgetError> {
        let Some(named) = extract_named_type_ref_allow_predeclared(type_expr) else {
            return Ok(None);
        };
        Ok(if let Some((alias, tname)) = named.split_once('.') {
            if local_value_shadows.contains(alias)
                || local_type_shadows.contains(alias)
                || type_params.contains(alias)
            {
                return Ok(None);
            }
            let (imp_path, files) = match ctx.import_aliases.get(alias) {
                Some(ResolvedImportAlias::UnsupportedConfig { detail }) => {
                    *approx = true;
                    unresolved.try_push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: detail.clone(),
                        },
                    })?;
                    return Ok(None);
                }
                Some(ResolvedImportAlias::Ambiguous { candidates }) => {
                    *approx = true;
                    unresolved.try_push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::AmbiguousTarget {
                            candidates: candidates.clone(),
                        },
                    })?;
                    return Ok(None);
                }
                Some(ResolvedImportAlias::External { .. }) | None => {
                    unresolved.try_push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                    })?;
                    return Ok(None);
                }
                Some(ResolvedImportAlias::Unique {
                    imp_path, files, ..
                }) => (imp_path.clone(), files),
            };
            match resolve_named_symbol_in_files(files, ctx.parsed_files, tname, None, true) {
                LookupResult::Unique(s) => {
                    if !is_go_type_kind(&s.kind) {
                        unresolved_waiters.record(&["go:type:", &named])?;
                        unresolved_waiters.record(&["go:sym:", &imp_path, "::", tname])?;
                        unresolved.try_push(UnresolvedReference {
                            file: ctx.rel.to_string(),
                            enclosing_symbol: enclosing.map(str::to_string),
                            line,
                            kind,
                            raw_target: named,
                            reason: UnresolvedRefReason::SymbolNotFoundInModule,
                        })?;
                        return Ok(None);
                    }
                    if check_symbol_availability_or_withhold(
                        ctx.rel,
                        enclosing,
                        line,
                        kind,
                        &named,
                        &s,
                        approx,
                        forward_file_deps,
                        unresolved,
                    )? {
                        Some(s)
                    } else {
                        None
                    }
                }
                LookupResult::Ambiguous(syms) => {
                    emit_ambiguous_symbols_unresolved(
                        ctx.rel,
                        enclosing,
                        line,
                        kind,
                        named,
                        &syms,
                        approx,
                        forward_file_deps,
                        unresolved,
                    )?;
                    None
                }
                LookupResult::NotFound => {
                    unresolved_waiters.record(&["go:type:", &named])?;
                    unresolved_waiters.record(&["go:sym:", &imp_path, "::", tname])?;
                    unresolved.try_push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    })?;
                    None
                }
            }
        } else {
            if type_params.contains(&named)
                || local_type_shadows.contains(&named)
                || local_value_shadows.contains(&named)
            {
                return Ok(None);
            }
            // P01 Constraint 3: File-block import aliases shadow universe predeclared type names.
            if is_go_builtin_type_name(&named) {
                if let Some(alias_state) = ctx.import_aliases.get(&named) {
                    let reason = match alias_state {
                        ResolvedImportAlias::UnsupportedConfig { detail } => {
                            *approx = true;
                            UnresolvedRefReason::UnsupportedBuildConfig {
                                detail: detail.clone(),
                            }
                        }
                        ResolvedImportAlias::Ambiguous { candidates } => {
                            *approx = true;
                            UnresolvedRefReason::AmbiguousTarget {
                                candidates: candidates.clone(),
                            }
                        }
                        ResolvedImportAlias::Unique { .. }
                        | ResolvedImportAlias::External { .. } => UnresolvedRefReason::UnboundName,
                    };
                    unresolved.try_push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason,
                    })?;
                    return Ok(None);
                }
            }
            let r1 = resolve_named_symbol_in_files(
                ctx.same_pkg_files,
                ctx.parsed_files,
                &named,
                None,
                false,
            );
            let res = if matches!(r1, LookupResult::NotFound) && !ctx.dot_import_dirs.is_empty() {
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
                        LookupResult::Unique(s) => dot_syms.push(s),
                        LookupResult::Ambiguous(cs) => dot_syms.extend(cs),
                        LookupResult::NotFound => {}
                    }
                }
                match dot_syms.len() {
                    0 => LookupResult::NotFound,
                    1 => LookupResult::Unique(dot_syms.into_iter().next().unwrap()),
                    _ => LookupResult::Ambiguous(dot_syms),
                }
            } else {
                r1
            };
            match res {
                LookupResult::Unique(s) => {
                    if !is_go_type_kind(&s.kind) {
                        // A same-package non-type declaration shadows any universe predeclared type;
                        // emit NO References edge and NO forward_file_deps!
                        unresolved_waiters.record(&["go:type:", &named])?;
                        unresolved.try_push(UnresolvedReference {
                            file: ctx.rel.to_string(),
                            enclosing_symbol: enclosing.map(str::to_string),
                            line,
                            kind,
                            raw_target: named,
                            reason: UnresolvedRefReason::UnboundName,
                        })?;
                        return Ok(None);
                    }
                    if check_symbol_availability_or_withhold(
                        ctx.rel,
                        enclosing,
                        line,
                        kind,
                        &named,
                        &s,
                        approx,
                        forward_file_deps,
                        unresolved,
                    )? {
                        Some(s)
                    } else {
                        None
                    }
                }
                LookupResult::Ambiguous(syms) => {
                    emit_ambiguous_symbols_unresolved(
                        ctx.rel,
                        enclosing,
                        line,
                        kind,
                        named,
                        &syms,
                        approx,
                        forward_file_deps,
                        unresolved,
                    )?;
                    None
                }
                LookupResult::NotFound => {
                    if is_go_builtin_type_name(&named) {
                        // Unshadowed Go universe predeclared type -> silent no-op.
                        return Ok(None);
                    }
                    unresolved_waiters.record(&["go:type:", &named])?;
                    for d in ctx.dot_import_dirs {
                        unresolved_waiters.record(&["go:dir:", d, "::", &named])?;
                    }
                    unresolved.try_push(UnresolvedReference {
                        file: ctx.rel.to_string(),
                        enclosing_symbol: enclosing.map(str::to_string),
                        line,
                        kind,
                        raw_target: named,
                        reason: UnresolvedRefReason::UnboundName,
                    })?;
                    None
                }
            }
        })
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum InterfaceCategory {
        ProvenInterface,
        NonInterface,
        Unproven,
    }

    fn is_proven_interface_symbol(
        sym: &GoSymbol,
        caller_rel: &str,
        parsed_files: &dyn SummaryLookup<GoParsedFile>,
        catalog: &GoPackageCatalog,
        ws_model: &GoWorkspaceModel,
    ) -> InterfaceCategory {
        let mut cur = sym.clone();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        for _ in 0..8 {
            let key_str = cur.key.to_canonical_string();
            if !visited.insert(key_str) {
                return InterfaceCategory::Unproven;
            }
            if cur.kind == "interface" {
                return InterfaceCategory::ProvenInterface;
            }
            if cur.kind != "type_alias" {
                return InterfaceCategory::NonInterface;
            }
            let Some(ref target_expr) = cur.return_type else {
                return InterfaceCategory::Unproven;
            };
            let Some(named) = extract_named_type_ref_allow_predeclared(target_expr) else {
                return InterfaceCategory::NonInterface;
            };
            let Some(def_pf) = parsed_files.get(&cur.key.rel_path) else {
                return InterfaceCategory::Unproven;
            };
            let next_sym = if let Some((al, tn)) = named.split_once('.') {
                let aliases = resolve_file_import_aliases(def_pf, catalog, ws_model);
                match aliases.get(al) {
                    Some(ResolvedImportAlias::Unique { files, .. }) => {
                        match resolve_named_symbol_in_files(files, parsed_files, tn, None, true) {
                            LookupResult::Unique(s) => s,
                            _ => return InterfaceCategory::Unproven,
                        }
                    }
                    _ => return InterfaceCategory::Unproven,
                }
            } else {
                let same_files = catalog.visible_same_package_files(def_pf);
                match resolve_named_symbol_in_files(&same_files, parsed_files, &named, None, false)
                {
                    LookupResult::Unique(s) => s,
                    _ => return InterfaceCategory::Unproven,
                }
            };
            if !is_symbol_available_to_caller(caller_rel, &next_sym) {
                return InterfaceCategory::Unproven;
            }
            cur = next_sym;
        }
        InterfaceCategory::Unproven
    }

    let empty_tp = BTreeSet::new();
    let empty_lt = BTreeSet::new();
    let empty_lv = BTreeSet::new();
    let type_ctx = ResolveTypeCtx {
        rel,
        import_aliases: &import_aliases,
        dot_import_dirs: &dot_import_dirs,
        same_pkg_files: &same_pkg_files,
        catalog,
        parsed_files,
    };

    // 4. Struct & interface embeds (`Inherits` only when interface category is proven for interface embeds)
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
            &empty_lv,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            unresolved_waiters,
        )? {
            if emb.owner_kind == "interface" {
                match is_proven_interface_symbol(&tgt, rel, parsed_files, catalog, ws_model) {
                    InterfaceCategory::ProvenInterface => {
                        edges.try_push(PartitionEdge::new(
                            owner_key,
                            tgt.key.to_canonical_string(),
                            RelationKind::Inherits,
                            EdgeProvenanceKind::InterfaceExtends,
                            rel.clone(),
                            emb.line,
                            vec![format!("go_embed:{}", emb.embedded_type_expr)],
                        ))?;
                    }
                    InterfaceCategory::NonInterface | InterfaceCategory::Unproven => {
                        edges.try_push(PartitionEdge::new(
                            owner_key,
                            tgt.key.to_canonical_string(),
                            RelationKind::References,
                            EdgeProvenanceKind::TypeAnnotationReference,
                            rel.clone(),
                            emb.line,
                            vec![format!("go_type_set_term:{}", emb.embedded_type_expr)],
                        ))?;
                    }
                }
            } else {
                edges.try_push(PartitionEdge::new(
                    owner_key,
                    tgt.key.to_canonical_string(),
                    RelationKind::Inherits,
                    EdgeProvenanceKind::ExplicitClassBase,
                    rel.clone(),
                    emb.line,
                    vec![format!("go_embed:{}", emb.embedded_type_expr)],
                ))?;
            }
        }
    }

    // 5. Explicit compile-time interface assertions (`var _ I = (*T)(nil)` / `var _ I = new(T)`)
    let is_pkg_new_unshadowed = !import_aliases.contains_key("new")
        && matches!(
            resolve_named_symbol_in_files(&same_pkg_files, parsed_files, "new", None, false),
            LookupResult::NotFound
        );
    for asrt in &ext.interface_assertions {

        if asrt.impl_from_new_builtin && !is_pkg_new_unshadowed {
            continue;
        }
        for rhs_tr in &asrt.impl_type_refs {
            if let Some(tgt) = resolve_type_sym_ctx(
                &type_ctx,
                rhs_tr,
                Some(&mod_key),
                asrt.line,
                UnresolvedRefKind::Reference,
                &empty_tp,
                &empty_lt,
                &empty_lv,
                &mut approx,
                &mut forward_file_deps,
                &mut unresolved,
                unresolved_waiters,
            )? {
                edges.try_push(PartitionEdge::new(
                    mod_key.clone(),
                    tgt.key.to_canonical_string(),
                    RelationKind::References,
                    EdgeProvenanceKind::TypeAnnotationReference,
                    rel.clone(),
                    asrt.line,
                    vec![format!("go_type_ref:{rhs_tr}")],
                ))?;
            }
        }
        let iface_sym = resolve_type_sym_ctx(
            &type_ctx,
            &asrt.iface_expr,
            Some(&mod_key),
            asrt.line,
            UnresolvedRefKind::Inheritance,
            &empty_tp,
            &empty_lt,
            &empty_lv,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            unresolved_waiters,
        )?;
        let impl_sym = resolve_type_sym_ctx(
            &type_ctx,
            &asrt.impl_expr,
            Some(&mod_key),
            asrt.line,
            UnresolvedRefKind::Inheritance,
            &empty_tp,
            &empty_lt,
            &empty_lv,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            unresolved_waiters,
        )?;
        if let (Some(iface), Some(imp)) = (iface_sym, impl_sym) {
            if is_proven_interface_symbol(&iface, rel, parsed_files, catalog, ws_model)
                == InterfaceCategory::ProvenInterface
            {
                edges.try_push(PartitionEdge::new(
                    imp.key.to_canonical_string(),
                    iface.key.to_canonical_string(),
                    RelationKind::Inherits,
                    EdgeProvenanceKind::ImplementsInterface,
                    rel.clone(),
                    asrt.line,
                    vec!["go_explicit_interface_assertion_source_evidence".to_string()],
                ))?;
            }
        }
    }

    // 6. Type references on struct fields, signatures, vars, and blank-identifier decls (`<module>`)
    for tr in &ext.type_refs {

        let src_key = tr.enclosing_symbol.as_deref().unwrap_or(&mod_key);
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
            &empty_lv,
            &mut approx,
            &mut forward_file_deps,
            &mut unresolved,
            unresolved_waiters,
        )? {
            edges.try_push(PartitionEdge::new(
                src_key.to_string(),
                tgt.key.to_canonical_string(),
                RelationKind::References,
                EdgeProvenanceKind::TypeAnnotationReference,
                rel.clone(),
                tr.line,
                vec![format!("go_type_ref:{}", tr.type_expr)],
            ))?;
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
                    type_state: LocalTypeState::Resolved {
                        files: same_pkg_files.clone(),
                        type_name: rb.clone(),
                        dir: caller_dir.clone(),
                    },
                },
            );
        }
        for (pname, ptype) in &fbe.params {
            let rt = resolve_type_ref_target(
                rel,
                ptype,
                &same_pkg_files,
                &caller_dir,
                parsed_files,
                catalog,
                &import_aliases,
                &dot_import_dirs,
            );
            scopes[0].insert(
                pname.clone(),
                LocalBinding {
                    kind: LocalBindingKind::Param,
                    type_state: rt,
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

        let active_value_shadows = |scopes: &[BTreeMap<String, LocalBinding>]| -> BTreeSet<String> {
            let mut out = BTreeSet::new();
            for s in scopes {
                for k in s.keys() {
                    out.insert(k.clone());
                }
            }
            out
        };

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum BranchKind {
            BuiltinArg,
            CallTypeArgs,
        }
        #[derive(Clone, Copy)]
        struct BranchFrame {
            kind: BranchKind,
            use_type: bool,
            in_expr: bool,
            parent_active: bool,
        }
        let mut branch_stack: Vec<BranchFrame> = Vec::new();
        let is_branch_active = |bs: &[BranchFrame]| -> bool {
            bs.last().is_none_or(|f| {
                f.parent_active && ((f.use_type && !f.in_expr) || (!f.use_type && f.in_expr))
            })
        };

        let is_unshadowed_builtin_now =
            |scopes: &[BTreeMap<String, LocalBinding>], name: &str| -> bool {
                if !is_go_builtin(name) {
                    return false;
                }
                if lookup_local(scopes, name).is_some()
                    || fbe_type_params.contains(name)
                    || import_aliases.contains_key(name)
                {
                    return false;
                }
                matches!(
                    resolve_named_symbol_in_files(&same_pkg_files, parsed_files, name, None, false),
                    LookupResult::NotFound
                )
            };

        for ev in &fbe.events {

            match ev {
                GoBodyEvent::BuiltinArgTypeBranchBegin { builtin } => {
                    let parent_active = is_branch_active(&branch_stack);
                    let use_type = if parent_active {
                        is_unshadowed_builtin_now(&scopes, builtin)
                    } else {
                        false
                    };
                    branch_stack.push(BranchFrame {
                        kind: BranchKind::BuiltinArg,
                        use_type,
                        in_expr: false,
                        parent_active,
                    });
                    continue;
                }
                GoBodyEvent::BuiltinArgExprBranchBegin => {
                    match branch_stack.last_mut() {
                        Some(top) if top.kind == BranchKind::BuiltinArg && !top.in_expr => {
                            top.in_expr = true;
                        }
                        _ => {
                            approx = true;
                            break;
                        }
                    }
                    continue;
                }
                GoBodyEvent::BuiltinArgBranchEnd => {
                    match branch_stack.pop() {
                        Some(top) if top.kind == BranchKind::BuiltinArg && top.in_expr => {}
                        _ => {
                            approx = true;
                            break;
                        }
                    }
                    continue;
                }
                GoBodyEvent::CallTypeArgsTypeBranchBegin { callee_expr } => {
                    let parent_active = is_branch_active(&branch_stack);
                    let use_type = if parent_active {
                        let clean_callee =
                            callee_expr.split('[').next().unwrap_or(callee_expr).trim();
                        let parts: Vec<&str> = clean_callee.split('.').collect();
                        if parts.len() == 1 {
                            let fn_name = parts[0];
                            if let Some(lb) = lookup_local(&scopes, fn_name) {
                                matches!(lb.kind, LocalBindingKind::TypeShadow)
                            } else if let LookupResult::Unique(tgt) = resolve_named_symbol_in_files(
                                &same_pkg_files,
                                parsed_files,
                                fn_name,
                                None,
                                false,
                            ) {
                                tgt.kind != "var"
                            } else {
                                true
                            }
                        } else if parts.len() == 2 {
                            let root_ident = parts[0];
                            if lookup_local(&scopes, root_ident).is_some() {
                                false
                            } else if let Some(ResolvedImportAlias::Unique { files, .. }) =
                                import_aliases.get(root_ident)
                            {
                                if let LookupResult::Unique(tgt) = resolve_named_symbol_in_files(
                                    files,
                                    parsed_files,
                                    parts[1],
                                    None,
                                    true,
                                ) {
                                    tgt.kind != "var"
                                } else {
                                    true
                                }
                            } else {
                                true
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    branch_stack.push(BranchFrame {
                        kind: BranchKind::CallTypeArgs,
                        use_type,
                        in_expr: false,
                        parent_active,
                    });
                    continue;
                }
                GoBodyEvent::CallTypeArgsExprBranchBegin => {
                    match branch_stack.last_mut() {
                        Some(top) if top.kind == BranchKind::CallTypeArgs && !top.in_expr => {
                            top.in_expr = true;
                        }
                        _ => {
                            approx = true;
                            break;
                        }
                    }
                    continue;
                }
                GoBodyEvent::CallTypeArgsBranchEnd => {
                    match branch_stack.pop() {
                        Some(top) if top.kind == BranchKind::CallTypeArgs && top.in_expr => {}
                        _ => {
                            approx = true;
                            break;
                        }
                    }
                    continue;
                }
                _ => {
                    if !is_branch_active(&branch_stack) {
                        continue;
                    }
                }
            }
            match ev {
                GoBodyEvent::BuiltinArgTypeBranchBegin { .. }
                | GoBodyEvent::BuiltinArgExprBranchBegin
                | GoBodyEvent::BuiltinArgBranchEnd
                | GoBodyEvent::CallTypeArgsTypeBranchBegin { .. }
                | GoBodyEvent::CallTypeArgsExprBranchBegin
                | GoBodyEvent::CallTypeArgsBranchEnd => {}
                GoBodyEvent::BranchExpansionBoundHit { .. } => {
                    approx = true;
                }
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
                                type_state: LocalTypeState::DynamicOrUnknown,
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
                            rel,
                            et,
                            &same_pkg_files,
                            &caller_dir,
                            parsed_files,
                            catalog,
                            &import_aliases,
                            &dot_import_dirs,
                        )
                    } else if let Some(it) = inferred_type {
                        if let Some(callee) = it.strip_prefix("__call_ret__:") {
                            let clean_c = callee.split('[').next().unwrap_or(callee).trim();
                            if let Some((alias, fname)) = clean_c.split_once('.') {
                                if lookup_local(&scopes, alias).is_none() {
                                    match import_aliases.get(alias) {
                                        Some(ResolvedImportAlias::Unique {
                                            target_dir,
                                            files,
                                            ..
                                        }) => {
                                            match resolve_named_symbol_in_files(
                                                files,
                                                parsed_files,
                                                fname,
                                                None,
                                                true,
                                            ) {
                                                LookupResult::Unique(sym)
                                                    if sym.kind == "function"
                                                        && is_symbol_available_to_caller(rel, &sym) =>
                                                {
                                                    if let Some(rt) = sym.return_type {
                                                        if let Some(def_pf) =
                                                            parsed_files.get(&sym.key.rel_path)
                                                        {
                                                            let def_aliases =
                                                                resolve_file_import_aliases(
                                                                    def_pf, catalog, ws_model,
                                                                );
                                                            resolve_type_ref_target(
                                                                rel,
                                                                &rt,
                                                                files,
                                                                target_dir,
                                                                parsed_files,
                                                                catalog,
                                                                &def_aliases,
                                                                &[],
                                                            )
                                                        } else {
                                                            LocalTypeState::DynamicOrUnknown
                                                        }
                                                    } else {
                                                        LocalTypeState::DynamicOrUnknown
                                                    }
                                                }
                                                _ => LocalTypeState::DynamicOrUnknown,
                                            }
                                        }
                                        // Unknown return type of external function stays DynamicOrUnknown -> DynamicReceiver (D07)
                                        _ => LocalTypeState::DynamicOrUnknown,
                                    }
                                } else {
                                    LocalTypeState::DynamicOrUnknown
                                }
                            } else if !is_unshadowed_builtin_now(&scopes, clean_c)
                                && lookup_local(&scopes, clean_c).is_none()
                            {
                                match resolve_named_symbol_in_files(
                                    &same_pkg_files,
                                    parsed_files,
                                    clean_c,
                                    None,
                                    false,
                                ) {
                                    LookupResult::Unique(sym)
                                        if sym.kind == "function"
                                            && is_symbol_available_to_caller(rel, &sym) =>
                                    {
                                        if let Some(rt) = sym.return_type {
                                            if let Some(def_pf) = parsed_files.get(&sym.key.rel_path)
                                            {
                                                let def_aliases = resolve_file_import_aliases(
                                                    def_pf, catalog, ws_model,
                                                );
                                                resolve_type_ref_target(
                                                    rel,
                                                    &rt,
                                                    &same_pkg_files,
                                                    &caller_dir,
                                                    parsed_files,
                                                    catalog,
                                                    &def_aliases,
                                                    &dot_import_dirs,
                                                )
                                            } else {
                                                LocalTypeState::DynamicOrUnknown
                                            }
                                        } else {
                                            LocalTypeState::DynamicOrUnknown
                                        }
                                    }
                                    _ => LocalTypeState::DynamicOrUnknown,
                                }
                            } else {
                                LocalTypeState::DynamicOrUnknown
                            }
                        } else {
                            resolve_type_ref_target(
                                rel,
                                it,
                                &same_pkg_files,
                                &caller_dir,
                                parsed_files,
                                catalog,
                                &import_aliases,
                                &dot_import_dirs,
                            )
                        }
                    } else {
                        LocalTypeState::DynamicOrUnknown
                    };
                    if let Some(top) = scopes.last_mut() {
                        top.insert(
                            name.clone(),
                            LocalBinding {
                                kind: LocalBindingKind::Var {
                                    is_func_literal: *is_func_literal,
                                },
                                type_state: resolved_t,
                            },
                        );
                    }
                }
                GoBodyEvent::TypeRef { type_expr, line } => {
                    let cur_lt = active_type_shadows(&local_type_shadows);
                    let cur_lv = active_value_shadows(&scopes);
                    if let Some(tgt) = resolve_type_sym_ctx(
                        &type_ctx,
                        type_expr,
                        Some(&fbe.enclosing_key),
                        *line,
                        UnresolvedRefKind::Reference,
                        &fbe_type_params,
                        &cur_lt,
                        &cur_lv,
                        &mut approx,
                        &mut forward_file_deps,
                        &mut unresolved,
                        unresolved_waiters,
                    )? {
                        edges.try_push(PartitionEdge::new(
                            fbe.enclosing_key.clone(),
                            tgt.key.to_canonical_string(),
                            RelationKind::References,
                            EdgeProvenanceKind::TypeAnnotationReference,
                            rel.clone(),
                            *line,
                            vec![format!("go_body_type_ref:{type_expr}")],
                        ))?;
                    }
                }
                GoBodyEvent::ValueRef { ident_expr, line } => {
                    let clean_ident = ident_expr.split('[').next().unwrap_or(ident_expr).trim();
                    let parts: Vec<&str> = clean_ident.split('.').collect();
                    if parts.len() == 1 {
                        let nm = parts[0];
                        if lookup_local(&scopes, nm).is_some()
                            || fbe_type_params.contains(nm)
                            || import_aliases.contains_key(nm)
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
                            let mut syms = Vec::new();
                            for d in &dot_import_dirs {
                                let files: Vec<String> = catalog
                                    .imported_package_files(d)
                                    .into_iter()
                                    .map(|(_, f)| f)
                                    .collect();
                                match resolve_named_symbol_in_files(&files, parsed_files, nm, None, true) {
                                    LookupResult::Unique(s) => syms.push(s),
                                    LookupResult::Ambiguous(cs) => syms.extend(cs),
                                    LookupResult::NotFound => {}
                                }
                            }
                            match syms.len() {
                                0 => LookupResult::NotFound,
                                1 => LookupResult::Unique(syms.into_iter().next().unwrap()),
                                _ => LookupResult::Ambiguous(syms),
                            }
                        } else {
                            r1
                        };
                        match res {
                            LookupResult::Unique(tgt)
                                if matches!(tgt.kind.as_str(), "const" | "var" | "function")
                                    && tgt.identity_stability == IrIdentityStability::DurableCanonical =>
                            {
                                if check_symbol_availability_or_withhold(
                                    rel,
                                    Some(&fbe.enclosing_key),
                                    *line,
                                    UnresolvedRefKind::Reference,
                                    clean_ident,
                                    &tgt,
                                    &mut approx,
                                    &mut forward_file_deps,
                                    &mut unresolved,
                                )? {
                                    let prov = if from_dot {
                                        EdgeProvenanceKind::WildcardImportResolution
                                    } else {
                                        EdgeProvenanceKind::LexicalSymbolReference
                                    };
                                    edges.try_push(PartitionEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::References,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        vec![format!("go_val_ref:{clean_ident}")],
                                    ))?;
                                }
                            }
                            LookupResult::Ambiguous(syms) => {
                                emit_ambiguous_symbols_unresolved(
                                    rel,
                                    Some(&fbe.enclosing_key),
                                    *line,
                                    UnresolvedRefKind::Reference,
                                    clean_ident.to_string(),
                                    &syms,
                                    &mut approx,
                                    &mut forward_file_deps,
                                    &mut unresolved,
                                )?;
                            }
                            _ => {}
                        }
                    } else if parts.len() == 2 {
                        let root_ident = parts[0];
                        let member = parts[1];
                        if lookup_local(&scopes, root_ident).is_some() {
                            continue;
                        }
                        match import_aliases.get(root_ident) {
                            Some(ResolvedImportAlias::UnsupportedConfig { detail }) => {
                                approx = true;
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Reference,
                                    raw_target: clean_ident.to_string(),
                                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                        detail: detail.clone(),
                                    },
                                })?;
                            }
                            Some(ResolvedImportAlias::Ambiguous { candidates }) => {
                                approx = true;
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Reference,
                                    raw_target: clean_ident.to_string(),
                                    reason: UnresolvedRefReason::AmbiguousTarget {
                                        candidates: candidates.clone(),
                                    },
                                })?;
                            }
                            Some(ResolvedImportAlias::External { .. }) => {
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Reference,
                                    raw_target: clean_ident.to_string(),
                                    reason: UnresolvedRefReason::ExternalOrMissingModule,
                                })?;
                            }
                            Some(ResolvedImportAlias::Unique {
                                imp_path, files, ..
                            }) => {
                                match resolve_named_symbol_in_files(
                                    files,
                                    parsed_files,
                                    member,
                                    None,
                                    true,
                                ) {
                                    LookupResult::Unique(tgt)
                                        if matches!(tgt.kind.as_str(), "const" | "var" | "function")
                                            && tgt.identity_stability
                                                == IrIdentityStability::DurableCanonical =>
                                    {
                                        if check_symbol_availability_or_withhold(
                                            rel,
                                            Some(&fbe.enclosing_key),
                                            *line,
                                            UnresolvedRefKind::Reference,
                                            clean_ident,
                                            &tgt,
                                            &mut approx,
                                            &mut forward_file_deps,
                                            &mut unresolved,
                                        )? {
                                            edges.try_push(PartitionEdge::new(
                                                fbe.enclosing_key.clone(),
                                                tgt.key.to_canonical_string(),
                                                RelationKind::References,
                                                EdgeProvenanceKind::ImportedSymbolReference,
                                                rel.clone(),
                                                *line,
                                                vec![format!("go_pkg_val_ref:{clean_ident}")],
                                            ))?;
                                        }
                                    }
                                    LookupResult::Ambiguous(syms) => {
                                        emit_ambiguous_symbols_unresolved(
                                            rel,
                                            Some(&fbe.enclosing_key),
                                            *line,
                                            UnresolvedRefKind::Reference,
                                            clean_ident.to_string(),
                                            &syms,
                                            &mut approx,
                                            &mut forward_file_deps,
                                            &mut unresolved,
                                        )?;
                                    }
                                    LookupResult::NotFound => {
                                        unresolved_waiters.record(&["go:sym:", imp_path, "::", member])?;
                                    }
                                    _ => {}
                                }
                            }
                            None => {}
                        }
                    }
                }
                GoBodyEvent::DirectReturnMethodCall {
                    callee_fn_expr,
                    method_name,
                    raw_target,
                    line,
                } => {
                    let clean_fn = callee_fn_expr
                        .split('[')
                        .next()
                        .unwrap_or(callee_fn_expr)
                        .trim();
                    let fn_parts: Vec<&str> = clean_fn.split('.').collect();
                    let fn_sym_opt: Option<GoSymbol> = if fn_parts.len() == 1 {
                        let fname = fn_parts[0];
                        if lookup_local(&scopes, fname).is_some()
                            || fbe_type_params.contains(fname)
                            || import_aliases.contains_key(fname)
                            || is_unshadowed_builtin_now(&scopes, fname)
                        {
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::DynamicReceiver,
                            })?;
                            continue;
                        }
                        let r1 = resolve_named_symbol_in_files(
                            &same_pkg_files,
                            parsed_files,
                            fname,
                            None,
                            false,
                        );
                        let res = if matches!(r1, LookupResult::NotFound) && !dot_import_dirs.is_empty() {
                            let mut syms = Vec::new();
                            for d in &dot_import_dirs {
                                let files: Vec<String> = catalog
                                    .imported_package_files(d)
                                    .into_iter()
                                    .map(|(_, f)| f)
                                    .collect();
                                match resolve_named_symbol_in_files(&files, parsed_files, fname, None, true) {
                                    LookupResult::Unique(s) => syms.push(s),
                                    LookupResult::Ambiguous(cs) => syms.extend(cs),
                                    LookupResult::NotFound => {}
                                }
                            }
                            match syms.len() {
                                0 => LookupResult::NotFound,
                                1 => LookupResult::Unique(syms.into_iter().next().unwrap()),
                                _ => LookupResult::Ambiguous(syms),
                            }
                        } else {
                            r1
                        };
                        match res {
                            LookupResult::Unique(s)
                                if s.kind == "function"
                                    && s.identity_stability == IrIdentityStability::DurableCanonical =>
                            {
                                if !check_symbol_availability_or_withhold(
                                    rel,
                                    Some(&fbe.enclosing_key),
                                    *line,
                                    UnresolvedRefKind::Call,
                                    raw_target,
                                    &s,
                                    &mut approx,
                                    &mut forward_file_deps,
                                    &mut unresolved,
                                )? {
                                    continue;
                                }
                                Some(s)
                            }
                            LookupResult::Ambiguous(syms) => {
                                emit_ambiguous_symbols_unresolved(
                                    rel,
                                    Some(&fbe.enclosing_key),
                                    *line,
                                    UnresolvedRefKind::Call,
                                    raw_target.clone(),
                                    &syms,
                                    &mut approx,
                                    &mut forward_file_deps,
                                    &mut unresolved,
                                )?;
                                continue;
                            }
                            _ => None,
                        }
                    } else if fn_parts.len() == 2 {
                        let root_ident = fn_parts[0];
                        let fname = fn_parts[1];
                        if lookup_local(&scopes, root_ident).is_some() {
                            // Method-return receiver `s.Make().Load()` is explicitly out of scope -> DynamicReceiver
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::DynamicReceiver,
                            })?;
                            continue;
                        }
                        match import_aliases.get(root_ident) {
                            Some(ResolvedImportAlias::UnsupportedConfig { detail }) => {
                                approx = true;
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: raw_target.clone(),
                                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                        detail: detail.clone(),
                                    },
                                })?;
                                continue;
                            }
                            Some(ResolvedImportAlias::Ambiguous { candidates }) => {
                                approx = true;
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: raw_target.clone(),
                                    reason: UnresolvedRefReason::AmbiguousTarget {
                                        candidates: candidates.clone(),
                                    },
                                })?;
                                continue;
                            }
                            Some(ResolvedImportAlias::External { .. }) | None => {
                                // External function return type is unknown -> DynamicReceiver (D07 & Option 2)
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: raw_target.clone(),
                                    reason: UnresolvedRefReason::DynamicReceiver,
                                })?;
                                continue;
                            }
                            Some(ResolvedImportAlias::Unique { files, .. }) => {
                                match resolve_named_symbol_in_files(
                                    files,
                                    parsed_files,
                                    fname,
                                    None,
                                    true,
                                ) {
                                    LookupResult::Unique(s)
                                        if s.kind == "function"
                                            && s.identity_stability
                                                == IrIdentityStability::DurableCanonical =>
                                    {
                                        if !check_symbol_availability_or_withhold(
                                            rel,
                                            Some(&fbe.enclosing_key),
                                            *line,
                                            UnresolvedRefKind::Call,
                                            raw_target,
                                            &s,
                                            &mut approx,
                                            &mut forward_file_deps,
                                            &mut unresolved,
                                        )? {
                                            continue;
                                        }
                                        Some(s)
                                    }
                                    LookupResult::Ambiguous(syms) => {
                                        emit_ambiguous_symbols_unresolved(
                                            rel,
                                            Some(&fbe.enclosing_key),
                                            *line,
                                            UnresolvedRefKind::Call,
                                            raw_target.clone(),
                                            &syms,
                                            &mut approx,
                                            &mut forward_file_deps,
                                            &mut unresolved,
                                        )?;
                                        continue;
                                    }
                                    _ => None,
                                }
                            }
                        }
                    } else {
                        None
                    };

                    let Some(fn_sym) = fn_sym_opt else {
                        unresolved.try_push(UnresolvedReference {
                            file: rel.clone(),
                            enclosing_symbol: Some(fbe.enclosing_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: raw_target.clone(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        })?;
                        continue;
                    };
                    let Some((ret_base_expr, ret_is_ptr)) = fn_sym
                        .return_type
                        .as_deref()
                        .and_then(parse_single_concrete_return_type)
                    else {
                        unresolved.try_push(UnresolvedReference {
                            file: rel.clone(),
                            enclosing_symbol: Some(fbe.enclosing_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: raw_target.clone(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        })?;
                        continue;
                    };
                    let Some(fn_pf) = parsed_files.get(&fn_sym.key.rel_path) else {
                        unresolved.try_push(UnresolvedReference {
                            file: rel.clone(),
                            enclosing_symbol: Some(fbe.enclosing_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: raw_target.clone(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        })?;
                        continue;
                    };
                    let fn_dir = go_dir_of(&fn_pf.extraction.rel_path);
                    let fn_pkg_files = catalog.visible_same_package_files(fn_pf);
                    let fn_aliases = resolve_file_import_aliases(fn_pf, catalog, ws_model);
                    let fn_dot_dirs: Vec<String> = fn_pf
                        .extraction
                        .imports
                        .iter()
                        .filter(|i| i.is_dot)
                        .filter_map(|i| {
                            if let ImportPackageResolution::Unique { dir, .. } =
                                ws_model.resolve_import_package(&fn_dir, &i.path, catalog)
                            {
                                Some(dir)
                            } else {
                                None
                            }
                        })
                        .collect();

                    let ret_state = resolve_type_ref_target(
                        rel,
                        &ret_base_expr,
                        &fn_pkg_files,
                        &fn_dir,
                        parsed_files,
                        catalog,
                        &fn_aliases,
                        &fn_dot_dirs,
                    );
                    let (t_files, t_name, t_dir) = match ret_state {
                        LocalTypeState::Resolved {
                            files,
                            type_name,
                            dir,
                        } => {
                            for tf in &files {
                                if tf != rel {
                                    forward_file_deps.record(&[&tf])?;
                                }
                            }
                            (files, type_name, dir)
                        }
                        LocalTypeState::ExternalModule => {
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::ExternalOrMissingModule,
                            })?;
                            continue;
                        }
                        LocalTypeState::BlockedConfig(detail) => {
                            approx = true;
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::UnsupportedBuildConfig { detail },
                            })?;
                            continue;
                        }
                        LocalTypeState::UnavailableBuild(detail, files_t) => {
                            for tf in files_t {
                                if tf != *rel {
                                    forward_file_deps.record(&[&tf])?;
                                }
                            }
                            approx = true;
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::UnsupportedBuildConfig { detail },
                            })?;
                            continue;
                        }
                        LocalTypeState::AmbiguousImport(candidates) => {
                            approx = true;
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::AmbiguousTarget { candidates },
                            })?;
                            continue;
                        }
                        LocalTypeState::DynamicOrUnknown => {
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::DynamicReceiver,
                            })?;
                            continue;
                        }
                    };

                    if is_interface_type(&t_files, parsed_files, &t_name) {
                        unresolved.try_push(UnresolvedReference {
                            file: rel.clone(),
                            enclosing_symbol: Some(fbe.enclosing_key.clone()),
                            line: *line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: raw_target.clone(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        })?;
                        continue;
                    }
                    match resolve_promoted_method(
                        rel,
                        &caller_dir,
                        &t_dir,
                        &t_files,
                        &t_name,
                        method_name,
                        ret_is_ptr,
                        true,
                        parsed_files,
                        catalog,
                        ws_model,
                    ) {
                        PromotedLookupResult::Unique(tgt) => {
                            if tgt.key.rel_path != *rel {
                                forward_file_deps.record(&[&tgt.key.rel_path])?;
                            }
                            edges.try_push(PartitionEdge::new(
                                fbe.enclosing_key.clone(),
                                tgt.key.to_canonical_string(),
                                RelationKind::Calls,
                                EdgeProvenanceKind::ReturnTypeMethodDispatch,
                                rel.clone(),
                                *line,
                                vec![format!("go_ret_method_call:{raw_target}")],
                            ))?;
                        }
                        PromotedLookupResult::Ambiguous(cands) => {
                            approx = true;
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::AmbiguousTarget { candidates: cands },
                            })?;
                        }
                        PromotedLookupResult::UnavailableBuild(detail, files_t) => {
                            for tf in files_t {
                                if tf != *rel {
                                    forward_file_deps.record(&[&tf])?;
                                }
                            }
                            approx = true;
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::UnsupportedBuildConfig { detail },
                            })?;
                        }
                        PromotedLookupResult::Incomplete(cause, files_t) => {
                            for tf in files_t {
                                if tf != *rel {
                                    forward_file_deps.record(&[&tf])?;
                                }
                            }
                            let reason = match cause {
                                IncompletePromotedCause::ExternalModule => {
                                    UnresolvedRefReason::ExternalOrMissingModule
                                }
                                IncompletePromotedCause::UnsupportedConfig(detail) => {
                                    approx = true;
                                    UnresolvedRefReason::UnsupportedBuildConfig { detail }
                                }
                                IncompletePromotedCause::Ambiguous(candidates) => {
                                    approx = true;
                                    UnresolvedRefReason::AmbiguousTarget { candidates }
                                }
                                IncompletePromotedCause::Dynamic => {
                                    UnresolvedRefReason::DynamicReceiver
                                }
                            };
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason,
                            })?;
                        }
                        PromotedLookupResult::NotFound => {
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: raw_target.clone(),
                                reason: UnresolvedRefReason::DynamicReceiver,
                            })?;
                        }
                    }
                }
                GoBodyEvent::CallSite { callee_expr, line } => {
                    let clean_callee = callee_expr.split('[').next().unwrap_or(callee_expr).trim();
                    let parts: Vec<&str> = clean_callee.split('.').collect();
                    if parts.len() == 1 {
                        let fn_name = parts[0];
                        if let Some(lb) = lookup_local(&scopes, fn_name) {
                            if !matches!(lb.kind, LocalBindingKind::TypeShadow) {
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::DynamicCallee,
                                })?;
                            }
                            continue;
                        }
                        if fbe_type_params.contains(fn_name) {
                            continue;
                        }
                        if let Some(alias_state) = import_aliases.get(fn_name) {
                            let reason = match alias_state {
                                ResolvedImportAlias::UnsupportedConfig { detail } => {
                                    approx = true;
                                    UnresolvedRefReason::UnsupportedBuildConfig {
                                        detail: detail.clone(),
                                    }
                                }
                                ResolvedImportAlias::Ambiguous { candidates } => {
                                    approx = true;
                                    UnresolvedRefReason::AmbiguousTarget {
                                        candidates: candidates.clone(),
                                    }
                                }
                                ResolvedImportAlias::Unique { .. }
                                | ResolvedImportAlias::External { .. } => {
                                    UnresolvedRefReason::DynamicCallee
                                }
                            };
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: clean_callee.to_string(),
                                reason,
                            })?;
                            continue;
                        }
                        // R01: Check same-package & dot-import declarations BEFORE is_go_builtin(fn_name)!
                        let mut from_dot = false;
                        let r1 = resolve_named_symbol_in_files(
                            &same_pkg_files,
                            parsed_files,
                            fn_name,
                            None,
                            false,
                        );
                        let res = if matches!(r1, LookupResult::NotFound) && !dot_import_dirs.is_empty() {
                            from_dot = true;
                            let mut syms = Vec::new();
                            for d in &dot_import_dirs {
                                let files: Vec<String> = catalog
                                    .imported_package_files(d)
                                    .into_iter()
                                    .map(|(_, f)| f)
                                    .collect();
                                match resolve_named_symbol_in_files(&files, parsed_files, fn_name, None, true) {
                                    LookupResult::Unique(s) => syms.push(s),
                                    LookupResult::Ambiguous(cs) => syms.extend(cs),
                                    LookupResult::NotFound => {}
                                }
                            }
                            match syms.len() {
                                0 => LookupResult::NotFound,
                                1 => LookupResult::Unique(syms.into_iter().next().unwrap()),
                                _ => LookupResult::Ambiguous(syms),
                            }
                        } else {
                            r1
                        };
                        match res {
                            LookupResult::Unique(tgt) => {
                                if matches!(tgt.kind.as_str(), "struct" | "interface" | "type" | "type_alias") {
                                    if check_symbol_availability_or_withhold(
                                        rel,
                                        Some(&fbe.enclosing_key),
                                        *line,
                                        UnresolvedRefKind::Reference,
                                        clean_callee,
                                        &tgt,
                                        &mut approx,
                                        &mut forward_file_deps,
                                        &mut unresolved,
                                    )? {
                                        let prov = if from_dot {
                                            EdgeProvenanceKind::WildcardImportResolution
                                        } else {
                                            EdgeProvenanceKind::TypeAnnotationReference
                                        };
                                        edges.try_push(PartitionEdge::new(
                                            fbe.enclosing_key.clone(),
                                            tgt.key.to_canonical_string(),
                                            RelationKind::References,
                                            prov,
                                            rel.clone(),
                                            *line,
                                            vec![format!("go_type_conv:{clean_callee}")],
                                        ))?;
                                    }
                                } else if tgt.kind == "var" {
                                    if check_symbol_availability_or_withhold(
                                        rel,
                                        Some(&fbe.enclosing_key),
                                        *line,
                                        UnresolvedRefKind::Call,
                                        clean_callee,
                                        &tgt,
                                        &mut approx,
                                        &mut forward_file_deps,
                                        &mut unresolved,
                                    )? {
                                        let prov = if from_dot {
                                            EdgeProvenanceKind::WildcardImportResolution
                                        } else {
                                            EdgeProvenanceKind::LexicalSymbolReference
                                        };
                                        edges.try_push(PartitionEdge::new(
                                            fbe.enclosing_key.clone(),
                                            tgt.key.to_canonical_string(),
                                            RelationKind::References,
                                            prov,
                                            rel.clone(),
                                            *line,
                                            vec![format!("go_var_callee:{clean_callee}")],
                                        ))?;
                                        unresolved.try_push(UnresolvedReference {
                                            file: rel.clone(),
                                            enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                            line: *line,
                                            kind: UnresolvedRefKind::Call,
                                            raw_target: clean_callee.to_string(),
                                            reason: UnresolvedRefReason::DynamicCallee,
                                        })?;
                                    }
                                } else if tgt.identity_stability == IrIdentityStability::SnapshotOrdinalOnly {
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                                            candidates: vec![tgt.key.to_canonical_string()],
                                        },
                                    })?;
                                } else if check_symbol_availability_or_withhold(
                                    rel,
                                    Some(&fbe.enclosing_key),
                                    *line,
                                    UnresolvedRefKind::Call,
                                    clean_callee,
                                    &tgt,
                                    &mut approx,
                                    &mut forward_file_deps,
                                    &mut unresolved,
                                )? {
                                    let prov = if from_dot {
                                        EdgeProvenanceKind::WildcardImportResolution
                                    } else {
                                        EdgeProvenanceKind::LexicalDirectCall
                                    };
                                    edges.try_push(PartitionEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::Calls,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        vec![format!("go_call:{clean_callee}")],
                                    ))?;
                                }
                            }
                            LookupResult::Ambiguous(syms) => {
                                emit_ambiguous_symbols_unresolved(
                                    rel,
                                    Some(&fbe.enclosing_key),
                                    *line,
                                    UnresolvedRefKind::Call,
                                    clean_callee.to_string(),
                                    &syms,
                                    &mut approx,
                                    &mut forward_file_deps,
                                    &mut unresolved,
                                )?;
                            }
                            LookupResult::NotFound => {
                                if is_go_builtin(fn_name) {
                                    continue;
                                }
                                unresolved_waiters.record(&["go:dir:", &caller_dir, "::", fn_name])?;
                                for d in &dot_import_dirs {
                                    unresolved_waiters.record(&["go:dir:", d, "::", fn_name])?;
                                }
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::UnboundName,
                                })?;
                            }
                        }
                    } else {
                        // Qualified selector call: `pkg.Fn`, `local.Method`, `local.field.Method`
                        let root_ident = parts[0];
                        let method_name = parts[parts.len() - 1];
                        if let Some(lb) = lookup_local(&scopes, root_ident) {
                            let mut cur_state = lb.type_state;
                            if parts.len() > 2 {
                                for field in &parts[1..parts.len() - 1] {
                                    let LocalTypeState::Resolved {
                                        files: t_files,
                                        type_name: t_name,
                                        ..
                                    } = &cur_state
                                    else {
                                        break;
                                    };
                                    match find_struct_field_type(
                                        rel,
                                        t_files,
                                        parsed_files,
                                        t_name,
                                        field,
                                    ) {
                                        FieldLookupResult::Unique(f_pf, ft_expr) => {
                                            let f_dir = go_dir_of(&f_pf.extraction.rel_path);
                                            let f_aliases = resolve_file_import_aliases(
                                                f_pf, catalog, ws_model,
                                            );
                                            cur_state = resolve_type_ref_target(
                                                rel,
                                                &ft_expr,
                                                &catalog.visible_same_package_files(f_pf),
                                                &f_dir,
                                                parsed_files,
                                                catalog,
                                                &f_aliases,
                                                &[],
                                            );
                                        }
                                        FieldLookupResult::Ambiguous(cands) => {
                                            cur_state = LocalTypeState::AmbiguousImport(cands);
                                            break;
                                        }
                                        FieldLookupResult::UnavailableBuild(detail, files_t) => {
                                            cur_state =
                                                LocalTypeState::UnavailableBuild(detail, files_t);
                                            break;
                                        }
                                        FieldLookupResult::NotFound => {
                                            cur_state = LocalTypeState::DynamicOrUnknown;
                                            break;
                                        }
                                    }
                                }
                            }

                            let (t_files, t_name, t_dir) = match cur_state {
                                LocalTypeState::Resolved {
                                    files,
                                    type_name,
                                    dir,
                                } => {
                                    for tf in &files {
                                        if tf != rel {
                                            forward_file_deps.record(&[&tf])?;
                                        }
                                    }
                                    (files, type_name, dir)
                                }
                                LocalTypeState::ExternalModule => {
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                                    })?;
                                    continue;
                                }
                                LocalTypeState::BlockedConfig(detail) => {
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail,
                                        },
                                    })?;
                                    continue;
                                }
                                LocalTypeState::UnavailableBuild(detail, files_t) => {
                                    for tf in files_t {
                                        if tf != *rel {
                                            forward_file_deps.record(&[&tf])?;
                                        }
                                    }
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail,
                                        },
                                    })?;
                                    continue;
                                }
                                LocalTypeState::AmbiguousImport(candidates) => {
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::AmbiguousTarget {
                                            candidates,
                                        },
                                    })?;
                                    continue;
                                }
                                LocalTypeState::DynamicOrUnknown => {
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::DynamicReceiver,
                                    })?;
                                    continue;
                                }
                            };

                            if is_interface_type(&t_files, parsed_files, &t_name) {
                                unresolved.try_push(UnresolvedReference {
                                    file: rel.clone(),
                                    enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                    line: *line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: clean_callee.to_string(),
                                    reason: UnresolvedRefReason::DynamicReceiver,
                                })?;
                                continue;
                            }
                            match resolve_promoted_method(
                                rel,
                                &caller_dir,
                                &t_dir,
                                &t_files,
                                &t_name,
                                method_name,
                                true,
                                false,
                                parsed_files,
                                catalog,
                                ws_model,
                            ) {
                                PromotedLookupResult::Unique(tgt) => {
                                    if tgt.key.rel_path != *rel {
                                        forward_file_deps.record(&[&tgt.key.rel_path])?;
                                    }
                                    let prov = if tgt.container.as_deref() != Some(&t_name) {
                                        EdgeProvenanceKind::InheritedMethodDispatch
                                    } else {
                                        EdgeProvenanceKind::TypeAnnotationMethodDispatch
                                    };
                                    edges.try_push(PartitionEdge::new(
                                        fbe.enclosing_key.clone(),
                                        tgt.key.to_canonical_string(),
                                        RelationKind::Calls,
                                        prov,
                                        rel.clone(),
                                        *line,
                                        vec![format!("go_method_call:{clean_callee}")],
                                    ))?;
                                }
                                PromotedLookupResult::Ambiguous(cands) => {
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::AmbiguousTarget {
                                            candidates: cands,
                                        },
                                    })?;
                                }
                                PromotedLookupResult::UnavailableBuild(detail, files_t) => {
                                    for tf in files_t {
                                        if tf != *rel {
                                            forward_file_deps.record(&[&tf])?;
                                        }
                                    }
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail,
                                        },
                                    })?;
                                }
                                PromotedLookupResult::Incomplete(cause, files_t) => {
                                    for tf in files_t {
                                        if tf != *rel {
                                            forward_file_deps.record(&[&tf])?;
                                        }
                                    }
                                    let reason = match cause {
                                        IncompletePromotedCause::ExternalModule => {
                                            UnresolvedRefReason::ExternalOrMissingModule
                                        }
                                        IncompletePromotedCause::UnsupportedConfig(detail) => {
                                            approx = true;
                                            UnresolvedRefReason::UnsupportedBuildConfig { detail }
                                        }
                                        IncompletePromotedCause::Ambiguous(candidates) => {
                                            approx = true;
                                            UnresolvedRefReason::AmbiguousTarget { candidates }
                                        }
                                        IncompletePromotedCause::Dynamic => {
                                            UnresolvedRefReason::DynamicReceiver
                                        }
                                    };
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason,
                                    })?;
                                }
                                PromotedLookupResult::NotFound => {
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::DynamicReceiver,
                                    })?;
                                }
                            }
                        } else if parts.len() == 2 {
                            // `pkg.Fn(...)` or `pkg.Type(x)`
                            match import_aliases.get(root_ident) {
                                Some(ResolvedImportAlias::UnsupportedConfig { detail }) => {
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                                            detail: detail.clone(),
                                        },
                                    })?;
                                }
                                Some(ResolvedImportAlias::Ambiguous { candidates }) => {
                                    approx = true;
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::AmbiguousTarget {
                                            candidates: candidates.clone(),
                                        },
                                    })?;
                                }
                                Some(ResolvedImportAlias::External { .. }) => {
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::ExternalOrMissingModule,
                                    })?;
                                }
                                Some(ResolvedImportAlias::Unique {
                                    imp_path, files, ..
                                }) => {
                                    match resolve_named_symbol_in_files(
                                        files,
                                        parsed_files,
                                        method_name,
                                        None,
                                        true,
                                    ) {
                                        LookupResult::Unique(tgt) => {
                                            if is_go_type_kind(&tgt.kind) {
                                                if check_symbol_availability_or_withhold(
                                                    rel,
                                                    Some(&fbe.enclosing_key),
                                                    *line,
                                                    UnresolvedRefKind::Reference,
                                                    clean_callee,
                                                    &tgt,
                                                    &mut approx,
                                                    &mut forward_file_deps,
                                                    &mut unresolved,
                                                )? {
                                                    edges.try_push(PartitionEdge::new(
                                                        fbe.enclosing_key.clone(),
                                                        tgt.key.to_canonical_string(),
                                                        RelationKind::References,
                                                        EdgeProvenanceKind::TypeAnnotationReference,
                                                        rel.clone(),
                                                        *line,
                                                        vec![format!(
                                                            "go_pkg_type_conv:{clean_callee}"
                                                        )],
                                                    ))?;
                                                }
                                            } else if tgt.kind == "var" {
                                                if check_symbol_availability_or_withhold(
                                                    rel,
                                                    Some(&fbe.enclosing_key),
                                                    *line,
                                                    UnresolvedRefKind::Call,
                                                    clean_callee,
                                                    &tgt,
                                                    &mut approx,
                                                    &mut forward_file_deps,
                                                    &mut unresolved,
                                                )? {
                                                    edges.try_push(PartitionEdge::new(
                                                        fbe.enclosing_key.clone(),
                                                        tgt.key.to_canonical_string(),
                                                        RelationKind::References,
                                                        EdgeProvenanceKind::ImportedSymbolReference,
                                                        rel.clone(),
                                                        *line,
                                                        vec![format!(
                                                            "go_pkg_var_callee:{clean_callee}"
                                                        )],
                                                    ))?;
                                                    unresolved.try_push(UnresolvedReference {
                                                        file: rel.clone(),
                                                        enclosing_symbol: Some(
                                                            fbe.enclosing_key.clone(),
                                                        ),
                                                        line: *line,
                                                        kind: UnresolvedRefKind::Call,
                                                        raw_target: clean_callee.to_string(),
                                                        reason: UnresolvedRefReason::DynamicCallee,
                                                    })?;
                                                }
                                            } else if check_symbol_availability_or_withhold(
                                                rel,
                                                Some(&fbe.enclosing_key),
                                                *line,
                                                UnresolvedRefKind::Call,
                                                clean_callee,
                                                &tgt,
                                                &mut approx,
                                                &mut forward_file_deps,
                                                &mut unresolved,
                                            )? {
                                                edges.try_push(PartitionEdge::new(
                                                    fbe.enclosing_key.clone(),
                                                    tgt.key.to_canonical_string(),
                                                    RelationKind::Calls,
                                                    EdgeProvenanceKind::ModuleQualifiedCall,
                                                    rel.clone(),
                                                    *line,
                                                    vec![format!("go_pkg_call:{clean_callee}")],
                                                ))?;
                                            }
                                        }
                                        LookupResult::Ambiguous(syms) => {
                                            emit_ambiguous_symbols_unresolved(
                                                rel,
                                                Some(&fbe.enclosing_key),
                                                *line,
                                                UnresolvedRefKind::Call,
                                                clean_callee.to_string(),
                                                &syms,
                                                &mut approx,
                                                &mut forward_file_deps,
                                                &mut unresolved,
                                            )?;
                                        }
                                        LookupResult::NotFound => {
                                            unresolved_waiters.record(&["go:sym:", imp_path, "::", method_name])?;
                                            unresolved.try_push(UnresolvedReference {
                                                file: rel.clone(),
                                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                                line: *line,
                                                kind: UnresolvedRefKind::Call,
                                                raw_target: clean_callee.to_string(),
                                                reason: UnresolvedRefReason::SymbolNotFoundInModule,
                                            })?;
                                        }
                                    }
                                }
                                None => {
                                    unresolved.try_push(UnresolvedReference {
                                        file: rel.clone(),
                                        enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                        line: *line,
                                        kind: UnresolvedRefKind::Call,
                                        raw_target: clean_callee.to_string(),
                                        reason: UnresolvedRefReason::DynamicReceiver,
                                    })?;
                                }
                            }
                        } else {
                            unresolved.try_push(UnresolvedReference {
                                file: rel.clone(),
                                enclosing_symbol: Some(fbe.enclosing_key.clone()),
                                line: *line,
                                kind: UnresolvedRefKind::Call,
                                raw_target: clean_callee.to_string(),
                                reason: UnresolvedRefReason::DynamicReceiver,
                            })?;
                        }
                    }
                }
            }
        }
        if !branch_stack.is_empty() {
            approx = true;
        }
    }

    nodes.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
    edges.sort_and_dedup();
    let mut seen_ref_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    edges.retain(|e| {
        if e.fields().relation == RelationKind::References {
            seen_ref_pairs.insert((e.src.clone(), e.dst.clone()))
        } else {
            true
        }
    });

    unresolved.sort_and_dedup();
    probed_targets.sort();
    probed_targets.dedup();

    if !unresolved.is_empty() || ws_model.effective_config_limitation(&caller_dir).is_some() {
        approx = true;
    }
    let completeness = if approx {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };

    let peers = if S::GROUPED { same_pkg_files.as_slice() } else { &[] };
    let resolution_fp = go_resolution_fingerprint(&pf.file_resolution_fp, &forward_file_deps, peers, rel);
    if S::GROUPED {
        forward_file_deps.retain(|path| path == rel || peers.binary_search(path).is_err());
    }

    let mut cap = ext.capability.clone();
    cap.unresolved_references = unresolved.len() as u32;

    Ok(GoResolvedFile {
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
        unresolved_waiters: BTreeSet::new(),
        probed_targets,
    })
}

fn parse_single_concrete_return_type(raw: &str) -> Option<(String, bool)> {
    let mut s = raw.trim();
    if s.is_empty() || s.contains(',') {
        return None;
    }
    if s.starts_with('(') && s.ends_with(')') {
        s = s[1..s.len() - 1].trim();
        if s.is_empty() || s.contains(',') {
            return None;
        }
        // Handle single named result `(s *Store)` or `(res Store)`
        if let Some((first, rest)) = s.split_once(char::is_whitespace) {
            if !first.starts_with('*')
                && !first.contains('[')
                && !first.contains('.')
                && !matches!(first, "func" | "map" | "chan" | "struct" | "interface")
            {
                let rest_t = rest.trim();
                if !rest_t.is_empty() {
                    s = rest_t;
                }
            }
        }
    }
    let is_ptr = if let Some(rest) = s.strip_prefix('*') {
        s = rest.trim();
        true
    } else {
        false
    };
    if s.starts_with('*')
        || s.starts_with("[]")
        || s.starts_with('[')
        || s.starts_with("map[")
        || s.starts_with("chan ")
        || s.starts_with("<-")
        || s.starts_with("func(")
        || s.starts_with("struct{")
        || s.starts_with("struct ")
        || s.starts_with("interface{")
        || s.starts_with("interface ")
    {
        return None;
    }
    let base = extract_named_type_ref_allow_predeclared(s)?;
    if is_go_builtin_type_name(&base) {
        return None;
    }
    Some((s.to_string(), is_ptr))
}

enum FieldLookupResult<'a> {
    Unique(&'a GoParsedFile, String),
    Ambiguous(Vec<String>),
    UnavailableBuild(String, Vec<String>),
    NotFound,
}

fn find_struct_field_type<'a>(
    caller_rel: &str,
    files: &[String],
    parsed_files: &'a dyn SummaryLookup<GoParsedFile>,
    struct_name: &str,
    field_name: &str,
) -> FieldLookupResult<'a> {
    let mut matches: Vec<(&'a GoParsedFile, String)> = Vec::new();
    for f in files {
        let Some(pf) = parsed_files.get(f) else {
            continue;
        };
        for sf in &pf.extraction.struct_fields {
            if sf.struct_name == struct_name && sf.field_name == field_name {
                matches.push((pf, sf.type_expr.clone()));
            }
        }
        for emb in &pf.extraction.embeds {
            if emb.owner_name == struct_name && emb.owner_kind == "struct" {
                if let Some(named) = extract_named_type_ref_allow_predeclared(&emb.embedded_type_expr) {
                    let base = named.rsplit('.').next().unwrap_or(&named);
                    if base == field_name {
                        matches.push((pf, emb.embedded_type_expr.clone()));
                    }
                }
            }
        }
    }
    match matches.len() {
        0 => FieldLookupResult::NotFound,
        1 => {
            let (pf, te) = matches.into_iter().next().unwrap();
            if pf.extraction.build_meta.has_build_constraint
                && pf.extraction.rel_path != caller_rel
            {
                return FieldLookupResult::UnavailableBuild(
                    format!(
                        "conditional build-constrained field '{struct_name}.{field_name}' in '{}' requires build-tag evaluation",
                        pf.extraction.rel_path
                    ),
                    vec![pf.extraction.rel_path.clone()],
                );
            }
            FieldLookupResult::Unique(pf, te)
        }
        _ => {
            let mut cands: Vec<String> = matches
                .iter()
                .map(|(pf, _)| format!("{}::{struct_name}.{field_name}", pf.extraction.rel_path))
                .collect();
            cands.sort();
            cands.dedup();
            if matches
                .iter()
                .any(|(pf, _)| pf.extraction.build_meta.has_build_constraint)
            {
                let files_t: Vec<String> = matches
                    .iter()
                    .map(|(pf, _)| pf.extraction.rel_path.clone())
                    .collect();
                FieldLookupResult::UnavailableBuild(
                    format!(
                        "conditional build-constrained field candidates for '{struct_name}.{field_name}': {}",
                        cands.join(", ")
                    ),
                    files_t,
                )
            } else {
                FieldLookupResult::Ambiguous(cands)
            }
        }
    }
}

fn is_interface_type(
    files: &[String],
    parsed_files: &dyn SummaryLookup<GoParsedFile>,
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

#[cfg(any(test, feature = "compact-test-support"))]
fn assemble_go_graph_ir(
    files: &BTreeMap<String, GoFileCacheEntry>,
) -> Result<GraphIr, IrInvariantError> {
    let mut ir = GraphIr::default();
    let mut forward_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (rel, entry) in files {
        let r = &entry.resolved;
        ir.files.insert(rel.clone(), r.summary.clone());
        ir.go_file_ownership_meta.insert(
            rel.clone(),
            crate::ir::GoFileOwnershipMeta {
                declared_package: entry.parsed.extraction.package_name.clone(),
                is_test_file: entry.parsed.extraction.build_meta.is_test_file,
                has_build_constraint: entry.parsed.extraction.build_meta.has_build_constraint,
            },
        );
        for n in &r.nodes {
            ir.nodes.insert(n.canonical_key.clone(), std::sync::Arc::new(n.clone().into()));
        }
        ir.edges.extend(r.edges.iter().map(PartitionEdge::to_legacy_edge).map(std::sync::Arc::new));
        ir.unresolved_references.extend(r.unresolved.iter().cloned().map(std::sync::Arc::new));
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
#[cfg(any(test, feature = "compact-test-support"))]
pub struct GoGraphBuilder {
    files: BTreeMap<String, GoFileCacheEntry>,
    manifests: BTreeMap<String, Vec<u8>>,
    ws_model: GoWorkspaceModel,
    graph: GraphIr,
}

fn go_provider_waiter_triggers(
    waiter_triggers: &mut BTreeSet<String>, model: &GoWorkspaceModel, d: &str, pf: &GoParsedFile,
) {
    waiter_triggers.insert(format!("go:pkg_dir:{d}"));
    for s in &pf.extraction.symbols {
        waiter_triggers.insert(format!("go:dir:{d}::{}", s.name));
        waiter_triggers.insert(format!("go:type:{}", s.name));
    }
    let mut imp_paths = BTreeSet::new();
    if let Some(m) = model.nearest_mod_for_dir(d) {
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
    for alias_imp in model.import_aliases_for_dir(d) {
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
}

#[cfg(any(test, feature = "compact-test-support"))]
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
        Self::build_with_resolver(sources, manifests, |pf, parsed, catalog, model| {
            Ok(resolve_single_go_file(pf, parsed, catalog, model))
        })
    }

    fn build_with_resolver<E: From<IrInvariantError>>(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        mut resolve: impl FnMut(
            &GoParsedFile,
            &BTreeMap<String, GoParsedFile>,
            &GoPackageCatalog,
            &GoWorkspaceModel,
        ) -> Result<GoResolvedFile, E>,
    ) -> Result<Self, E> {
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
            let resolved = resolve(pf, &parsed_files, &catalog, &ws_model)?;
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
                    go_provider_waiter_triggers(&mut waiter_triggers, &next_ws_model, &d, &new_pf);
                }
                let old_approx = old_entry.resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate;
                let new_approx_syntactic = new_pf.extraction.parse_status != GoParseStatus::Ok
                    || new_pf.extraction.imports.iter().any(|i| i.is_dot)
                    || next_ws_model
                        .effective_config_limitation(&go_dir_of(&np))
                        .is_some();
                if old_approx || new_approx_syntactic {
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
                go_provider_waiter_triggers(&mut waiter_triggers, &next_ws_model, &d, &new_pf);
                if new_pf.extraction.parse_status != GoParseStatus::Ok
                    || new_pf.extraction.imports.iter().any(|i| i.is_dot)
                    || next_ws_model.effective_config_limitation(&d).is_some()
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
                let new_approx = resolved.summary.resolution_completeness
                    == IrResolutionCompleteness::ConservativeApproximate;
                let old_approx = self.files.get(rel).is_some_and(|e| {
                    e.resolved.summary.resolution_completeness
                        == IrResolutionCompleteness::ConservativeApproximate
                });
                if old_approx || new_approx {
                    report.conservative_fallback_triggered = true;
                    approx_changed.insert(rel.clone());
                    invalidation_map
                        .entry(rel.clone())
                        .or_default()
                        .insert(InvalidationReason::ConservativeApproximateMetadata);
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
                    let new_approx = resolved.summary.resolution_completeness
                        == IrResolutionCompleteness::ConservativeApproximate;
                    let old_approx = self.files.get(&dep).is_some_and(|e| {
                        e.resolved.summary.resolution_completeness
                            == IrResolutionCompleteness::ConservativeApproximate
                    });
                    if old_approx || new_approx {
                        approx_changed.insert(dep.clone());
                    }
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
        let mut by_group: BTreeMap<(&str, &str), Vec<(&str, CachedGoRole)>> = BTreeMap::new();
        for entry in self.files.values() {
            if !entry.parsed.extraction.package_name.is_empty() {
                let dir = entry
                    .parsed
                    .extraction
                    .rel_path
                    .rsplit_once('/')
                    .map_or("", |(d, _)| d);
                let role = CachedGoRole::from_metadata(&entry.parsed.extraction.build_meta);
                by_group
                    .entry((dir, entry.parsed.extraction.package_name.as_str()))
                    .or_default()
                    .push((entry.parsed.extraction.rel_path.as_str(), role));
            }
        }
        self.files
            .values()
            .map(|entry| {
                let peers: Option<BTreeSet<&str>> = if !entry.parsed.extraction.package_name.is_empty()
                {
                    let dir = entry
                        .parsed
                        .extraction
                        .rel_path
                        .rsplit_once('/')
                        .map_or("", |(d, _)| d);
                    let role = CachedGoRole::from_metadata(&entry.parsed.extraction.build_meta);
                    by_group
                        .get(&(dir, entry.parsed.extraction.package_name.as_str()))
                        .map(|members| {
                            members
                                .iter()
                                .filter(|(rel, r)| {
                                    *rel != entry.parsed.extraction.rel_path.as_str()
                                        && role.sees(*r)
                                })
                                .map(|(rel, _)| *rel)
                                .collect()
                        })
                } else {
                    None
                };
                encode_cache_row_with_peer_filter(&entry.parsed, &entry.resolved, peers.as_ref())
            })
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
            let np = normalize_go_rel_path(&p);
            if is_go_manifest(&np) {
                norm_manifests.insert(np, b);
            }
        }
        let ws_model = GoWorkspaceModel::from_manifests(&norm_manifests);
        let mut files = BTreeMap::new();
        let mut by_group: BTreeMap<(String, String), Vec<(String, CachedGoRole)>> = BTreeMap::new();
        for h in entries {
            let (parsed, resolved) = decode_verified_go_file(h, max_blob, max_total, decoded_acc)?;
            if !parsed.extraction.package_name.is_empty() {
                let dir = parsed
                    .extraction
                    .rel_path
                    .rsplit_once('/')
                    .map_or("", |(d, _)| d)
                    .to_string();
                let role = CachedGoRole::from_metadata(&parsed.extraction.build_meta);
                by_group
                    .entry((dir, parsed.extraction.package_name.clone()))
                    .or_default()
                    .push((h.rel_path.clone(), role));
            }
            files.insert(h.rel_path.clone(), GoFileCacheEntry { parsed, resolved });
        }
        for (rel, entry) in &mut files {
            if !entry.parsed.extraction.package_name.is_empty() {
                let dir = rel.rsplit_once('/').map_or("", |(d, _)| d).to_string();
                let role = CachedGoRole::from_metadata(&entry.parsed.extraction.build_meta);
                if let Some(members) =
                    by_group.get(&(dir, entry.parsed.extraction.package_name.clone()))
                {
                    for (peer, peer_role) in members {
                        if peer != rel && role.sees(*peer_role) {
                            entry.resolved.forward_file_deps.insert(peer.clone());
                        }
                    }
                }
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

fn go_dep_group(parsed: &GoParsedFile) -> Option<priornoesis_storage::CachedDepGroupRow> {
    if parsed.extraction.package_name.is_empty() {
        return None;
    }
    let dir = parsed
        .extraction
        .rel_path
        .rsplit_once('/')
        .map_or("", |(d, _)| d);
    let role = CachedGoRole::from_metadata(&parsed.extraction.build_meta).as_str();
    Some(priornoesis_storage::CachedDepGroupRow {
        rel_path: parsed.extraction.rel_path.clone(),
        group_kind: "go_pkg".to_string(),
        group_key: format!("{dir}\0{}", parsed.extraction.package_name),
        role: role.to_string(),
    })
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_go_file(
    h: &HydratedPartitionFile, max_blob: usize, max_total: usize, decoded_acc: &mut usize,
) -> Result<(GoParsedFile, GoResolvedFile), IrCacheError> {
    decode_verified_go_payloads(
        h,
        &h.parsed_payload,
        &h.resolved_payload,
        max_blob,
        max_total,
        decoded_acc,
    )
}

fn decode_verified_go_file_admitted(
    h: &HydratedPartitionFile,
    limits: priornoesis_storage::IrCacheLimits,
    decoded_acc: &mut usize,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<((GoParsedFile, GoResolvedFile), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    let parsed_bytes = h.parsed_payload_admitted(limits, gov)?;
    let resolved_bytes = h.resolved_payload_admitted(limits, gov)?;
    decode_verified_go_payloads_admitted(
        h,
        &parsed_bytes,
        &resolved_bytes,
        limits.max_blob_bytes,
        limits.max_total_hydrated_bytes,
        decoded_acc,
        gov,
    )
}
#[cfg(any(test, feature = "compact-test-support"))]

fn decode_verified_go_payloads(
    h: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob: usize,
    max_total: usize,
    decoded_acc: &mut usize,
) -> Result<(GoParsedFile, GoResolvedFile), IrCacheError> {
    let p_has_magic = parsed_payload.starts_with(GO_IR_BLOB_MAGIC);
    let r_has_magic = resolved_payload.starts_with(GO_IR_BLOB_MAGIC);
    if p_has_magic || r_has_magic {
        if !(p_has_magic
            && r_has_magic
            && parsed_payload.len() >= GO_IR_HEADER_LEN
            && resolved_payload.len() >= GO_IR_HEADER_LEN)
        {
            return Err(IrCacheError::Codec(format!(
                "malformed framed Go cache header for '{}'",
                h.rel_path
            )));
        }
        check_framed_budget(parsed_payload.len(), max_blob, max_total, decoded_acc)?;
        check_framed_budget(resolved_payload.len(), max_blob, max_total, decoded_acc)?;
        let p_ver = u32::from_le_bytes(parsed_payload[8..12].try_into().unwrap());
        let r_ver = u32::from_le_bytes(resolved_payload[8..12].try_into().unwrap());
        if p_ver != r_ver || p_ver == 0 {
            return Err(IrCacheError::Integrity(format!(
                "mismatched or invalid Go cache payload version ({p_ver}, {r_ver}) for '{}'",
                h.rel_path
            )));
        }
        if p_ver == 2 {
            // Checked legacy Go v2 payload recognition: only classify as IncompatiblePartition
            // if BOTH checked rkyv decoding under exact v2 DTOs AND all 8 metadata checks succeed.
            let legacy_parsed: GoParsedFileV2LegacyDto = decode_rkyv(
                &parsed_payload[GO_IR_HEADER_LEN..],
                max_blob,
                max_total,
                decoded_acc,
            )?;
            let legacy_resolved_dto: GoResolvedFileDto = decode_rkyv(
                &resolved_payload[GO_IR_HEADER_LEN..],
                max_blob,
                max_total,
                decoded_acc,
            )?;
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
                    "legacy Go v2 cache metadata mismatch for '{}'",
                    h.rel_path
                )));
            }
            return Err(IrCacheError::IncompatiblePartition(format!(
                "integrity-valid legacy Go v2 cache payload for '{}' requires rebuild under GO_SEMANTICS_COMPAT_VER={GO_SEMANTICS_COMPAT_VER}",
                h.rel_path
            )));
        }
        if p_ver == 3 {
            // Checked legacy Go v3 payload recognition: only classify as IncompatiblePartition
            // if checked rkyv decoding under exact v3 DTOs, marker validation, and all 8 metadata checks succeed.
            let legacy_parsed: GoParsedFileV3LegacyDto = decode_rkyv(
                &parsed_payload[GO_IR_HEADER_LEN..],
                max_blob,
                max_total,
                decoded_acc,
            )?;
            let legacy_resolved_dto: GoResolvedFileDto = decode_rkyv(
                &resolved_payload[GO_IR_HEADER_LEN..],
                max_blob,
                max_total,
                decoded_acc,
            )?;
            for fbe in &legacy_parsed.body_events {
                validate_v3_legacy_body_event_markers(&fbe.events)?;
            }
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
                    "legacy Go v3 cache metadata mismatch for '{}'",
                    h.rel_path
                )));
            }
            return Err(IrCacheError::IncompatiblePartition(format!(
                "integrity-valid legacy Go v3 cache payload for '{}' requires rebuild under GO_SEMANTICS_COMPAT_VER={GO_SEMANTICS_COMPAT_VER}",
                h.rel_path
            )));
        }
        if p_ver == 4 {
            // Checked legacy Go v4 payload recognition: v4 and v5 share identical inner DTO
            // layouts, so reuse GoParsedFileDto + GoResolvedFileDto for strict validation.
            let legacy_parsed_dto: GoParsedFileDto = decode_rkyv(
                &parsed_payload[GO_IR_HEADER_LEN..],
                max_blob,
                max_total,
                decoded_acc,
            )?;
            let legacy_resolved_dto: GoResolvedFileDto = decode_rkyv(
                &resolved_payload[GO_IR_HEADER_LEN..],
                max_blob,
                max_total,
                decoded_acc,
            )?;
            let legacy_parsed = legacy_parsed_dto.try_into_parsed()?;
            let legacy_resolved: GoResolvedFile = legacy_resolved_dto.into();
            if legacy_parsed.extraction.rel_path != h.rel_path
                || legacy_resolved.summary.rel_path != h.rel_path
                || legacy_parsed.content_blake3 != h.content_blake3
                || legacy_parsed.body_fp != h.body_fp
                || legacy_parsed.file_resolution_fp != h.file_resolution_fp
                || legacy_resolved.summary.resolution_fp != h.resolution_fp
                || legacy_resolved.forward_file_deps != h.expected_file_deps
                || legacy_resolved.unresolved_waiters != h.expected_waiter_keys
            {
                return Err(IrCacheError::Integrity(format!(
                    "legacy Go v4 cache metadata mismatch for '{}'",
                    h.rel_path
                )));
            }
            return Err(IrCacheError::IncompatiblePartition(format!(
                "integrity-valid legacy Go v4 cache payload for '{}' requires rebuild under GO_SEMANTICS_COMPAT_VER={GO_SEMANTICS_COMPAT_VER}",
                h.rel_path
            )));
        }
        if p_ver != GO_SEMANTICS_COMPAT_VER {
            return Err(IrCacheError::IncompatiblePartition(format!(
                "Go cache payload version ({p_ver}, {r_ver}) != {GO_SEMANTICS_COMPAT_VER} for '{}'",
                h.rel_path
            )));
        }
        let parsed_dto: GoParsedFileDto = decode_rkyv(
            &parsed_payload[GO_IR_HEADER_LEN..],
            max_blob,
            max_total,
            decoded_acc,
        )?;
        let resolved_dto: GoResolvedFileDto = decode_rkyv(
            &resolved_payload[GO_IR_HEADER_LEN..],
            max_blob,
            max_total,
            decoded_acc,
        )?;
        let parsed = parsed_dto.try_into_parsed()?;
        let resolved: GoResolvedFile = resolved_dto.into();
        let expected_group = go_dep_group(&parsed);
        if parsed.extraction.rel_path != h.rel_path
            || resolved.summary.rel_path != h.rel_path
            || parsed.content_blake3 != h.content_blake3
            || parsed.body_fp != h.body_fp
            || parsed.file_resolution_fp != h.file_resolution_fp
            || resolved.summary.resolution_fp != h.resolution_fp
            || resolved.forward_file_deps != h.expected_file_deps
            || h.expected_dep_group != expected_group
            || resolved.unresolved_waiters != h.expected_waiter_keys
        {
            return Err(IrCacheError::Integrity(format!(
                "hydrated Go cache metadata mismatch for '{}'",
                h.rel_path
            )));
        }
        Ok((parsed, resolved))
    } else {
        // Legacy unframed Go v1 payload recognition: only classify as IncompatiblePartition
        // if BOTH checked rkyv decoding under exact v1 DTOs AND metadata checks succeed.
        let legacy_parsed: GoParsedFileV1LegacyDto =
            decode_rkyv(parsed_payload, max_blob, max_total, decoded_acc)?;
        let legacy_resolved_dto: GoResolvedFileDto =
            decode_rkyv(resolved_payload, max_blob, max_total, decoded_acc)?;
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
        Err(IrCacheError::IncompatiblePartition(format!(
            "integrity-valid legacy unframed Go v1 cache payload for '{}' requires rebuild under GO_SEMANTICS_COMPAT_VER={GO_SEMANTICS_COMPAT_VER}",
            h.rel_path
        )))
    }
}

const GO_IR_BLOB_MAGIC: &[u8; 8] = b"GOIRV\0\0\0";
const GO_IR_HEADER_LEN: usize = 12;

#[cfg(any(test, feature = "compact-test-support"))]
fn frame_go_payload_ver(ver: u32, raw_rkyv: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(GO_IR_HEADER_LEN + raw_rkyv.len());
    out.extend_from_slice(GO_IR_BLOB_MAGIC);
    out.extend_from_slice(&ver.to_le_bytes());
    out.extend_from_slice(&raw_rkyv);
    out
}

#[cfg(any(test, feature = "compact-test-support"))]
fn frame_go_payload(raw_rkyv: Vec<u8>) -> Vec<u8> {
    frame_go_payload_ver(GO_SEMANTICS_COMPAT_VER, raw_rkyv)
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
    impl_from_new_builtin: bool,
    impl_type_refs: Vec<String>,
    line: u32,
}

impl From<&GoExplicitIfaceAssertion> for GoExplicitIfaceAssertionDto {
    fn from(a: &GoExplicitIfaceAssertion) -> Self {
        Self {
            iface_expr: a.iface_expr.clone(),
            impl_expr: a.impl_expr.clone(),
            impl_from_new_builtin: a.impl_from_new_builtin,
            impl_type_refs: a.impl_type_refs.clone(),
            line: a.line,
        }
    }
}

impl From<GoExplicitIfaceAssertionDto> for GoExplicitIfaceAssertion {
    fn from(d: GoExplicitIfaceAssertionDto) -> Self {
        Self {
            iface_expr: d.iface_expr,
            impl_expr: d.impl_expr,
            impl_from_new_builtin: d.impl_from_new_builtin,
            impl_type_refs: d.impl_type_refs,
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
    BuiltinArgTypeBranchBegin {
        builtin: String,
    },
    BuiltinArgExprBranchBegin,
    BuiltinArgBranchEnd,
    CallTypeArgsTypeBranchBegin {
        callee_expr: String,
    },
    CallTypeArgsExprBranchBegin,
    CallTypeArgsBranchEnd,
    DirectReturnMethodCall {
        callee_fn_expr: String,
        method_name: String,
        raw_target: String,
        line: u32,
    },
    BranchExpansionBoundHit {
        raw_target: String,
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
            GoBodyEvent::BuiltinArgTypeBranchBegin { builtin } => Self::BuiltinArgTypeBranchBegin {
                builtin: builtin.clone(),
            },
            GoBodyEvent::BuiltinArgExprBranchBegin => Self::BuiltinArgExprBranchBegin,
            GoBodyEvent::BuiltinArgBranchEnd => Self::BuiltinArgBranchEnd,
            GoBodyEvent::CallTypeArgsTypeBranchBegin { callee_expr } => {
                Self::CallTypeArgsTypeBranchBegin {
                    callee_expr: callee_expr.clone(),
                }
            }
            GoBodyEvent::CallTypeArgsExprBranchBegin => Self::CallTypeArgsExprBranchBegin,
            GoBodyEvent::CallTypeArgsBranchEnd => Self::CallTypeArgsBranchEnd,
            GoBodyEvent::DirectReturnMethodCall {
                callee_fn_expr,
                method_name,
                raw_target,
                line,
            } => Self::DirectReturnMethodCall {
                callee_fn_expr: callee_fn_expr.clone(),
                method_name: method_name.clone(),
                raw_target: raw_target.clone(),
                line: *line,
            },
            GoBodyEvent::BranchExpansionBoundHit { raw_target, line } => {
                Self::BranchExpansionBoundHit {
                    raw_target: raw_target.clone(),
                    line: *line,
                }
            }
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
            GoBodyEventDto::BuiltinArgTypeBranchBegin { builtin } => {
                Self::BuiltinArgTypeBranchBegin { builtin }
            }
            GoBodyEventDto::BuiltinArgExprBranchBegin => Self::BuiltinArgExprBranchBegin,
            GoBodyEventDto::BuiltinArgBranchEnd => Self::BuiltinArgBranchEnd,
            GoBodyEventDto::CallTypeArgsTypeBranchBegin { callee_expr } => {
                Self::CallTypeArgsTypeBranchBegin { callee_expr }
            }
            GoBodyEventDto::CallTypeArgsExprBranchBegin => Self::CallTypeArgsExprBranchBegin,
            GoBodyEventDto::CallTypeArgsBranchEnd => Self::CallTypeArgsBranchEnd,
            GoBodyEventDto::DirectReturnMethodCall {
                callee_fn_expr,
                method_name,
                raw_target,
                line,
            } => Self::DirectReturnMethodCall {
                callee_fn_expr,
                method_name,
                raw_target,
                line,
            },
            GoBodyEventDto::BranchExpansionBoundHit { raw_target, line } => {
                Self::BranchExpansionBoundHit { raw_target, line }
            }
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
    package_line_span: Option<(u32, u32)>,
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
            package_line_span: p.extraction.package_line_span,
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
    fn validate_body_event_markers(events: &[GoBodyEvent]) -> Result<(), IrCacheError> {
        let mut stack: Vec<(u8, bool)> = Vec::new();
        for ev in events {
            match ev {
                GoBodyEvent::BuiltinArgTypeBranchBegin { .. } => stack.push((0, false)),
                GoBodyEvent::BuiltinArgExprBranchBegin => match stack.last_mut() {
                    Some((0, in_expr)) if !*in_expr => *in_expr = true,
                    _ => {
                        return Err(IrCacheError::Codec(
                            "unbalanced BuiltinArgExprBranchBegin in cached GoBodyEvent stream"
                                .to_string(),
                        ))
                    }
                },
                GoBodyEvent::BuiltinArgBranchEnd => match stack.pop() {
                    Some((0, true)) => {}
                    _ => {
                        return Err(IrCacheError::Codec(
                            "unbalanced BuiltinArgBranchEnd in cached GoBodyEvent stream"
                                .to_string(),
                        ))
                    }
                },
                GoBodyEvent::CallTypeArgsTypeBranchBegin { .. } => stack.push((1, false)),
                GoBodyEvent::CallTypeArgsExprBranchBegin => match stack.last_mut() {
                    Some((1, in_expr)) if !*in_expr => *in_expr = true,
                    _ => {
                        return Err(IrCacheError::Codec(
                            "unbalanced CallTypeArgsExprBranchBegin in cached GoBodyEvent stream"
                                .to_string(),
                        ))
                    }
                },
                GoBodyEvent::CallTypeArgsBranchEnd => match stack.pop() {
                    Some((1, true)) => {}
                    _ => {
                        return Err(IrCacheError::Codec(
                            "unbalanced CallTypeArgsBranchEnd in cached GoBodyEvent stream"
                                .to_string(),
                        ))
                    }
                },
                _ => {}
            }
        }
        if !stack.is_empty() {
            return Err(IrCacheError::Codec(
                "unclosed branch marker in cached GoBodyEvent stream".to_string(),
            ));
        }
        Ok(())
    }

    fn try_into_parsed(self) -> Result<GoParsedFile, IrCacheError> {
        if let Some((s, e)) = self.package_line_span {
            if s == 0 || e < s {
                return Err(IrCacheError::Codec(format!(
                    "invalid cached Go package_line_span ({s}, {e}) for '{}'",
                    self.rel_path
                )));
            }
        }
        let mut symbols = Vec::with_capacity(self.symbols.len());
        for s in self.symbols {
            symbols.push(s.try_into_symbol()?);
        }
        let body_events: Vec<GoFunctionBodyEvents> =
            self.body_events.into_iter().map(Into::into).collect();
        for fbe in &body_events {
            Self::validate_body_event_markers(&fbe.events)?;
        }
        Ok(GoParsedFile {
            extraction: GoFileExtraction {
                rel_path: self.rel_path,
                package_name: self.package_name,
                package_line_span: self.package_line_span,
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
                body_events,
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

// Exact frozen GO_SEMANTICS_COMPAT_VER=3 DTOs (base candidate 0f8ef16f) for strict legacy v3 payload verification
#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoExplicitIfaceAssertionV3LegacyDto {
    iface_expr: String,
    impl_expr: String,
    impl_from_new_builtin: bool,
    impl_type_refs: Vec<String>,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
enum GoBodyEventV3LegacyDto {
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
    BuiltinArgTypeBranchBegin {
        builtin: String,
    },
    BuiltinArgExprBranchBegin,
    BuiltinArgBranchEnd,
    CallTypeArgsTypeBranchBegin {
        callee_expr: String,
    },
    CallTypeArgsExprBranchBegin,
    CallTypeArgsBranchEnd,
    DirectReturnMethodCall {
        callee_fn_expr: String,
        method_name: String,
        raw_target: String,
        line: u32,
    },
    BranchExpansionBoundHit {
        raw_target: String,
        line: u32,
    },
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoFunctionBodyEventsV3LegacyDto {
    enclosing_key: String,
    receiver_var: Option<String>,
    receiver_base_type: Option<String>,
    params: Vec<(String, String)>,
    type_params: Vec<String>,
    events: Vec<GoBodyEventV3LegacyDto>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoParsedFileV3LegacyDto {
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
    interface_assertions: Vec<GoExplicitIfaceAssertionV3LegacyDto>,
    type_refs: Vec<GoTypeRefSiteDto>,
    body_events: Vec<GoFunctionBodyEventsV3LegacyDto>,
    decl_type_params: Vec<(String, Vec<String>)>,
    capability: GoFileCapabilityDto,
    content_blake3: String,
    body_fp: String,
    file_resolution_fp: String,
    effective_manifest_fp: String,
}

fn validate_v3_legacy_body_event_markers(
    events: &[GoBodyEventV3LegacyDto],
) -> Result<(), IrCacheError> {
    let mut stack: Vec<(u8, bool)> = Vec::new();
    for ev in events {
        match ev {
            GoBodyEventV3LegacyDto::BuiltinArgTypeBranchBegin { .. } => stack.push((0, false)),
            GoBodyEventV3LegacyDto::BuiltinArgExprBranchBegin => match stack.last_mut() {
                Some((0, in_expr)) if !*in_expr => *in_expr = true,
                _ => {
                    return Err(IrCacheError::Codec(
                        "unbalanced BuiltinArgExprBranchBegin in cached Go v3 body event stream"
                            .to_string(),
                    ))
                }
            },
            GoBodyEventV3LegacyDto::BuiltinArgBranchEnd => match stack.pop() {
                Some((0, true)) => {}
                _ => {
                    return Err(IrCacheError::Codec(
                        "unbalanced BuiltinArgBranchEnd in cached Go v3 body event stream"
                            .to_string(),
                    ))
                }
            },
            GoBodyEventV3LegacyDto::CallTypeArgsTypeBranchBegin { .. } => stack.push((1, false)),
            GoBodyEventV3LegacyDto::CallTypeArgsExprBranchBegin => match stack.last_mut() {
                Some((1, in_expr)) if !*in_expr => *in_expr = true,
                _ => {
                    return Err(IrCacheError::Codec(
                        "unbalanced CallTypeArgsExprBranchBegin in cached Go v3 body event stream"
                            .to_string(),
                    ))
                }
            },
            GoBodyEventV3LegacyDto::CallTypeArgsBranchEnd => match stack.pop() {
                Some((1, true)) => {}
                _ => {
                    return Err(IrCacheError::Codec(
                        "unbalanced CallTypeArgsBranchEnd in cached Go v3 body event stream"
                            .to_string(),
                    ))
                }
            },
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(IrCacheError::Codec(
            "unclosed branch marker in cached Go v3 body event stream".to_string(),
        ));
    }
    Ok(())
}

// Exact frozen GO_SEMANTICS_COMPAT_VER=2 DTOs for strict legacy v2 payload verification
#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoExplicitIfaceAssertionV2LegacyDto {
    iface_expr: String,
    impl_expr: String,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
enum GoBodyEventV2LegacyDto {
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

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoFunctionBodyEventsV2LegacyDto {
    enclosing_key: String,
    receiver_var: Option<String>,
    receiver_base_type: Option<String>,
    params: Vec<(String, String)>,
    type_params: Vec<String>,
    events: Vec<GoBodyEventV2LegacyDto>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct GoParsedFileV2LegacyDto {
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
    interface_assertions: Vec<GoExplicitIfaceAssertionV2LegacyDto>,
    type_refs: Vec<GoTypeRefSiteDto>,
    body_events: Vec<GoFunctionBodyEventsV2LegacyDto>,
    decl_type_params: Vec<(String, Vec<String>)>,
    capability: GoFileCapabilityDto,
    content_blake3: String,
    body_fp: String,
    file_resolution_fp: String,
    effective_manifest_fp: String,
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
    // Historical c65ab2f (v1) and 1cb4002 (v2) GoExplicitIfaceAssertionDto layouts are identical
    // (3 fields: iface_expr, impl_expr, line).
    interface_assertions: Vec<GoExplicitIfaceAssertionV2LegacyDto>,
    type_refs: Vec<GoTypeRefSiteDto>,
    body_events: Vec<GoFunctionBodyEventsV1LegacyDto>,
    capability: GoFileCapabilityDto,
    content_blake3: String,
    body_fp: String,
    file_resolution_fp: String,
    effective_manifest_fp: String,
}

crate::ir_cache::decode_heap_struct! {
    GoFileBuildMetaDto => ArchivedGoFileBuildMetaDto {
        is_test_file, is_external_test_pkg, build_constraints, filename_tags, has_build_constraint,
    };
    GoImportSpecDto => ArchivedGoImportSpecDto { path, alias, is_dot, is_blank, line };
    GoSymbolDto => ArchivedGoSymbolDto {
        key_canonical, name, container, qualified_name, kind, start_line, end_line, header_start_byte,
        decl_start_byte, decl_end_byte, name_start_byte, name_end_byte, identity_stability, has_parse_error,
        fingerprint_raw, docstring, exported, receiver_base_type, receiver_is_pointer, return_type,
        has_build_constraint,
    };
    GoFileCapabilityDto => ArchivedGoFileCapabilityDto {
        language, analysis_tier, parse_status, symbol_resolution, call_graph, unresolved_references,
    };
    GoEmbedEdgeSpecDto => ArchivedGoEmbedEdgeSpecDto { owner_name, owner_kind, embedded_type_expr, line };
    GoStructFieldTypeDto => ArchivedGoStructFieldTypeDto { struct_name, field_name, type_expr, line };
    GoExplicitIfaceAssertionDto => ArchivedGoExplicitIfaceAssertionDto {
        iface_expr, impl_expr, impl_from_new_builtin, impl_type_refs, line,
    };
    GoTypeRefSiteDto => ArchivedGoTypeRefSiteDto { enclosing_symbol, type_expr, line };
    GoFunctionBodyEventsDto => ArchivedGoFunctionBodyEventsDto {
        enclosing_key, receiver_var, receiver_base_type, params, type_params, events,
    };
    GoParsedFileDto => ArchivedGoParsedFileDto {
        rel_path, package_name, package_line_span, module_name, build_meta, parse_status, parse_error_count,
        imports, symbols, embeds, struct_fields, interface_assertions, type_refs, body_events, decl_type_params,
        capability, content_blake3, body_fp, file_resolution_fp, effective_manifest_fp,
    };
    GoExplicitIfaceAssertionV3LegacyDto => ArchivedGoExplicitIfaceAssertionV3LegacyDto {
        iface_expr, impl_expr, impl_from_new_builtin, impl_type_refs, line,
    };
    GoFunctionBodyEventsV3LegacyDto => ArchivedGoFunctionBodyEventsV3LegacyDto {
        enclosing_key, receiver_var, receiver_base_type, params, type_params, events,
    };
    GoParsedFileV3LegacyDto => ArchivedGoParsedFileV3LegacyDto {
        rel_path, package_name, module_name, build_meta, parse_status, parse_error_count, imports, symbols, embeds,
        struct_fields, interface_assertions, type_refs, body_events, decl_type_params, capability, content_blake3,
        body_fp, file_resolution_fp, effective_manifest_fp,
    };
    GoExplicitIfaceAssertionV2LegacyDto => ArchivedGoExplicitIfaceAssertionV2LegacyDto { iface_expr, impl_expr, line };
    GoFunctionBodyEventsV2LegacyDto => ArchivedGoFunctionBodyEventsV2LegacyDto {
        enclosing_key, receiver_var, receiver_base_type, params, type_params, events,
    };
    GoParsedFileV2LegacyDto => ArchivedGoParsedFileV2LegacyDto {
        rel_path, package_name, module_name, build_meta, parse_status, parse_error_count, imports, symbols, embeds,
        struct_fields, interface_assertions, type_refs, body_events, decl_type_params, capability, content_blake3,
        body_fp, file_resolution_fp, effective_manifest_fp,
    };
    GoFunctionBodyEventsV1LegacyDto => ArchivedGoFunctionBodyEventsV1LegacyDto {
        enclosing_key, receiver_var, receiver_base_type, params, events,
    };
    GoParsedFileV1LegacyDto => ArchivedGoParsedFileV1LegacyDto {
        rel_path, package_name, module_name, build_meta, parse_status, parse_error_count, imports, symbols, embeds,
        struct_fields, interface_assertions, type_refs, body_events, capability, content_blake3, body_fp,
        file_resolution_fp, effective_manifest_fp,
    };
    GoResolvedFileDto => ArchivedGoResolvedFileDto {
        summary, nodes, edges, unresolved, forward_file_deps, unresolved_waiters, probed_targets,
    };
}
crate::ir_cache::decode_heap_enum! {
    GoBodyEventDto => ArchivedGoBodyEventDto {
        ScopeEnter, ScopeExit,
        LocalBind { name: String, explicit_type: Option<String>, inferred_type: Option<String>, is_func_literal: bool },
        LocalTypeBind { name: String },
        CallSite { callee_expr: String, line: u32 },
        ValueRef { ident_expr: String, line: u32 },
        TypeRef { type_expr: String, line: u32 },
        BuiltinArgTypeBranchBegin { builtin: String },
        BuiltinArgExprBranchBegin, BuiltinArgBranchEnd,
        CallTypeArgsTypeBranchBegin { callee_expr: String },
        CallTypeArgsExprBranchBegin, CallTypeArgsBranchEnd,
        DirectReturnMethodCall { callee_fn_expr: String, method_name: String, raw_target: String, line: u32 },
        BranchExpansionBoundHit { raw_target: String, line: u32 },
    }
}
crate::ir_cache::decode_heap_enum! {
    GoBodyEventV3LegacyDto => ArchivedGoBodyEventV3LegacyDto {
        ScopeEnter, ScopeExit,
        LocalBind { name: String, explicit_type: Option<String>, inferred_type: Option<String>, is_func_literal: bool },
        LocalTypeBind { name: String },
        CallSite { callee_expr: String, line: u32 },
        ValueRef { ident_expr: String, line: u32 },
        TypeRef { type_expr: String, line: u32 },
        BuiltinArgTypeBranchBegin { builtin: String },
        BuiltinArgExprBranchBegin, BuiltinArgBranchEnd,
        CallTypeArgsTypeBranchBegin { callee_expr: String },
        CallTypeArgsExprBranchBegin, CallTypeArgsBranchEnd,
        DirectReturnMethodCall { callee_fn_expr: String, method_name: String, raw_target: String, line: u32 },
        BranchExpansionBoundHit { raw_target: String, line: u32 },
    }
}
crate::ir_cache::decode_heap_enum! {
    GoBodyEventV2LegacyDto => ArchivedGoBodyEventV2LegacyDto {
        ScopeEnter, ScopeExit,
        LocalBind { name: String, explicit_type: Option<String>, inferred_type: Option<String>, is_func_literal: bool },
        LocalTypeBind { name: String },
        CallSite { callee_expr: String, line: u32 },
        ValueRef { ident_expr: String, line: u32 },
        TypeRef { type_expr: String, line: u32 },
    }
}
crate::ir_cache::decode_heap_enum! {
    GoBodyEventV1LegacyDto => ArchivedGoBodyEventV1LegacyDto {
        ScopeEnter, ScopeExit,
        LocalBind { name: String, explicit_type: Option<String>, inferred_type: Option<String>, is_func_literal: bool },
        CallSite { callee_expr: String, line: u32 },
        ValueRef { ident_expr: String, line: u32 },
        TypeRef { type_expr: String, line: u32 },
    }
}

/// Owned bytes `GoParsedFileDto::try_into_parsed` allocates beyond the
/// consumed DTO: the converted symbol, body-event and extraction vectors,
/// each parsed symbol key and fingerprint, the branch-marker validation
/// stack, and the declaration type-parameter map.
fn go_parsed_conversion_bytes(
    archived: &ArchivedGoParsedFileDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    acc.rows::<GoSymbol>(archived.symbols.len())?;
    for symbol in archived.symbols.iter() {
        acc.text(&symbol.key_canonical)?;
        if let Some(fp) = symbol.fingerprint_raw.as_ref() {
            acc.add(fp.len())?;
            acc.add(32 + 16)?;
        }
    }
    acc.rows::<GoFunctionBodyEvents>(archived.body_events.len())?;
    for body in archived.body_events.iter() {
        acc.rows::<GoBodyEvent>(body.events.len())?;
        acc.grown_rows::<(u8, bool)>(body.events.len())?;
    }
    acc.rows::<GoImportSpec>(archived.imports.len())?;
    acc.rows::<GoEmbedEdgeSpec>(archived.embeds.len())?;
    acc.rows::<GoStructFieldType>(archived.struct_fields.len())?;
    acc.rows::<GoExplicitIfaceAssertion>(archived.interface_assertions.len())?;
    acc.rows::<GoTypeRefSite>(archived.type_refs.len())?;
    acc.collect_tree::<String, Vec<String>>(archived.decl_type_params.len())
}

/// Owned bytes `GoResolvedFile::from` allocates beyond the consumed DTO.
fn go_resolved_conversion_bytes(
    archived: &ArchivedGoResolvedFileDto, acc: &mut crate::ir_cache::DecodeBytes,
) -> Result<(), ResourceBudgetError> {
    acc.rows::<PartitionEdge>(archived.edges.len())?;
    acc.rows::<UnresolvedReference>(archived.unresolved.len())?;
    acc.rows::<ProbedTarget>(archived.probed_targets.len())?;
    acc.collect_tree::<String, ()>(archived.forward_file_deps.len())?;
    acc.collect_tree::<String, ()>(archived.unresolved_waiters.len())
}

/// Temporaries of `go_dep_group` during metadata validation.
fn go_validation_bytes(parsed: &GoParsedFile) -> Result<usize, ResourceBudgetError> {
    let mut acc = crate::ir_cache::DecodeBytes::default();
    acc.add(parsed.extraction.rel_path.len())?;
    acc.add("go_pkg".len() + 32)?;
    acc.grown_text(crate::partition_driver::add_work(
        parsed.extraction.rel_path.len(), parsed.extraction.package_name.len() + 1, "go-cached-validation",
    )?)?;
    Ok(acc.bytes())
}

fn go_no_conversion<A>(_: &A, _: &mut crate::ir_cache::DecodeBytes) -> Result<(), ResourceBudgetError> {
    Ok(())
}

fn decode_go_parsed_admitted(
    body: &[u8], max_blob: usize, max_total: usize, decoded_acc: &mut usize, gov: &mut ResourceGovernor, source: bool,
) -> Result<(GoParsedFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    crate::ir_cache::decode_rkyv_admitted::<GoParsedFileDto, _, _>(
        body, max_blob, max_total, decoded_acc, gov, "go-cached-parsed", source,
        go_parsed_conversion_bytes, GoParsedFileDto::try_into_parsed,
    )
}

fn decode_go_resolved_admitted(
    body: &[u8], max_blob: usize, max_total: usize, decoded_acc: &mut usize, gov: &mut ResourceGovernor,
) -> Result<(GoResolvedFile, crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    crate::ir_cache::decode_rkyv_admitted::<GoResolvedFileDto, _, _>(
        body, max_blob, max_total, decoded_acc, gov, "go-cached-resolution", false,
        go_resolved_conversion_bytes, |dto| Ok(dto.into()),
    )
}

fn check_go_legacy_metadata(
    h: &HydratedPartitionFile, rel_path: &str, content_blake3: &str, body_fp: &str, file_resolution_fp: &str,
    resolved: &GoResolvedFile, version: &str,
) -> Result<(), IrCacheError> {
    if rel_path != h.rel_path
        || resolved.summary.rel_path != h.rel_path
        || content_blake3 != h.content_blake3
        || body_fp != h.body_fp
        || file_resolution_fp != h.file_resolution_fp
        || resolved.summary.resolution_fp != h.resolution_fp
        || resolved.forward_file_deps != h.expected_file_deps
        || resolved.unresolved_waiters != h.expected_waiter_keys
    {
        return Err(IrCacheError::Integrity(format!(
            "legacy Go {version}cache metadata mismatch for '{}'",
            h.rel_path
        )));
    }
    Ok(())
}

/// Governed counterpart of `decode_verified_go_payloads`: every checked
/// decode, including legacy-version recognition, is admitted from its
/// validated archive before owned state is materialized.
fn decode_verified_go_payloads_admitted(
    h: &HydratedPartitionFile,
    parsed_payload: &[u8],
    resolved_payload: &[u8],
    max_blob: usize,
    max_total: usize,
    decoded_acc: &mut usize,
    gov: &mut ResourceGovernor,
) -> Result<((GoParsedFile, GoResolvedFile), crate::resource::AdmissionGuard), crate::ir_cache::CompactCacheLoadError> {
    use crate::ir_cache::decode_rkyv_admitted;
    let incompatible = |version: &str| IrCacheError::IncompatiblePartition(format!(
        "integrity-valid legacy {version} cache payload for '{}' requires rebuild under GO_SEMANTICS_COMPAT_VER={GO_SEMANTICS_COMPAT_VER}",
        h.rel_path
    ));
    let p_has_magic = parsed_payload.starts_with(GO_IR_BLOB_MAGIC);
    let r_has_magic = resolved_payload.starts_with(GO_IR_BLOB_MAGIC);
    if !(p_has_magic || r_has_magic) {
        let (legacy_parsed, _parsed_guard) = decode_rkyv_admitted::<GoParsedFileV1LegacyDto, _, _>(
            parsed_payload, max_blob, max_total, decoded_acc, gov, "go-cached-legacy", false, go_no_conversion, Ok,
        )?;
        let (legacy_resolved, _resolved_guard) = decode_go_resolved_admitted(resolved_payload, max_blob, max_total, decoded_acc, gov)?;
        check_go_legacy_metadata(h, &legacy_parsed.rel_path, &legacy_parsed.content_blake3, &legacy_parsed.body_fp,
            &legacy_parsed.file_resolution_fp, &legacy_resolved, "")?;
        return Err(incompatible("unframed Go v1").into());
    }
    if !(p_has_magic
        && r_has_magic
        && parsed_payload.len() >= GO_IR_HEADER_LEN
        && resolved_payload.len() >= GO_IR_HEADER_LEN)
    {
        return Err(IrCacheError::Codec(format!(
            "malformed framed Go cache header for '{}'",
            h.rel_path
        )).into());
    }
    check_framed_budget(parsed_payload.len(), max_blob, max_total, decoded_acc)?;
    check_framed_budget(resolved_payload.len(), max_blob, max_total, decoded_acc)?;
    let p_ver = u32::from_le_bytes(parsed_payload[8..12].try_into().unwrap());
    let r_ver = u32::from_le_bytes(resolved_payload[8..12].try_into().unwrap());
    if p_ver != r_ver || p_ver == 0 {
        return Err(IrCacheError::Integrity(format!(
            "mismatched or invalid Go cache payload version ({p_ver}, {r_ver}) for '{}'",
            h.rel_path
        )).into());
    }
    let parsed_body = &parsed_payload[GO_IR_HEADER_LEN..];
    let resolved_body = &resolved_payload[GO_IR_HEADER_LEN..];
    match p_ver {
        2 => {
            let (legacy_parsed, _parsed_guard) = decode_rkyv_admitted::<GoParsedFileV2LegacyDto, _, _>(
                parsed_body, max_blob, max_total, decoded_acc, gov, "go-cached-legacy", false, go_no_conversion, Ok,
            )?;
            let (legacy_resolved, _resolved_guard) = decode_go_resolved_admitted(resolved_body, max_blob, max_total, decoded_acc, gov)?;
            check_go_legacy_metadata(h, &legacy_parsed.rel_path, &legacy_parsed.content_blake3, &legacy_parsed.body_fp,
                &legacy_parsed.file_resolution_fp, &legacy_resolved, "v2 ")?;
            Err(incompatible("Go v2").into())
        }
        3 => {
            let (legacy_parsed, _parsed_guard) = decode_rkyv_admitted::<GoParsedFileV3LegacyDto, _, _>(
                parsed_body, max_blob, max_total, decoded_acc, gov, "go-cached-legacy", false,
                |archived: &ArchivedGoParsedFileV3LegacyDto, acc: &mut crate::ir_cache::DecodeBytes| {
                    let longest = archived.body_events.iter().map(|body| body.events.len()).max().unwrap_or(0);
                    acc.grown_rows::<(u8, bool)>(longest)
                },
                Ok,
            )?;
            let (legacy_resolved, _resolved_guard) = decode_go_resolved_admitted(resolved_body, max_blob, max_total, decoded_acc, gov)?;
            for fbe in &legacy_parsed.body_events {
                validate_v3_legacy_body_event_markers(&fbe.events)?;
            }
            check_go_legacy_metadata(h, &legacy_parsed.rel_path, &legacy_parsed.content_blake3, &legacy_parsed.body_fp,
                &legacy_parsed.file_resolution_fp, &legacy_resolved, "v3 ")?;
            Err(incompatible("Go v3").into())
        }
        4 => {
            let (legacy_parsed, _parsed_guard) = decode_go_parsed_admitted(parsed_body, max_blob, max_total, decoded_acc, gov, false)?;
            let (legacy_resolved, _resolved_guard) = decode_go_resolved_admitted(resolved_body, max_blob, max_total, decoded_acc, gov)?;
            check_go_legacy_metadata(h, &legacy_parsed.extraction.rel_path, &legacy_parsed.content_blake3,
                &legacy_parsed.body_fp, &legacy_parsed.file_resolution_fp, &legacy_resolved, "v4 ")?;
            Err(incompatible("Go v4").into())
        }
        version if version != GO_SEMANTICS_COMPAT_VER => Err(IrCacheError::IncompatiblePartition(format!(
            "Go cache payload version ({p_ver}, {r_ver}) != {GO_SEMANTICS_COMPAT_VER} for '{}'",
            h.rel_path
        )).into()),
        _ => {
            let (parsed, mut guard) = decode_go_parsed_admitted(parsed_body, max_blob, max_total, decoded_acc, gov, false)?;
            let (resolved, resolved_guard) = decode_go_resolved_admitted(resolved_body, max_blob, max_total, decoded_acc, gov)?;
            guard.absorb(resolved_guard);
            let _validation = crate::ir_cache::admit_cache_working_set(gov, "go-cached-validation", &[(1, go_validation_bytes(&parsed)?)])?;
            let expected_group = go_dep_group(&parsed);
            if parsed.extraction.rel_path != h.rel_path
                || resolved.summary.rel_path != h.rel_path
                || parsed.content_blake3 != h.content_blake3
                || parsed.body_fp != h.body_fp
                || parsed.file_resolution_fp != h.file_resolution_fp
                || resolved.summary.resolution_fp != h.resolution_fp
                || resolved.forward_file_deps != h.expected_file_deps
                || h.expected_dep_group != expected_group
                || resolved.unresolved_waiters != h.expected_waiter_keys
            {
                return Err(IrCacheError::Integrity(format!(
                    "hydrated Go cache metadata mismatch for '{}'",
                    h.rel_path
                )).into());
            }
            drop(expected_group);
            Ok(((parsed, resolved), guard))
        }
    }
}

use crate::ir_cache::BudgetClone;
type CacheBudgetResult<T> = Result<T, crate::ir_cache::CompactCacheLoadError>;

impl crate::ir_cache::BudgetFrom<GoFileBuildMeta> for GoFileBuildMetaDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, m: &GoFileBuildMeta) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            is_test_file: m.is_test_file,
            is_external_test_pkg: m.is_external_test_pkg,
            build_constraints: m.build_constraints.budget_clone(bg)?,
            filename_tags: m.filename_tags.budget_clone(bg)?,
            has_build_constraint: m.has_build_constraint,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoImportSpec> for GoImportSpecDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, i: &GoImportSpec) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            path: i.path.budget_clone(bg)?,
            alias: i.alias.budget_clone(bg)?,
            is_dot: i.is_dot,
            is_blank: i.is_blank,
            line: i.line,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<FileCapability> for GoFileCapabilityDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, c: &FileCapability) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            language: c.language.budget_clone(bg)?,
            analysis_tier: c.analysis_tier,
            parse_status: c.parse_status.budget_clone(bg)?,
            symbol_resolution: c.symbol_resolution.budget_clone(bg)?,
            call_graph: c.call_graph.budget_clone(bg)?,
            unresolved_references: c.unresolved_references,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoSymbol> for GoSymbolDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, s: &GoSymbol) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            key_canonical: bg.concat(&s.key.canonical_parts())?,
            name: s.name.budget_clone(bg)?,
            container: s.container.budget_clone(bg)?,
            qualified_name: s.qualified_name.budget_clone(bg)?,
            kind: s.kind.budget_clone(bg)?,
            start_line: s.start_line,
            end_line: s.end_line,
            header_start_byte: s.header_start_byte as u64,
            decl_start_byte: s.decl_start_byte as u64,
            decl_end_byte: s.decl_end_byte as u64,
            name_start_byte: s.name_start_byte as u64,
            name_end_byte: s.name_end_byte as u64,
            identity_stability: encode_stability_u8(s.identity_stability),
            has_parse_error: s.has_parse_error,
            fingerprint_raw: s.fingerprint.as_ref().map(|f| bg.fingerprint_storage(f)).transpose()?,
            docstring: s.docstring.budget_clone(bg)?,
            exported: s.exported,
            receiver_base_type: s.receiver_base_type.budget_clone(bg)?,
            receiver_is_pointer: s.receiver_is_pointer,
            return_type: s.return_type.budget_clone(bg)?,
            has_build_constraint: s.has_build_constraint,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoEmbedEdgeSpec> for GoEmbedEdgeSpecDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, e: &GoEmbedEdgeSpec) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            owner_name: e.owner_name.budget_clone(bg)?,
            owner_kind: e.owner_kind.budget_clone(bg)?,
            embedded_type_expr: e.embedded_type_expr.budget_clone(bg)?,
            line: e.line,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoStructFieldType> for GoStructFieldTypeDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, f: &GoStructFieldType) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            struct_name: f.struct_name.budget_clone(bg)?,
            field_name: f.field_name.budget_clone(bg)?,
            type_expr: f.type_expr.budget_clone(bg)?,
            line: f.line,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoExplicitIfaceAssertion> for GoExplicitIfaceAssertionDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, a: &GoExplicitIfaceAssertion) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            iface_expr: a.iface_expr.budget_clone(bg)?,
            impl_expr: a.impl_expr.budget_clone(bg)?,
            impl_from_new_builtin: a.impl_from_new_builtin,
            impl_type_refs: a.impl_type_refs.budget_clone(bg)?,
            line: a.line,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoTypeRefSite> for GoTypeRefSiteDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, t: &GoTypeRefSite) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            enclosing_symbol: t.enclosing_symbol.budget_clone(bg)?,
            type_expr: t.type_expr.budget_clone(bg)?,
            line: t.line,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoBodyEvent> for GoBodyEventDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, ev: &GoBodyEvent) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        match ev {
            GoBodyEvent::ScopeEnter => Self::ScopeEnter,
            GoBodyEvent::ScopeExit => Self::ScopeExit,
            GoBodyEvent::LocalBind {
                name,
                explicit_type,
                inferred_type,
                is_func_literal,
            } => Self::LocalBind {
                name: name.budget_clone(bg)?,
                explicit_type: explicit_type.budget_clone(bg)?,
                inferred_type: inferred_type.budget_clone(bg)?,
                is_func_literal: *is_func_literal,
            },
            GoBodyEvent::LocalTypeBind { name } => Self::LocalTypeBind { name: name.budget_clone(bg)? },
            GoBodyEvent::CallSite { callee_expr, line } => Self::CallSite {
                callee_expr: callee_expr.budget_clone(bg)?,
                line: *line,
            },
            GoBodyEvent::ValueRef { ident_expr, line } => Self::ValueRef {
                ident_expr: ident_expr.budget_clone(bg)?,
                line: *line,
            },
            GoBodyEvent::TypeRef { type_expr, line } => Self::TypeRef {
                type_expr: type_expr.budget_clone(bg)?,
                line: *line,
            },
            GoBodyEvent::BuiltinArgTypeBranchBegin { builtin } => Self::BuiltinArgTypeBranchBegin {
                builtin: builtin.budget_clone(bg)?,
            },
            GoBodyEvent::BuiltinArgExprBranchBegin => Self::BuiltinArgExprBranchBegin,
            GoBodyEvent::BuiltinArgBranchEnd => Self::BuiltinArgBranchEnd,
            GoBodyEvent::CallTypeArgsTypeBranchBegin { callee_expr } => {
                Self::CallTypeArgsTypeBranchBegin {
                    callee_expr: callee_expr.budget_clone(bg)?,
                }
            }
            GoBodyEvent::CallTypeArgsExprBranchBegin => Self::CallTypeArgsExprBranchBegin,
            GoBodyEvent::CallTypeArgsBranchEnd => Self::CallTypeArgsBranchEnd,
            GoBodyEvent::DirectReturnMethodCall {
                callee_fn_expr,
                method_name,
                raw_target,
                line,
            } => Self::DirectReturnMethodCall {
                callee_fn_expr: callee_fn_expr.budget_clone(bg)?,
                method_name: method_name.budget_clone(bg)?,
                raw_target: raw_target.budget_clone(bg)?,
                line: *line,
            },
            GoBodyEvent::BranchExpansionBoundHit { raw_target, line } => {
                Self::BranchExpansionBoundHit {
                    raw_target: raw_target.budget_clone(bg)?,
                    line: *line,
                }
            }
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoFunctionBodyEvents> for GoFunctionBodyEventsDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, b: &GoFunctionBodyEvents) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            enclosing_key: b.enclosing_key.budget_clone(bg)?,
            receiver_var: b.receiver_var.budget_clone(bg)?,
            receiver_base_type: b.receiver_base_type.budget_clone(bg)?,
            params: b.params.budget_clone(bg)?,
            type_params: b.type_params.budget_clone(bg)?,
            events: bg.vec(b.events.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
        }
    })
    }
}

impl crate::ir_cache::BudgetFrom<GoParsedFile> for GoParsedFileDto {
    fn budget_from(bg: &mut crate::ir_cache::CacheEncodeBudget<'_>, p: &GoParsedFile) -> Result<Self, crate::ir_cache::CompactCacheLoadError> {
        Ok({
        Self {
            rel_path: p.extraction.rel_path.budget_clone(bg)?,
            package_name: p.extraction.package_name.budget_clone(bg)?,
            package_line_span: p.extraction.package_line_span,
            module_name: p.extraction.module_name.budget_clone(bg)?,
            build_meta: crate::ir_cache::BudgetFrom::budget_from(bg, &p.extraction.build_meta)?,
            parse_status: encode_parse_status_u8(p.extraction.parse_status),
            parse_error_count: p.extraction.parse_error_count,
            imports: bg.vec(p.extraction.imports.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            symbols: bg.vec(p.extraction.symbols.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            embeds: bg.vec(p.extraction.embeds.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            struct_fields: bg.vec(p.extraction.struct_fields.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            interface_assertions: bg.vec(p.extraction.interface_assertions.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            type_refs: bg.vec(p.extraction.type_refs.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            body_events: bg.vec(p.extraction.body_events.iter(), |bg, v| crate::ir_cache::BudgetFrom::budget_from(bg, v))?,
            decl_type_params: bg.vec(p.extraction.decl_type_params.iter(), |bg, (k, v)| Ok((k.budget_clone(bg)?, v.budget_clone(bg)?)))?,
            capability: crate::ir_cache::BudgetFrom::budget_from(bg, &p.extraction.capability)?,
            content_blake3: p.content_blake3.budget_clone(bg)?,
            body_fp: p.body_fp.budget_clone(bg)?,
            file_resolution_fp: p.file_resolution_fp.budget_clone(bg)?,
            effective_manifest_fp: p.effective_manifest_fp.budget_clone(bg)?,
        }
    })
    }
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

impl<E: AsRef<[PartitionEdge]>, U: AsRef<[UnresolvedReference]>, D: DependencyKeyRows> From<&GoResolvedFile<E, U, D>> for GoResolvedFileDto {
    fn from(r: &GoResolvedFile<E, U, D>) -> Self {
        Self {
            summary: (&r.summary).into(),
            nodes: r.nodes.clone(),
            edges: r.edges.as_ref().iter().map(crate::ir_cache::IrEdgeDto::from_partition_edge).collect(),
            unresolved: r.unresolved.as_ref().iter().map(Into::into).collect(),
            forward_file_deps: r.forward_file_deps.keys().cloned().collect(),
            unresolved_waiters: r.unresolved_waiters.iter().cloned().collect(),
            probed_targets: r.probed_targets.iter().map(Into::into).collect(),
        }
    }
}

impl From<GoResolvedFileDto> for GoResolvedFile {
    fn from(d: GoResolvedFileDto) -> Self {
        Self {
            summary: d.summary.into(),
            nodes: d.nodes,
            edges: d.edges.into_iter().map(crate::ir_cache::IrEdgeDto::into_partition_edge).collect(),
            unresolved: d.unresolved.into_iter().map(Into::into).collect(),
            forward_file_deps: d.forward_file_deps.into_iter().collect(),
            unresolved_waiters: d.unresolved_waiters.into_iter().collect(),
            probed_targets: d.probed_targets.into_iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
pub(crate) mod go_native_config_observation_tests {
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
        let ws_dir = priornoesis_core::envcompat::var_os("JEV_GO_CONFIG_OBS_WORKSPACE_DIR")
            .map(PathBuf::from)
            .expect("JEV_GO_CONFIG_OBS_WORKSPACE_DIR must be set");
        let out_dir = priornoesis_core::envcompat::var_os("JEV_GO_CONFIG_OBS_OUT_DIR")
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

    pub(crate) fn test_build_v4_unbalanced_marker_parsed_payload(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        rel_path: &str,
    ) -> Vec<u8> {
        let builder = GoGraphBuilder::build_full_from_map_with_manifests(sources, manifests).unwrap();
        let mut p = builder.files[rel_path].parsed.clone();
        if let Some(fbe) = p.extraction.body_events.first_mut() {
            fbe.events.push(GoBodyEvent::BuiltinArgTypeBranchBegin {
                builtin: "new".to_string(),
            });
        }
        frame_go_payload_ver(4, crate::ir_cache::encode_rkyv(&GoParsedFileDto::from(&p)).unwrap())
    }

    pub(crate) fn test_build_v4_invalid_package_span_parsed_payload(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        rel_path: &str,
        span: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let builder = GoGraphBuilder::build_full_from_map_with_manifests(sources, manifests).unwrap();
        let mut p = builder.files[rel_path].parsed.clone();
        p.extraction.package_line_span = span;
        frame_go_payload_ver(4, crate::ir_cache::encode_rkyv(&GoParsedFileDto::from(&p)).unwrap())
    }

    pub(crate) fn test_build_v5_unbalanced_marker_parsed_payload(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        rel_path: &str,
    ) -> Vec<u8> {
        let builder = GoGraphBuilder::build_full_from_map_with_manifests(sources, manifests).unwrap();
        let mut p = builder.files[rel_path].parsed.clone();
        if let Some(fbe) = p.extraction.body_events.first_mut() {
            fbe.events.push(GoBodyEvent::BuiltinArgTypeBranchBegin {
                builtin: "new".to_string(),
            });
        }
        frame_go_payload(crate::ir_cache::encode_rkyv(&GoParsedFileDto::from(&p)).unwrap())
    }

    pub(crate) fn test_build_v5_invalid_package_span_parsed_payload(
        sources: &BTreeMap<String, Vec<u8>>,
        manifests: &BTreeMap<String, Vec<u8>>,
        rel_path: &str,
        span: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let builder = GoGraphBuilder::build_full_from_map_with_manifests(sources, manifests).unwrap();
        let mut p = builder.files[rel_path].parsed.clone();
        p.extraction.package_line_span = span;
        frame_go_payload(crate::ir_cache::encode_rkyv(&GoParsedFileDto::from(&p)).unwrap())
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

        // 4. Conflicting same-tier replace -> UnsupportedBuildConfig (D01)
        let mut mans_amb = BTreeMap::new();
        mans_amb.insert(
            "go.mod".to_string(),
            b"module example.com/amb\nreplace example.com/x => ./a\nreplace example.com/x => ./b\n".to_vec(),
        );
        let mut srcs_amb = BTreeMap::new();
        srcs_amb.insert("main.go".to_string(), b"package main\nimport \"example.com/x\"\nfunc main() {}\n".to_vec());
        let b_amb = GoGraphBuilder::build_full_from_map_with_manifests(&srcs_amb, &mans_amb).unwrap();
        assert!(b_amb.graph().unresolved_references.iter().any(|u| matches!(u.reason, UnresolvedRefReason::UnsupportedBuildConfig { .. })));
    }

    #[test]
    fn ckpt2b1_p09_precomputed_config_and_rejected_probe_controls() {
        // 1. Contradictory active workspace replaces (nested ws/go.work targeting sibling ../../shared_a & ../../shared_b)
        let mut mans = BTreeMap::from([
            ("ws/go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./mod_b\n".to_vec()),
            ("ws/mod_a/go.mod".to_string(), b"module example.com/mod_a\nreplace example.com/shared => ../../shared_a\n".to_vec()),
            ("ws/mod_b/go.mod".to_string(), b"module example.com/mod_b\nreplace example.com/shared => ../../shared_b\n".to_vec()),
            ("shared_a/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("shared_a/nested_sub/go.mod".to_string(), b"module example.com/nested\n".to_vec()),
            ("shared_b/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("standalone/go.mod".to_string(), b"module example.com/standalone\n".to_vec()),
        ]);
        let srcs = BTreeMap::from([
            ("ws/mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared\"\nfunc A() { _ = shared.Val }\n".to_vec()),
            ("ws/mod_b/b.go".to_string(), b"package b\nfunc B() {}\n".to_vec()),
            ("shared_a/s.go".to_string(), b"package shared\nconst Val = 1\n".to_vec()),
            ("shared_a/nested_sub/n.go".to_string(), b"package nested\nfunc N() {}\n".to_vec()),
            ("shared_b/s.go".to_string(), b"package shared\nconst Val = 2\n".to_vec()),
            ("standalone/st.go".to_string(), b"package standalone\nfunc St() {}\n".to_vec()),
        ]);
        let b1 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        assert!(b1.ws_model.contradictory_replace_target_errors.contains_key("shared_a"));
        assert!(b1.ws_model.contradictory_replace_target_errors.contains_key("shared_b"));
        assert_eq!(b1.graph().files["ws/mod_a/a.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
        assert_eq!(b1.graph().files["ws/mod_b/b.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
        assert_eq!(b1.graph().files["shared_a/s.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
        assert_eq!(b1.graph().files["shared_b/s.go"].resolution_completeness, IrResolutionCompleteness::ConservativeApproximate);
        // Nested standalone submodule and unrelated standalone module stay Complete
        assert_eq!(b1.graph().files["shared_a/nested_sub/n.go"].resolution_completeness, IrResolutionCompleteness::Complete);
        assert_eq!(b1.graph().files["standalone/st.go"].resolution_completeness, IrResolutionCompleteness::Complete);
        // Rejected probes & deps & waiters recorded for actual populated targets
        let entry_a = &b1.files["ws/mod_a/a.go"];
        assert!(entry_a.resolved.probed_targets.contains(&ProbedTarget {
            specifier: "example.com/shared".to_string(),
            probed_rel_path: "shared_a/s.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }));
        assert!(entry_a.resolved.probed_targets.contains(&ProbedTarget {
            specifier: "example.com/shared".to_string(),
            probed_rel_path: "shared_b/s.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }));
        assert!(entry_a.resolved.forward_file_deps.contains("shared_a/s.go"));
        assert!(entry_a.resolved.forward_file_deps.contains("shared_b/s.go"));
        assert!(entry_a.resolved.unresolved_waiters.contains("go:pkg_dir:shared_a"));
        assert!(entry_a.resolved.unresolved_waiters.contains("go:pkg_dir:shared_b"));

        // Explicit go.work override resolves contradiction -> Complete + Positive
        mans.insert("ws/go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./mod_b\nreplace example.com/shared => ../shared_a\n".to_vec());
        let b1_ok = GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &mans).unwrap();
        assert!(b1_ok.ws_model.contradictory_replace_target_errors.is_empty());
        assert_eq!(b1_ok.graph().files["shared_a/s.go"].resolution_completeness, IrResolutionCompleteness::Complete);
        assert_eq!(b1_ok.graph().files["shared_b/s.go"].resolution_completeness, IrResolutionCompleteness::Complete);
        assert!(b1_ok.files["ws/mod_a/a.go"].resolved.probed_targets.contains(&ProbedTarget {
            specifier: "example.com/shared".to_string(),
            probed_rel_path: "shared_a/s.go".to_string(),
            outcome: ProbeOutcome::Positive,
        }));

        // 2. Duplicate enrolled roots (one populated, one unpopulated) + incremental add/delete wakeups + non-fabrication
        let dup_mans = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse ./dup_a\nuse ./dup_b\nuse ./app\n".to_vec()),
            ("dup_a/go.mod".to_string(), b"module example.com/dup\n".to_vec()),
            ("dup_b/go.mod".to_string(), b"module example.com/dup\n".to_vec()),
            ("app/go.mod".to_string(), b"module example.com/app\n".to_vec()),
        ]);
        let mut dup_srcs = BTreeMap::from([
            ("dup_a/pkg/a.go".to_string(), b"package pkg\nfunc A() {}\n".to_vec()),
            ("app/main.go".to_string(), b"package main\nimport \"example.com/dup/pkg\"\nfunc main() { pkg.A() }\n".to_vec()),
        ]);
        let mut inc = GoGraphBuilder::build_full_from_map_with_manifests(&dup_srcs, &dup_mans).unwrap();
        let app_e = &inc.files["app/main.go"];
        assert!(app_e.resolved.probed_targets.contains(&ProbedTarget {
            specifier: "example.com/dup/pkg".to_string(),
            probed_rel_path: "dup_a/pkg/a.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }));
        assert_eq!(app_e.resolved.probed_targets.len(), 1, "must NOT fabricate Rejected probe for unpopulated dup_b/pkg");
        assert!(app_e.resolved.unresolved_waiters.contains("go:pkg_dir:dup_a/pkg"));
        assert!(app_e.resolved.unresolved_waiters.contains("go:pkg_dir:dup_b/pkg"));

        // Incremental add of dup_b/pkg/b.go wakes app/main.go
        let b_bytes = b"package pkg\nfunc B() {}\n".to_vec();
        dup_srcs.insert("dup_b/pkg/b.go".to_string(), b_bytes.clone());
        inc.apply_changes(
            &BTreeMap::from([("dup_b/pkg/b.go".to_string(), b_bytes)]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        let cold2 = GoGraphBuilder::build_full_from_map_with_manifests(&dup_srcs, &dup_mans).unwrap();
        assert_eq!(inc.graph(), cold2.graph());
        assert_eq!(inc.files["app/main.go"].resolved.probed_targets.len(), 2);

        // Incremental delete of dup_a/pkg/a.go wakes app/main.go
        dup_srcs.remove("dup_a/pkg/a.go");
        inc.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::from(["dup_a/pkg/a.go".to_string()]),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        let cold3 = GoGraphBuilder::build_full_from_map_with_manifests(&dup_srcs, &dup_mans).unwrap();
        assert_eq!(inc.graph(), cold3.graph());
        assert_eq!(inc.files["app/main.go"].resolved.probed_targets, vec![ProbedTarget {
            specifier: "example.com/dup/pkg".to_string(),
            probed_rel_path: "dup_b/pkg/b.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }]);

        // 3. Non-fabrication negative controls: escaping replace, remote version-qualified replace, fmt under broken go.work
        let nf_mans = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse .\nuse ../escape\nreplace example.com/vq v1.0.0 => ./vq_unpop\nreplace example.com/rem v1.0.0 => example.com/other\n".to_vec()),
            ("go.mod".to_string(), b"module example.com/root\n".to_vec()),
        ]);
        let nf_srcs = BTreeMap::from([(
            "main.go".to_string(),
            b"package main\nimport (\n\t\"fmt\"\n\t\"example.com/vq\"\n\t\"example.com/rem\"\n)\nfunc main() {}\n".to_vec(),
        )]);
        let b_nf = GoGraphBuilder::build_full_from_map_with_manifests(&nf_srcs, &nf_mans).unwrap();
        assert!(b_nf.files["main.go"].resolved.probed_targets.is_empty(), "must not fabricate Rejected probes");
        assert!(b_nf.files["main.go"].resolved.unresolved_waiters.contains("go:pkg_dir:vq_unpop"));
    }

    #[test]
    fn ckpt2b1_p09_final_superseded_and_nested_replace_eligibility_controls() {
        // Control 1: Superseded active module under contradictory replaces + unrelated scope_err
        let mut mans1 = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./mod_b\nuse ./shared_orig\n".to_vec()),
            ("mod_a/go.mod".to_string(), b"module example.com/mod_a\nreplace example.com/shared => ../shared_a\n".to_vec()),
            ("mod_b/go.mod".to_string(), b"module example.com/mod_b\nreplace example.com/shared => ../shared_b\n".to_vec()),
            ("shared_orig/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("shared_a/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("shared_b/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
        ]);
        let srcs1 = BTreeMap::from([
            ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared/pkg\"\nfunc A() { pkg.Run() }\n".to_vec()),
            ("mod_b/b.go".to_string(), b"package b\nfunc B() {}\n".to_vec()),
            ("shared_orig/pkg/orig.go".to_string(), b"package pkg\nfunc Run() {}\n".to_vec()),
            ("shared_a/pkg/a.go".to_string(), b"package pkg\nfunc Run() {}\n".to_vec()),
            ("shared_b/pkg/b.go".to_string(), b"package pkg\nfunc Run() {}\n".to_vec()),
        ]);
        let mut inc1 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs1, &mans1).unwrap();
        let entry_a1 = &inc1.files["mod_a/a.go"];
        assert!(entry_a1.resolved.probed_targets.contains(&ProbedTarget {
            specifier: "example.com/shared/pkg".to_string(),
            probed_rel_path: "shared_a/pkg/a.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }));
        assert!(entry_a1.resolved.probed_targets.contains(&ProbedTarget {
            specifier: "example.com/shared/pkg".to_string(),
            probed_rel_path: "shared_b/pkg/b.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }));
        assert!(!entry_a1.resolved.probed_targets.iter().any(|p| p.probed_rel_path.starts_with("shared_orig/")));
        assert!(!entry_a1.resolved.forward_file_deps.contains("shared_orig/pkg/orig.go"));

        // Valid replace under unrelated scope_err (use ../escape) -> still excludes superseded shared_orig
        let mut mans1_esc = mans1.clone();
        mans1_esc.insert("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./shared_orig\nuse ../escape\n".to_vec());
        let b1_esc = GoGraphBuilder::build_full_from_map_with_manifests(&srcs1, &mans1_esc).unwrap();
        let entry_esc = &b1_esc.files["mod_a/a.go"];
        assert_eq!(entry_esc.resolved.probed_targets, vec![ProbedTarget {
            specifier: "example.com/shared/pkg".to_string(),
            probed_rel_path: "shared_a/pkg/a.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }]);
        assert!(!entry_esc.resolved.forward_file_deps.contains("shared_orig/pkg/orig.go"));

        // Manifest transition: removing replaces restores Positive resolution to shared_orig
        let mod_a_clean = b"module example.com/mod_a\n".to_vec();
        let mod_b_clean = b"module example.com/mod_b\n".to_vec();
        mans1.insert("mod_a/go.mod".to_string(), mod_a_clean.clone());
        mans1.insert("mod_b/go.mod".to_string(), mod_b_clean.clone());
        inc1.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::from([
                ("mod_a/go.mod".to_string(), mod_a_clean),
                ("mod_b/go.mod".to_string(), mod_b_clean),
            ]),
            &BTreeSet::new(),
        ).unwrap();
        let cold1 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs1, &mans1).unwrap();
        assert_eq!(inc1.graph(), cold1.graph());
        assert_eq!(inc1.files["mod_a/a.go"].resolved.probed_targets, vec![ProbedTarget {
            specifier: "example.com/shared/pkg".to_string(),
            probed_rel_path: "shared_orig/pkg/orig.go".to_string(),
            outcome: ProbeOutcome::Positive,
        }]);

        // Control 2: Replacement-derived dir crossing nested go.mod boundary (rejected & valid paths)
        let mut mans2 = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./mod_b\n".to_vec()),
            ("mod_a/go.mod".to_string(), b"module example.com/mod_a\nreplace example.com/shared => ../shared_a\n".to_vec()),
            ("mod_b/go.mod".to_string(), b"module example.com/mod_b\nreplace example.com/shared => ../shared_b\n".to_vec()),
            ("shared_a/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
            ("shared_a/nested_sub/go.mod".to_string(), b"module example.com/nested\n".to_vec()),
            ("shared_b/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
        ]);
        let srcs2 = BTreeMap::from([
            ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared/nested_sub\"\nfunc A() { nested_sub.N() }\n".to_vec()),
            ("mod_b/b.go".to_string(), b"package b\nfunc B() {}\n".to_vec()),
            ("shared_a/nested_sub/n.go".to_string(), b"package nested_sub\nfunc N() {}\n".to_vec()),
            ("shared_b/nested_sub/b.go".to_string(), b"package nested_sub\nfunc N() {}\n".to_vec()),
        ]);
        let b2 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs2, &mans2).unwrap();
        let e2 = &b2.files["mod_a/a.go"];
        assert_eq!(e2.resolved.probed_targets, vec![ProbedTarget {
            specifier: "example.com/shared/nested_sub".to_string(),
            probed_rel_path: "shared_b/nested_sub/b.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }]);
        assert!(!e2.resolved.forward_file_deps.contains("shared_a/nested_sub/n.go"));
        assert!(!e2.resolved.unresolved_waiters.contains("go:pkg_dir:shared_a/nested_sub"));

        // Valid single replace => ../shared_a still cannot cross shared_a/nested_sub/go.mod
        mans2.insert("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./mod_b\nreplace example.com/shared => ./shared_a\n".to_vec());
        let mut inc2 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs2, &mans2).unwrap();
        assert!(inc2.graph().unresolved_references.iter().any(|u| {
            u.file == "mod_a/a.go"
                && u.raw_target == "example.com/shared/nested_sub"
                && u.reason == UnresolvedRefReason::ExternalOrMissingModule
        }));
        // Deleting shared_a/nested_sub/go.mod transitions ownership to shared_a -> Unique Positive
        mans2.remove("shared_a/nested_sub/go.mod");
        inc2.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::from(["shared_a/nested_sub/go.mod".to_string()]),
        ).unwrap();
        let cold2 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs2, &mans2).unwrap();
        assert_eq!(inc2.graph(), cold2.graph());
        assert_eq!(inc2.files["mod_a/a.go"].resolved.probed_targets, vec![ProbedTarget {
            specifier: "example.com/shared/nested_sub".to_string(),
            probed_rel_path: "shared_a/nested_sub/n.go".to_string(),
            outcome: ProbeOutcome::Positive,
        }]);

        // Control 3: Version-qualified-only replace alongside enrolled main module + unpopulated waiter + provider add/remove
        let mans3 = BTreeMap::from([
            ("go.work".to_string(), b"go 1.22\nuse ./mod_a\nuse ./shared_orig\n".to_vec()),
            ("mod_a/go.mod".to_string(), b"module example.com/mod_a\nreplace example.com/shared v1.0.0 => ../alt_vq\n".to_vec()),
            ("shared_orig/go.mod".to_string(), b"module example.com/shared\n".to_vec()),
        ]);
        let mut srcs3 = BTreeMap::from([
            ("mod_a/a.go".to_string(), b"package a\nimport \"example.com/shared/pkg\"\nfunc A() {}\n".to_vec()),
            ("shared_orig/pkg/orig.go".to_string(), b"package pkg\nfunc Orig() {}\n".to_vec()),
        ]);
        let mut inc3 = GoGraphBuilder::build_full_from_map_with_manifests(&srcs3, &mans3).unwrap();
        assert_eq!(inc3.files["mod_a/a.go"].resolved.probed_targets, vec![ProbedTarget {
            specifier: "example.com/shared/pkg".to_string(),
            probed_rel_path: "shared_orig/pkg/orig.go".to_string(),
            outcome: ProbeOutcome::Rejected,
        }]);
        assert!(inc3.files["mod_a/a.go"].resolved.unresolved_waiters.contains("go:pkg_dir:alt_vq/pkg"));

        let v_bytes = b"package pkg\nfunc Alt() {}\n".to_vec();
        srcs3.insert("alt_vq/pkg/v.go".to_string(), v_bytes.clone());
        inc3.apply_changes(
            &BTreeMap::from([("alt_vq/pkg/v.go".to_string(), v_bytes)]),
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        assert_eq!(inc3.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs3, &mans3).unwrap().graph());
        assert_eq!(inc3.files["mod_a/a.go"].resolved.probed_targets.len(), 2);

        srcs3.remove("alt_vq/pkg/v.go");
        inc3.apply_changes(
            &BTreeMap::new(),
            &BTreeSet::from(["alt_vq/pkg/v.go".to_string()]),
            &BTreeMap::new(),
            &BTreeSet::new(),
        ).unwrap();
        assert_eq!(inc3.graph(), GoGraphBuilder::build_full_from_map_with_manifests(&srcs3, &mans3).unwrap().graph());
        assert_eq!(inc3.files["mod_a/a.go"].resolved.probed_targets.len(), 1);
        assert!(inc3.files["mod_a/a.go"].resolved.unresolved_waiters.contains("go:pkg_dir:alt_vq/pkg"));
    }
}

#[cfg(test)]
pub(crate) fn go_waiter_fanout_fixture() -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    use std::fmt::Write;

    let mut input = String::from("package main\nimport (\n");
    let mut sources = BTreeMap::new();
    for index in 0..120 {
        writeln!(input, ". \"example.com/waiters/p{index}\"").unwrap();
        sources.insert(format!("p{index}/p.go"), b"package p\n".to_vec());
    }
    input.push_str(")\nfunc main() {\n");
    for index in 0..200 {
        writeln!(input, "miss{index}()").unwrap();
    }
    input.push_str("}\n");
    sources.insert("consumer00/main.go".to_string(), input.into_bytes());
    let manifests = BTreeMap::from([(
        "go.mod".to_string(), b"module example.com/waiters\n\ngo 1.22\n".to_vec(),
    )]);
    (sources, manifests)
}

#[cfg(test)]
mod overlay_waiter_admission_tests {
    use super::*;
    use crate::resource::ResourceBudgetConfig;

    #[test]
    fn overlay_go_dot_import_waiter_generation_parity_and_denial() {
        let (sources, manifests) = go_waiter_fanout_fixture();
        let entry = "consumer00/main.go";
        let model = GoWorkspaceModel::from_manifests(&manifests);
        let mut parser = new_go_parser();
        let parsed: BTreeMap<_, _> = sources.iter().map(|(path, bytes)| {
            (path.clone(), build_go_parsed_file(path, bytes, &model.global_manifest_fp, parser.as_mut()))
        }).collect();
        let catalog = GoPackageCatalog::from_parsed(&parsed);
        let input = &parsed[entry];
        let mut legacy = resolve_single_go_file(input, &parsed, &catalog, &model);
        let want = std::mem::take(&mut legacy.unresolved_waiters);
        assert_eq!(want.len(), 24_200);
        assert_eq!(want.iter().map(String::len).sum::<usize>(), 449_890);

        let governor = ResourceGovernor::new(ResourceBudgetConfig::default()).for_dirty_overlay();
        let mut sink = BudgetedWaiterSink::new(&governor, "").unwrap();
        let result = resolve_go_file_with_waiters(input, &parsed, &catalog, &model, &mut sink).unwrap();
        assert_eq!(result.into_unmetered(), legacy);
        sink.keys.sort_unstable_by(|a, b| a.as_slice().cmp(b.as_slice()));
        assert_eq!(sink.keys.len(), want.len());
        for (actual, expected) in sink.keys.as_slice().iter().zip(want) {
            assert_eq!(actual.as_slice(), expected.as_bytes());
        }
        let admitted = governor.ledger_snapshot();
        assert!(admitted.transient_working_bytes > 449_890);
        println!("go_waiters keys=24200 bytes=449890 ledger={admitted:?}");
        drop(sink);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);

        let governor = ResourceGovernor::new(ResourceBudgetConfig {
            max_working_buffer_bytes: 16_384, ..ResourceBudgetConfig::default()
        }).for_dirty_overlay();
        let mut sink = BudgetedWaiterSink::new(&governor, "").unwrap();
        let Err(failure) = resolve_go_file_with_waiters(input, &parsed, &catalog, &model, &mut sink) else {
            panic!("expected waiter admission to fail");
        };
        assert!(matches!(failure, ResourceBudgetError::WorkingBudgetExceeded {
            phase: "go-resolution",
            resource: "waiter-key-bytes" | "waiter-key-rows",
            ..
        }));
        assert!((1..24_200).contains(&sink.keys.len()));
        println!("go_waiter_denial partial_keys={} error={failure:?}", sink.keys.len());
        drop(sink);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
    }
}

#[cfg(test)]
fn encode_cache_row(
    p: &GoParsedFile,
    r: &GoResolvedFile<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    encode_cache_row_with_peer_filter(p, r, None)
}

#[cfg(any(test, feature = "compact-test-support"))]
fn encode_cache_row_with_peer_filter(
    p: &GoParsedFile,
    r: &GoResolvedFile<impl AsRef<[PartitionEdge]>, impl AsRef<[UnresolvedReference]>, impl DependencyKeyRows>,
    same_group_peers: Option<&BTreeSet<&str>>,
) -> Result<ExportedPartitionFile, IrCacheError> {
    let has_dot = p.extraction.imports.iter().any(|i| i.is_dot);
    let parsed_dto = GoParsedFileDto::from(p);
    let mut resolved_dto = GoResolvedFileDto::from(r);
    if let Some(peers) = same_group_peers {
        resolved_dto
            .forward_file_deps
            .retain(|dep| !peers.contains(dep.as_str()));
    }
    let explicit_deps: BTreeSet<String> = resolved_dto.forward_file_deps.iter().cloned().collect();
    Ok(ExportedPartitionFile {
        rel_path: p.extraction.rel_path.clone(),
        partition: "go",
        content_blake3: p.content_blake3.clone(),
        body_fp: p.body_fp.clone(),
        file_resolution_fp: p.file_resolution_fp.clone(),
        resolution_fp: r.summary.resolution_fp.clone(),
        resolution_completeness: completeness_str(r.summary.resolution_completeness),
        parse_status: p.extraction.parse_status.as_str().to_string(),
        parse_error_count: p.extraction.parse_error_count,
        has_wildcard_import: has_dot,
        parsed_payload: frame_go_payload(crate::ir_cache::encode_rkyv(&parsed_dto)?),
        resolved_payload: frame_go_payload(crate::ir_cache::encode_rkyv(&resolved_dto)?),
        forward_file_deps: explicit_deps,
        dep_group: go_dep_group(p),
        unresolved_waiter_keys: r.unresolved_waiters.clone(),
    })
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::{FileExportSummaries, SummaryCapacity};
    use crate::ir::GoFileOwnershipMeta;
    use crate::ir_cache::CacheRowVisitor;
    use crate::partition_driver::{
        add_work, admit_partition_index, admit_working_set, compact_error, DependencySink,
        LanguagePartitionDriver, SourceBatch, SourceBatches,
        RESOLVER_ROW_WIDTH,
    };
    use crate::publish::PublishError;
    use crate::resource::AdmissionGuard;
    use crate::workspace_ir::PartitionKind;

    pub(crate) struct GoPartitionDriver {
        parser: Option<Parser>,
        exports: FileExportSummaries<GoParsedFile>,
        workspace: Option<(GoWorkspaceModel, AdmissionGuard)>,
        declaration_bytes: usize,
        path_bytes: usize,
    }

    impl Default for GoPartitionDriver {
        fn default() -> Self {
            Self {
                parser: new_go_parser(),
                exports: FileExportSummaries::default(),
                workspace: None,
                declaration_bytes: 0,
                path_bytes: 0,
            }
        }
    }

    struct CompactGoResolver<'a> {
        waiters: BudgetedWaiterSink<'a>,
    }

    impl GoWaiterSink for CompactGoResolver<'_> {
        const GROUPED: bool = true;

        fn record(&mut self, parts: &[&str]) -> Result<(), ResourceBudgetError> {
            self.waiters.record(parts)
        }

        fn row_governor(&self) -> Option<&ResourceGovernor> {
            Some(self.waiters.governor)
        }
    }

    fn summary_capacity(parsed: &GoParsedFile) -> Result<SummaryCapacity, ResourceBudgetError> {
        let ext = &parsed.extraction;
        let mut bytes = SummaryCapacity::default();
        bytes.texts([
            &parsed.content_blake3, &parsed.body_fp, &parsed.file_resolution_fp,
            &parsed.effective_manifest_fp, &ext.rel_path, &ext.package_name, &ext.module_name,
            &ext.capability.language, &ext.capability.parse_status, &ext.capability.symbol_resolution,
            &ext.capability.call_graph,
        ])?;
        bytes.strings(&ext.build_meta.build_constraints)?;
        bytes.strings(&ext.build_meta.filename_tags)?;
        bytes.rows(&ext.imports)?;
        for import in &ext.imports {
            bytes.text(&import.path)?;
            bytes.texts(&import.alias)?;
        }
        bytes.rows(&ext.symbols)?;
        for symbol in &ext.symbols {
            bytes.key(&symbol.key)?;
            bytes.texts([&symbol.name, &symbol.qualified_name, &symbol.kind])?;
            bytes.texts(symbol.container.iter().chain(&symbol.receiver_base_type).chain(&symbol.return_type))?;
            bytes.fingerprint(&symbol.fingerprint)?;
        }
        bytes.rows(&ext.embeds)?;
        for embed in &ext.embeds {
            bytes.texts([&embed.owner_name, &embed.owner_kind, &embed.embedded_type_expr])?;
        }
        bytes.rows(&ext.struct_fields)?;
        for field in &ext.struct_fields {
            bytes.texts([&field.struct_name, &field.field_name, &field.type_expr])?;
        }
        Ok(bytes)
    }

    impl GoPartitionDriver {
        fn parse(
            &mut self, batch: &SourceBatch<'_>, scratch: &mut crate::partition_driver::RustBatchScratch,
        ) -> Result<GoParsedFile, ResourceBudgetError> {
            let model = &self.workspace.as_ref().expect("manifests read before Go files").0;
            let extraction = crate::go_lang::extract_go_file_with_scratch(
                &batch.entry.rel_path, batch.bytes(), self.parser.as_mut(), scratch,
            )?;
            if let Some(parser) = self.parser.as_mut() {
                parser.reset();
            }
            let (content_blake3, body_fp, file_resolution_fp) =
                compute_go_fps(&extraction, batch.bytes(), &model.global_manifest_fp);
            Ok(GoParsedFile {
                extraction,
                content_blake3,
                body_fp,
                file_resolution_fp,
                effective_manifest_fp: model.global_manifest_fp.clone(),
            })
        }

        fn load_workspace(
            &mut self, sources: &SourceBatches<'_>, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            const RESOURCE: &str = "go-manifest-topology";
            let entries = sources.inventory.manifest_entries.iter()
                .filter(|entry| is_go_manifest(&entry.rel_path));
            let mut inputs = gov.budgeted_vec(
                CapacityClass::TransientWorking, "compact-builder", RESOURCE,
            )?;
            let mut bytes = 0;
            let mut workspaces = 0;
            for entry in entries {
                let input = sources.read_manifest_batch(entry, gov)?;
                let path_bytes = add_work(entry.rel_path.len(), 128, RESOURCE)?;
                bytes = add_work(bytes, add_work(path_bytes, input.bytes().len(), RESOURCE)?, RESOURCE)?;
                workspaces += usize::from(entry.rel_path.ends_with("go.work"));
                inputs.try_push(input)?;
            }
            // Each go.work may retain a view of replacements from enrolled
            // modules. The raw inventory buffers drop after topology creation.
            let model = admit_partition_index(gov, RESOURCE, &[
                (8, bytes), (workspaces, bytes),
            ])?;
            let _parse = admit_working_set(gov, RESOURCE, &[(4, bytes)])?;
            let workspace = GoWorkspaceModel::from_manifest_entries(
                inputs.iter().map(|batch| (batch.entry.rel_path.as_str(), batch.bytes())),
            );
            self.workspace = Some((workspace, model));
            Ok(())
        }

        fn install_groups(
            &self, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut order = gov.budgeted_vec_with_capacity(self.exports.len(),
                CapacityClass::TransientWorking, "compact-builder", "go-package-order")?;
            for (path, parsed) in self.exports.iter() {
                let ext = &parsed.extraction;
                if ext.package_name.is_empty() {
                    continue;
                }
                let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
                // This order matches GoPackageCatalog::from_parsed.
                let role = if ext.build_meta.is_external_test_pkg { 2 }
                    else if ext.build_meta.is_test_file { 1 } else { 0 };
                order.try_push(((dir, ext.package_name.as_str()), role, sink.file_id(path).map_err(compact_error)?))?;
            }
            order.sort_unstable_by(Ord::cmp);
            let mut members = gov.budgeted_vec(
                CapacityClass::TransientWorking, "compact-builder", "go-package-members",
            )?;
            for group in order.as_slice().chunk_by(|a, b| a.0 == b.0) {
                members.clear();
                for &(_, _, file) in group {
                    members.try_push(file)?;
                }
                let ((dir, package), _, _) = group[0];
                let white = group.partition_point(|(_, role, _)| *role < 1);
                let black = group.partition_point(|(_, role, _)| *role < 2);
                let (non_test, test) = members.as_slice().split_at(white);
                let (white_box, black_box) = test.split_at(black - white);
                sink.install_go_group(dir, package, non_test, white_box, black_box, gov)
                    .map_err(compact_error)?;
            }
            Ok(())
        }

        fn largest_path_cohort(catalog: &GoPackageCatalog) -> Result<usize, ResourceBudgetError> {
            const RESOURCE: &str = "go-resolver-collections";
            fn bytes<'a>(mut paths: impl Iterator<Item = &'a String>) -> Result<usize, ResourceBudgetError> {
                paths.try_fold(0, |total, path| add_work(total, path.len() + 96, RESOURCE))
            }

            let mut maximum = 0;
            for (key, paths) in &catalog.white_box_test_files {
                let non_test = catalog.non_test_files.get(key).into_iter().flatten();
                maximum = maximum.max(bytes(paths.iter().chain(non_test))?);
            }
            for paths in catalog.black_box_test_files.values() {
                maximum = maximum.max(bytes(paths.iter())?);
            }
            // An import may consider every non-test package in its directory,
            // while a same-package query only adds that package's white-box files.
            for (dir, packages) in &catalog.dir_pkgs {
                let imported = packages.iter()
                    .filter_map(|package| catalog.non_test_files.get(&(dir.clone(), package.clone())))
                    .flatten();
                maximum = maximum.max(bytes(imported)?);
            }
            Ok(maximum)
        }

        fn admit_resolver(
            &self, parsed: &GoParsedFile, source_bytes: usize, cohort_bytes: usize,
            gov: &mut ResourceGovernor,
        ) -> Result<AdmissionGuard, ResourceBudgetError> {
            const RESOURCE: &str = "go-resolver-collections";
            // A binding can own a package cohort copy only when its type
            // text names a type (or a call whose return type is resolved):
            // typeless locals take DynamicOrUnknown, which owns no cohort.
            // extract_named_type_ref_allow_predeclared is the resolver's
            // own first gate, so text it rejects cannot resolve either.
            fn type_may_own_cohort(type_text: &str) -> bool {
                let text = type_text.trim();
                if let Some(callee) = text.strip_prefix("__call_ret__:") {
                    return !callee.trim().is_empty();
                }
                crate::go_lang::borrowed_named_type_ref_allow_predeclared(text).is_some()
            }
            let ext = &parsed.extraction;
            let mut locals = 0;
            let mut cohort_copies = 0;
            for body in &ext.body_events {
                let mut bindings = 0;
                let mut copies = 0;
                if body.receiver_var.is_some() && body.receiver_base_type.is_some() {
                    bindings = add_work(bindings, 1, RESOURCE)?;
                    copies = add_work(copies, 1, RESOURCE)?;
                }
                for (_, ptype) in &body.params {
                    bindings = add_work(bindings, 1, RESOURCE)?;
                    if type_may_own_cohort(ptype) {
                        copies = add_work(copies, 1, RESOURCE)?;
                    }
                }
                for event in &body.events {
                    match event {
                        GoBodyEvent::LocalBind { explicit_type, inferred_type, .. } => {
                            bindings = add_work(bindings, 1, RESOURCE)?;
                            let carries_type = explicit_type.as_deref().or(inferred_type.as_deref());
                            if carries_type.is_some_and(type_may_own_cohort) {
                                copies = add_work(copies, 1, RESOURCE)?;
                            }
                        }
                        GoBodyEvent::LocalTypeBind { .. } => {
                            bindings = add_work(bindings, 1, RESOURCE)?;
                        }
                        _ => {}
                    }
                }
                locals = locals.max(bindings);
                cohort_copies = cohort_copies.max(copies);
            }
            // Borrowed package data is covered by the reusable envelope
            // (retained same-package list plus transient lookup clones).
            // Actual per-alias file-list storage keeps its cohort term.
            // Genuine simultaneous cohort copies are charged only for
            // bindings that may resolve to a named type; typeless locals
            // and type shadows charge binding storage only. Locals drop
            // between callables, and retained output is charged from the
            // edges and diagnostic payloads themselves.
            admit_working_set(gov, RESOURCE, &[
                (4, source_bytes), (2, self.declaration_bytes), (4, self.path_bytes),
                (ext.imports.len(), cohort_bytes), (locals, RESOLVER_ROW_WIDTH),
                (cohort_copies, cohort_bytes), (4, cohort_bytes),
                (ext.symbols.len(), RESOLVER_ROW_WIDTH),
            ])
        }
    }

    /// Governed Go cache row. Metadata (including the package dependency
    /// group), the parsed payload, sorted declaration nodes and the resolved
    /// payload are each admitted before allocation.
    fn encode_cache_row_admitted(
        p: &GoParsedFile, r: &CompactGoResolution, waiters: &BudgetedWaiterSink<'_>,
        gov: &mut ResourceGovernor,
    ) -> CacheBudgetResult<crate::ir_cache::AdmittedCacheRow> {
        type Budget<'g> = crate::ir_cache::CacheEncodeBudget<'g>;
        let header = {
            let mut header = [0u8; GO_IR_HEADER_LEN];
            header[..8].copy_from_slice(GO_IR_BLOB_MAGIC);
            header[8..12].copy_from_slice(&GO_SEMANTICS_COMPAT_VER.to_le_bytes());
            header
        };
        let waiter_keys = || waiters.keys.iter().map(|key| {
            let key = std::str::from_utf8(key.as_slice()).expect("validated waiter fragments");
            key.strip_prefix("go:").expect("workspace waiter prefix")
        });
        let mut meta = Budget::new(gov, "go-cache-row-meta")?;
        let rel_path = meta.string(&p.extraction.rel_path)?;
        let content_blake3 = meta.string(&p.content_blake3)?;
        let body_fp = meta.string(&p.body_fp)?;
        let file_resolution_fp = meta.string(&p.file_resolution_fp)?;
        let resolution_fp = meta.string(&r.summary.resolution_fp)?;
        let parse_status = meta.string(p.extraction.parse_status.as_str())?;
        let forward_file_deps = meta.tree_set(r.forward_file_deps.keys().map(String::as_str))?;
        let unresolved_waiter_keys =
            meta.tree_set(r.unresolved_waiters.iter().map(String::as_str).chain(waiter_keys()))?;
        let dep_group = if p.extraction.package_name.is_empty() {
            None
        } else {
            let dir = p.extraction.rel_path.rsplit_once('/').map_or("", |(d, _)| d);
            let role = CachedGoRole::from_metadata(&p.extraction.build_meta).as_str();
            meta.admit(std::mem::size_of::<priornoesis_storage::CachedDepGroupRow>())?;
            Some(priornoesis_storage::CachedDepGroupRow {
                rel_path: meta.string(&p.extraction.rel_path)?,
                group_kind: meta.string("go_pkg")?,
                group_key: meta.concat(&[dir, "\0", &p.extraction.package_name])?,
                role: meta.string(role)?,
            })
        };
        let meta_guard = meta.into_guard();

        let mut bg = Budget::new(gov, "go-cache-parsed-dto")?;
        let parsed_dto: GoParsedFileDto = crate::ir_cache::BudgetFrom::budget_from(&mut bg, p)?;
        let parsed = bg.encode(&parsed_dto, &header);
        drop(parsed_dto);
        drop(bg);
        let (parsed_payload, parsed_guard) = parsed?;

        let mut bg = Budget::new(gov, "go-cache-resolved-dto")?;
        let path = &p.extraction.rel_path;
        let sources = std::iter::once(None).chain(p.extraction.symbols.iter().map(Some));
        let mut nodes = bg.vec_counted(p.extraction.symbols.len() + 1, sources, |bg, symbol| {
            let key = match symbol {
                Some(symbol) => bg.concat(&symbol.key.canonical_parts())?,
                None => bg.concat(&[path, "::<module>#module"])?,
            };
            let fingerprint = symbol
                .and_then(|symbol| symbol.fingerprint.as_ref())
                .map(|value| bg.fingerprint_storage(value))
                .transpose()?;
            let node = bg.node_fields(path, go_node_fields(p, &key, symbol, fingerprint.as_deref()))?;
            let temporaries = key.len() + fingerprint.as_ref().map_or(0, String::len);
            drop(key);
            drop(fingerprint);
            bg.release(temporaries);
            Ok(node)
        })?;
        // Stable merge sort scratch never exceeds the slice length.
        let sort_scratch = nodes.len() * std::mem::size_of::<IrNodeDto>();
        bg.admit(sort_scratch)?;
        nodes.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
        bg.release(sort_scratch);
        let resolved_dto = GoResolvedFileDto {
            summary: bg.summary(&r.summary)?,
            nodes,
            edges: bg.vec(r.edges.as_ref().iter(), |bg, e| bg.edge(e))?,
            unresolved: bg.vec(r.unresolved.as_ref().iter(), |bg, u| bg.unresolved(u))?,
            forward_file_deps: bg.vec_counted(r.forward_file_deps.keys().count(), r.forward_file_deps.keys(), |bg, d| bg.string(d))?,
            unresolved_waiters: bg.vec(unresolved_waiter_keys.iter(), |bg, w| bg.string(w))?,
            probed_targets: bg.vec(r.probed_targets.iter(), |bg, t| bg.probed_target(t))?,
        };
        let resolved = bg.encode(&resolved_dto, &header);
        drop(resolved_dto);
        drop(bg);
        let (resolved_payload, resolved_guard) = resolved?;
        crate::ir_cache::AdmittedCacheRow::new(
            ExportedPartitionFile {
                rel_path,
                partition: "go",
                content_blake3,
                body_fp,
                file_resolution_fp,
                resolution_fp,
                resolution_completeness: completeness_str(r.summary.resolution_completeness),
                parse_status,
                parse_error_count: p.extraction.parse_error_count,
                has_wildcard_import: p.extraction.imports.iter().any(|i| i.is_dot),
                parsed_payload,
                resolved_payload,
                forward_file_deps,
                dep_group,
                unresolved_waiter_keys,
            },
            parsed_guard,
            resolved_guard,
            meta_guard,
        )
    }

    #[cfg(test)]
    fn add_go_cache_relationships(
        parsed: &GoParsedFile, waiters: &BudgetedWaiterSink<'_>,
        resolved: &mut CompactGoResolution,
    ) -> Result<(), ResourceBudgetError> {
        resolved.nodes = go_declaration_nodes(parsed).collect();
        let _order = admit_working_set(
            &mut waiters.governor.clone(), "go-cache-node-order",
            &[(resolved.nodes.len(), std::mem::size_of::<IrNodeDto>())],
        )?;
        resolved.nodes.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
        for key in waiters.keys.iter() {
            let key = std::str::from_utf8(key.as_slice()).expect("validated waiter fragments");
            let raw = key.strip_prefix("go:").expect("workspace waiter prefix");
            resolved.unresolved_waiters.insert(raw.to_owned());
        }
        Ok(())
    }

    fn insert_go_summary(
        driver: &mut GoPartitionDriver, mut parsed: GoParsedFile, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let ext = &mut parsed.extraction;
        ext.body_events = Vec::new();
        ext.type_refs = Vec::new();
        ext.interface_assertions = Vec::new();
        ext.decl_type_params = BTreeMap::new();
        for symbol in &mut ext.symbols {
            symbol.docstring = None;
        }
        let capacity = summary_capacity(&parsed)?;
        driver.declaration_bytes = add_work(driver.declaration_bytes, capacity.bytes(), "go-declaration-index")?;
        let row = add_work(parsed.extraction.rel_path.len(), 96, "go-declaration-index")?;
        driver.path_bytes = add_work(driver.path_bytes, row, "go-declaration-index")?;
        driver.exports.insert(parsed, |row| std::borrow::Cow::Borrowed(row.extraction.rel_path.as_str()), capacity, gov)
    }

    pub(crate) fn resolve_cached_go_edits(
        rows: &mut Vec<HydratedPartitionFile>, batches: &SourceBatches<'_>, manifest_changed: bool,
        limits: priornoesis_storage::IrCacheLimits, gov: &mut ResourceGovernor,
    ) -> Result<(usize, usize), crate::ir_cache::CompactCacheLoadError> {
        use crate::dep_store::{CompactFileId, DependencyStore, FileBitSet, GenerationFileReconciliation};
        use crate::ir_cache::cache_reconcile_error;
        use std::mem::size_of;

        let previous = crate::ir_cache::rebuild_partition_rows(rows, batches, crate::workspace_ir::PartitionKind::Go);
        let mut paths_capacity = SummaryCapacity::default();
        for row in &previous {
            paths_capacity.add(row.rel_path.len())?;
        }
        for entry in batches.entries(PartitionKind::Go) {
            paths_capacity.add(entry.rel_path.len())?;
        }
        let _plan = admit_working_set(gov, "go-cache-edit-plan", &[
            (previous.len(), size_of::<&str>() + 384),
            (batches.entries(PartitionKind::Go).count(), size_of::<HydratedPartitionFile>()
                + size_of::<(Vec<u8>, AdmissionGuard)>() + 512),
            (4, paths_capacity.bytes()),
        ])?;
        let mut driver = GoPartitionDriver::default();
        driver.load_workspace(batches, gov)?;
        let entries: Vec<_> = batches.entries(PartitionKind::Go).collect();
        let old_paths: Vec<_> = previous.iter().map(|row| row.rel_path.as_str()).collect();
        let paths: Vec<_> = entries.iter().map(|entry| entry.rel_path.as_str()).collect();
        let namespace = GenerationFileReconciliation::from_sorted_canonical_paths(&old_paths, &paths, gov)
            .map_err(cache_reconcile_error)?;
        let mut reachable = FileBitSet::new(namespace.shared_count(), gov)?;
        for shared in 0..namespace.shared_count() {
            reachable.set(shared);
        }
        let old_id = |idx| namespace.old_to_shared(CompactFileId(idx as u32)).expect("bound old Go path");
        let new_id = |idx| namespace.new_to_shared(CompactFileId(idx as u32)).expect("bound current Go path");
        let current_index = |shared| namespace.shared_to_new(shared).map(|file| file.0 as usize);
        let mut old_members = gov.budgeted_vec_with_capacity(
            previous.len(), CapacityClass::TransientWorking, "go-cache-edit-plan", "old-package-members",
        )?;
        let mut group_text = admit_working_set(gov, "go-cache-group-metadata", &[])?;
        let mut trigger_memory = admit_working_set(gov, "go-cache-waiter-triggers", &[])?;
        let mut approximate_before = BTreeSet::new();
        let mut approximate = BTreeSet::new();
        let mut seeds = BTreeSet::new();
        let mut affected_groups = BTreeSet::new();
        let mut affected_dirs = BTreeSet::new();
        let mut waiter_triggers = BTreeSet::new();
        let mut edits = BTreeMap::new();
        let mut dirty = BTreeSet::new();
        let mut decoded = 0;
        for (idx, row) in previous.iter().enumerate() {
            let ((parsed, _), _file_guard) =
                decode_verified_go_file_admitted(row, limits, &mut decoded, gov)?;
            let pkg = &parsed.extraction.package_name;
            group_text.absorb(admit_working_set(gov, "go-cache-group-metadata", &[(1, pkg.len())])?);
            old_members.try_push((pkg.clone(), CachedGoRole::from_metadata(&parsed.extraction.build_meta)))?;
            let shared = old_id(idx);
            if row.resolution_completeness == "conservative_approximate" {
                approximate_before.insert(shared);
            }
            if let Ok(current) = paths.binary_search(&row.rel_path.as_str()) {
                let mut digest = [0; 32];
                if hex::decode_to_slice(&row.content_blake3, &mut digest).is_ok()
                    && digest == entries[current].content_blake3
                {
                    insert_go_summary(&mut driver, parsed, gov)?;
                }
            } else {
                let dir = go_dir_of(&row.rel_path);
                trigger_memory.absorb(admit_working_set(gov, "go-cache-waiter-triggers", &[
                    (5, dir.len()), (2, pkg.len()), (1, 384),
                ])?);
                affected_groups.insert((dir.clone(), pkg.clone()));
                waiter_triggers.insert(format!("go:pkg_dir:{dir}"));
                affected_dirs.insert(dir);
                seeds.insert(shared);
                if approximate_before.contains(&shared) {
                    approximate.insert(shared);
                }
            }
        }
        for (idx, entry) in entries.into_iter().enumerate() {
            if driver.exports.get(&entry.rel_path).is_some() {
                continue;
            }
            let batch = batches.read_batch(entry, gov)?;
            let mut scratch = batch.rust_scratch(gov)?;
            let parsed = driver.parse(&batch, &mut scratch)?;
            let model = &driver.workspace.as_ref().expect("Go workspace loaded").0;
            let old = old_paths.binary_search(&entry.rel_path.as_str()).ok();
            let shared = new_id(idx);
            let dir = go_dir_of(&entry.rel_path);
            let surface_changed = old.is_none_or(|idx| previous[idx].file_resolution_fp != parsed.file_resolution_fp);
            if surface_changed {
                let pkg = &parsed.extraction.package_name;
                let mut aliases = SummaryCapacity::default();
                let mut alias_count = 1;
                if let Some(module) = model.nearest_mod_for_dir(&dir) {
                    aliases.add(module.module_path.len())?;
                }
                for rule in model.works.iter().flat_map(|item| &item.replaces)
                    .chain(model.mods_by_dir.values().flat_map(|item| &item.replaces))
                {
                    aliases.add(rule.old_module.len())?;
                    aliases.add(rule.target_rel.len())?;
                    alias_count = add_work(alias_count, 1, "go-cache-waiter-triggers")?;
                }
                let alias_row = add_work(dir.len(), 128, "go-cache-waiter-triggers")?;
                for symbol in &parsed.extraction.symbols {
                    let width = add_work(alias_row, symbol.name.len(), "go-cache-waiter-triggers")?;
                    trigger_memory.absorb(admit_working_set(gov, "go-cache-waiter-triggers", &[
                        (alias_count, width), (1, aliases.bytes()),
                    ])?);
                }
                trigger_memory.absorb(admit_working_set(gov, "go-cache-waiter-triggers", &[
                    (2, aliases.bytes()), (alias_count, alias_row), (4, dir.len()), (3, pkg.len()), (1, 384),
                ])?);
                affected_groups.insert((dir.clone(), pkg.clone()));
                affected_dirs.insert(dir.clone());
                if let Some(old) = old {
                    affected_groups.insert((dir.clone(), old_members.as_slice()[old].0.clone()));
                    seeds.insert(shared);
                }
                go_provider_waiter_triggers(&mut waiter_triggers, model, &dir, &parsed);
            }
            if approximate_before.contains(&shared) || parsed.extraction.parse_status != GoParseStatus::Ok
                || parsed.extraction.imports.iter().any(|item| item.is_dot)
                || model.effective_config_limitation(&dir).is_some()
            {
                seeds.insert(shared);
                approximate.insert(shared);
            }
            let (payload, guard) = {
                let mut bg = crate::ir_cache::CacheEncodeBudget::new(gov, "go-cache-parsed-dto")?;
                let dto: GoParsedFileDto = crate::ir_cache::BudgetFrom::budget_from(&mut bg, &parsed)?;
                let mut header = [0u8; GO_IR_HEADER_LEN];
                header[..8].copy_from_slice(GO_IR_BLOB_MAGIC);
                header[8..12].copy_from_slice(&GO_SEMANTICS_COMPAT_VER.to_le_bytes());
                let encoded = bg.encode(&dto, &header);
                drop(dto);
                drop(bg);
                encoded?
            };
            edits.insert(idx, (payload, guard));
            dirty.insert(idx);
            insert_go_summary(&mut driver, parsed, gov)?;
        }
        for (idx, row) in previous.iter().enumerate() {
            let shared = old_id(idx);
            if affected_dirs.contains(&go_dir_of(&row.rel_path)) {
                seeds.insert(shared);
            }
            if row.expected_waiter_keys.iter().any(|key| waiter_triggers.contains(key)) {
                dirty.extend(current_index(shared));
            }
        }
        for (idx, &path) in paths.iter().enumerate() {
            let package = &driver.exports.get(path).expect("cached Go file retained").extraction.package_name;
            if manifest_changed || affected_groups.contains(&(go_dir_of(path), package.clone())) {
                dirty.insert(idx);
            }
        }
        drop(affected_groups);
        drop(affected_dirs);
        drop(waiter_triggers);
        drop(trigger_memory);
        let before = go_cached_dependency_store(&previous, old_members.as_slice(), gov)?;
        drop(old_members);
        drop(group_text);
        let empty = DependencyStore::new_for_canonical_paths(paths.iter().copied(), gov)
            .map_err(cache_reconcile_error)?;
        let expand = |other: &DependencyStore, points: &BTreeSet<u32>| {
            let points: Vec<_> = points.iter().copied().collect();
            DependencyStore::expand_transitive_dependents_union(
                &before, other, &namespace, &points, &reachable, namespace.shared_count(),
            ).map_err(cache_reconcile_error)
        };
        dirty.extend(expand(&empty, &seeds)?.iter().filter_map(|&id| current_index(id)));
        drop(empty);
        drop(old_paths);
        let mut previous = previous.into_iter().peekable();
        for &path in &paths {
            while previous.peek().is_some_and(|row| row.rel_path.as_str() < path) {
                previous.next();
            }
            rows.push(previous.next_if(|row| row.rel_path == path)
                .unwrap_or_else(|| HydratedPartitionFile::pending(path.to_owned(), PartitionKind::Go)));
        }
        drop(previous);

        let _catalog = admit_partition_index(gov, "go-package-catalog", &[(4, driver.path_bytes)])?;
        let catalog = GoPackageCatalog::from_parsed(&driver.exports);
        let cohort = GoPartitionDriver::largest_path_cohort(&catalog)?;
        let model = &driver.workspace.as_ref().expect("Go workspace loaded").0;
        let waiter_governor = gov.clone();
        let mut member_capacity = SummaryCapacity::default();
        for file in driver.exports.iter().map(|(_, file)| file) {
            member_capacity.add(file.extraction.package_name.len())?;
        }
        let _members = admit_working_set(gov, "go-cache-group-metadata", &[
            (paths.len(), size_of::<(String, CachedGoRole)>()), (1, member_capacity.bytes()),
        ])?;
        let members: Vec<_> = driver.exports.iter().map(|(_, file)| file).map(|file| (
            file.extraction.package_name.clone(), CachedGoRole::from_metadata(&file.extraction.build_meta),
        )).collect();
        let parsed_count = edits.len();
        let mut resolved = BTreeSet::new();
        loop {
            let wave: BTreeSet<_> = dirty.difference(&resolved).copied().collect();
            if wave.is_empty() {
                break;
            }
            for &idx in &wave {
                let row = &mut rows[idx];
                let edit = edits.remove(&idx);
                let (mut parsed, payload_len, _parsed_guard) = if let Some((payload, _hold)) = edit.as_ref() {
                    let total = limits.max_total_hydrated_bytes.max(payload.len());
                    let mut decoded = 0;
                    check_framed_budget(payload.len(), usize::MAX, total, &mut decoded)?;
                    let (parsed, decode) = decode_go_parsed_admitted(
                        &payload[GO_IR_HEADER_LEN..], usize::MAX, total, &mut decoded, gov, true,
                    )?;
                    (parsed, payload.len(), decode)
                } else {
                    let parsed_bytes = row.parsed_payload_admitted(limits, gov)?;
                    let total = limits.max_total_hydrated_bytes.max(parsed_bytes.len());
                    let mut decoded = 0;
                    check_framed_budget(parsed_bytes.len(), limits.max_blob_bytes, total, &mut decoded)?;
                    let (parsed, decode) = decode_go_parsed_admitted(
                        &parsed_bytes[GO_IR_HEADER_LEN..], limits.max_blob_bytes, total, &mut decoded, gov, false,
                    )?;
                    (parsed, parsed_bytes.len(), decode)
                };
                if manifest_changed {
                    parsed.effective_manifest_fp.clone_from(&model.global_manifest_fp);
                    parsed.file_resolution_fp = compute_go_resolution_fp(&parsed.extraction, &model.global_manifest_fp);
                }
                let _resolution = driver.admit_resolver(&parsed, payload_len, cohort, gov)?;

                let mut resolver = CompactGoResolver {
                    waiters: BudgetedWaiterSink::new(&waiter_governor, "go:")?,

                };
                let next = resolve_go_file_with_waiters(
                    &parsed, &driver.exports, &catalog, model, &mut resolver,
                )?;
                let shared = new_id(idx);
                if approximate_before.contains(&shared)
                    || next.summary.resolution_completeness == IrResolutionCompleteness::ConservativeApproximate
                {
                    approximate.insert(shared);
                }
                *row = encode_cache_row_admitted(&parsed, &next, &resolver.waiters, gov)?.into_hydrated(gov)?;
            }
            resolved.extend(wave);
            if !approximate.is_empty() {
                let current = go_cached_dependency_store(rows, &members, gov)?;
                dirty.extend(expand(&current, &approximate)?.iter().filter_map(|&id| current_index(id)));
            }
        }
        Ok((parsed_count, resolved.len()))
    }

    impl LanguagePartitionDriver for GoPartitionDriver {
        fn kind(&self) -> PartitionKind {
            PartitionKind::Go
        }

        fn extract_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            if batches.entries(self.kind()).next().is_none() {
                return Ok(());
            }
            self.load_workspace(batches, gov)?;
            batches.process(self.kind(), gov, |batch, gov| self.extract_batch(batch, sink, gov))
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink,
            gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let parsed = self.parse(batch, &mut scratch)?;
            let ext = &parsed.extraction;
            let summary = crate::partition_driver::declaration_file(&ext.rel_path, &ext.module_name, &parsed.body_fp);
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            sink.emit_go_ownership(file, &GoFileOwnershipMeta {
                declared_package: ext.package_name.clone(),
                is_test_file: ext.build_meta.is_test_file,
                has_build_constraint: ext.build_meta.has_build_constraint,
            }, gov).map_err(compact_error)?;
            let ext = &parsed.extraction;
            crate::partition_driver::visit_keyed_declarations(
                &ext.rel_path, &ext.symbols, |symbol| &symbol.key, gov,
                |key, symbol, gov| {
                    let fingerprint = symbol.and_then(|symbol| symbol.fingerprint.as_ref())
                        .map(|value| value.as_storage_string());
                    let fields = go_node_fields(&parsed, key, symbol, fingerprint.as_deref());
                    sink.emit_node_fields(file, key, fields, gov).map_err(compact_error)
                },
            )?;
            insert_go_summary(self, parsed, gov)?;
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
            mut cache_rows: Option<CacheRowVisitor<'_>>,
        ) -> Result<(), PublishError> {
            if self.workspace.is_none() {
                return Ok(());
            }
            self.install_groups(sink, gov)?;
            let exports = std::mem::take(&mut self.exports);
            let _catalog = admit_partition_index(gov, "go-package-catalog", &[(4, self.path_bytes)])?;
            let catalog = GoPackageCatalog::from_parsed(&exports);
            let cohort_bytes = Self::largest_path_cohort(&catalog)?;
            let waiter_governor = gov.clone();
            let kind = self.kind();
            batches.process(kind, gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let parsed = self.parse(batch, &mut scratch)?;
                let _resolution = self.admit_resolver(&parsed, batch.bytes().len(), cohort_bytes, gov)?;

                // The workspace-level prefix is admitted before the first key
                // copy, just as it is in the S2D waiter vertical.
                let mut resolver = CompactGoResolver {
                    waiters: BudgetedWaiterSink::new(&waiter_governor, "go:")?,

                };
                let model = &self.workspace.as_ref().expect("Go topology loaded").0;
                let resolved = resolve_go_file_with_waiters(&parsed, &exports, &catalog, model, &mut resolver)?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                for edge in resolved.edges.iter() {
                    sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
                }
                for reference in resolved.unresolved.iter() {
                    sink.emit_unresolved(reference, gov).map_err(compact_error)?;
                }
                let path = &parsed.extraction.rel_path;
                deps.emit(sink, kind, path, resolved.forward_file_deps.keys().map(String::as_str),
                    std::iter::empty(), true, gov)?;
                let file = sink.file_id(path).map_err(compact_error)?;
                for key in resolver.waiters.keys.iter() {
                    // A waiter is built entirely from UTF-8 source fragments.
                    let key = std::str::from_utf8(key.as_slice()).expect("validated waiter fragments");
                    deps.emit_prefixed_waiter(sink, file, key, gov)?;
                }
                if let Some(capture) = cache_rows.as_deref_mut() {
                    let row = encode_cache_row_admitted(&parsed, &resolved, &resolver.waiters, gov);
                    if !crate::ir_cache::deliver_cache_row(capture, row)? {
                        cache_rows = None;
                    }
                }
                Ok(())
            })?;
            self.workspace = None;
            Ok(())
        }
    }

    #[cfg(test)]
    mod resolver_admission_tests {
        use super::*;

        fn dense_source(typed: bool) -> String {
            let mut source = String::from("package p\ntype T struct{}\nfunc Dense(x int) int {\n");
            for index in 0..800 {
                if typed {
                    source.push_str(&format!("  var v{index} T\n"));
                } else {
                    source.push_str(&format!("  v{index} := x + {index}\n"));
                }
            }
            source.push_str("  return x\n}\n");
            source
        }

        #[test]
        fn typeless_locals_do_not_own_cohorts_but_typed_locals_do() {
            // Cohort width of a 1,600-file package under largest_path_cohort.
            const COHORT: usize = 180_000;
            let driver = GoPartitionDriver::default();
            let mut parser = new_go_parser();
            for typed in [false, true] {
                let source = dense_source(typed);
                let parsed = build_go_parsed_file(
                    "pkg/dense.go", source.as_bytes(), "", parser.as_mut(),
                );
                let mut governor = ResourceGovernor::new(
                    crate::resource::ResourceBudgetConfig::default(),
                );
                let result = driver.admit_resolver(&parsed, source.len(), COHORT, &mut governor);
                if typed {
                    assert!(
                        matches!(result, Err(ResourceBudgetError::WorkingBudgetExceeded {
                            resource: "go-resolver-collections", ..
                        })),
                        "800 cohort-owning locals of a 1,600-file package must deny",
                    );
                } else {
                    drop(result.expect("800 typeless locals must admit"));
                }
                assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CachedGoRole {
    NonTest,
    WhiteBox,
    BlackBox,
}

impl CachedGoRole {
    fn from_metadata(build: &crate::go_lang::GoFileBuildMeta) -> Self {
        if build.is_external_test_pkg {
            Self::BlackBox
        } else if build.is_test_file {
            Self::WhiteBox
        } else {
            Self::NonTest
        }
    }

    fn sees(self, other: Self) -> bool {
        match self {
            Self::NonTest => other == Self::NonTest,
            Self::WhiteBox => other != Self::BlackBox,
            Self::BlackBox => other == Self::BlackBox,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::NonTest => "non_test",
            Self::WhiteBox => "white_box",
            Self::BlackBox => "black_box",
        }
    }
}

pub(crate) struct CachedGoGroups {
    members: crate::resource::BudgetedVec<(String, CachedGoRole)>,
    _text: crate::resource::AdmissionGuard,
}

pub(crate) fn emit_cached_go_nodes(
    rows: &[HydratedPartitionFile], limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink, gov: &mut crate::resource::ResourceGovernor,
) -> Result<CachedGoGroups, crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::{compact_error, visit_borrowed_declarations};
    use crate::resource::CapacityClass::TransientWorking;
    const PHASE: &str = "go-cached-groups";
    const PAYLOAD: &str = "group-metadata";
    let mut members = gov.budgeted_vec_with_capacity(rows.len(), TransientWorking, PHASE, PAYLOAD)?;
    let mut text = gov.try_admit_guard(TransientWorking, PHASE, PAYLOAD, 0)?;
    let mut decoded = 0;
    for row in rows {
        let ((parsed, resolved), _file_guard) =
            decode_verified_go_file_admitted(row, limits, &mut decoded, gov)?;
        let file = sink.emit_file(&resolved.summary, gov).map_err(compact_error)?;
        let ext = parsed.extraction;
        let role = CachedGoRole::from_metadata(&ext.build_meta);
        let ownership = crate::ir::GoFileOwnershipMeta {
            declared_package: ext.package_name,
            is_test_file: ext.build_meta.is_test_file,
            has_build_constraint: ext.build_meta.has_build_constraint,
        };
        sink.emit_go_ownership(file, &ownership, gov).map_err(compact_error)?;
        visit_borrowed_declarations(
            &resolved.nodes, |node| node.canonical_key.as_str(), gov,
            |key, node, gov| sink.emit_node_fields(file, key, node.compact_fields(), gov).map_err(compact_error),
        )?;
        text.absorb(gov.try_admit_guard(TransientWorking, PHASE, PAYLOAD, ownership.declared_package.capacity() as u64)?);
        members.try_push((ownership.declared_package, role))?;
    }
    Ok(CachedGoGroups { members, _text: text })
}

fn install_cached_go_groups(
    rows: &[HydratedPartitionFile], members: &[(String, CachedGoRole)],
    sink: &mut crate::compact_ir::CompactGraphSink, gov: &mut crate::resource::ResourceGovernor,
) -> Result<crate::resource::BudgetedVec<Option<usize>>, crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    use crate::resource::CapacityClass::TransientWorking;
    const PHASE: &str = "go-cached-groups";
    let mut order = gov.budgeted_vec_with_capacity(rows.len(), TransientWorking, PHASE, "group-order")?;
    for (index, (package, role)) in members.iter().enumerate() {
        if !package.is_empty() {
            let dir = rows[index].rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
            order.try_push((dir, package.as_str(), *role, index))?;
        }
    }
    order.sort_unstable_by(Ord::cmp);
    let mut membership = gov.budgeted_vec_with_capacity(rows.len(), TransientWorking, PHASE, "group-memberships")?;
    membership.try_resize(rows.len(), None::<usize>)?;
    let mut ids = gov.budgeted_vec::<crate::dep_store::CompactFileId>(TransientWorking, PHASE, "group-file-ids")?;
    for (group_index, group) in order.as_slice().chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)).enumerate() {
        let (dir, package, _, _) = group[0];
        if !group.iter().all(|entry| {
            rows[entry.3].expected_dep_group.as_ref().is_some_and(|grp| {
                grp.group_kind == "go_pkg"
                    && grp.group_key.split_once('\0') == Some((dir, package))
                    && grp.role == entry.2.as_str()
            })
        }) {
            continue;
        }
        ids.clear();
        for entry in group {
            ids.try_push(sink.file_id(&rows[entry.3].rel_path).map_err(compact_error)?)?;
            membership.as_mut_slice()[entry.3] = Some(group_index);
        }
        let white = group.partition_point(|entry| entry.2 < CachedGoRole::WhiteBox);
        let black = group.partition_point(|entry| entry.2 < CachedGoRole::BlackBox);
        let (non_test, tests) = ids.as_slice().split_at(white);
        let (white_box, black_box) = tests.split_at(black - white);
        sink.install_go_group(dir, package, non_test, white_box, black_box, gov).map_err(compact_error)?;
    }

    Ok(membership)
}

fn go_cached_explicit_targets<'a>(
    rows: &'a [HydratedPartitionFile], members: &'a [(String, CachedGoRole)], membership: &'a [Option<usize>],
    index: usize, targets: &'a BTreeSet<String>,
) -> impl Iterator<Item = &'a str> {
    targets.iter().map(String::as_str).filter(move |target| {
        let Some(group) = membership[index] else { return true };
        let Ok(peer) = rows.binary_search_by(|row| row.rel_path.as_str().cmp(target)) else { return true };
        index == peer || membership[peer] != Some(group) || !members[index].1.sees(members[peer].1)
    })
}

fn go_cached_dependency_store(
    rows: &[HydratedPartitionFile], members: &[(String, CachedGoRole)],
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<crate::dep_store::DependencyStore, crate::ir_cache::CompactCacheLoadError> {
    use crate::compact_ir::CompactGraphSink;
    use crate::partition_driver::{compact_error, declaration_file, DependencySink};
    use crate::workspace_ir::PartitionKind;
    let mut sink = CompactGraphSink::new(gov).map_err(compact_error)?;
    for row in rows {
        sink.emit_file(&declaration_file(&row.rel_path, "", &row.content_blake3), gov).map_err(compact_error)?;
    }
    sink.finalize_nodes(gov).map_err(compact_error)?;
    let groups = install_cached_go_groups(rows, members, &mut sink, gov)?;
    let mut deps = DependencySink::new(gov)?;
    for (index, row) in rows.iter().enumerate() {
        let targets = go_cached_explicit_targets(rows, members, groups.as_slice(), index, &row.expected_file_deps);
        deps.emit(&mut sink, PartitionKind::Go, &row.rel_path, targets, std::iter::empty(), false, gov)?;
    }
    Ok(deps.finish(sink)?.dependencies)
}

pub(crate) fn emit_cached_go_relationships(
    rows: &[HydratedPartitionFile], groups: CachedGoGroups, limits: priornoesis_storage::IrCacheLimits,
    sink: &mut crate::compact_ir::CompactGraphSink, deps: &mut crate::partition_driver::DependencySink,
    gov: &mut crate::resource::ResourceGovernor,
) -> Result<(), crate::ir_cache::CompactCacheLoadError> {
    use crate::partition_driver::compact_error;
    use crate::workspace_ir::PartitionKind;
    let members = groups.members.as_slice();
    let membership = install_cached_go_groups(rows, members, sink, gov)?;
    let mut decoded = 0;
    for (index, row) in rows.iter().enumerate() {
        let (resolved, _resolved_guard) = {
            let resolved_bytes = row.resolved_payload_admitted(limits, gov)?;
            check_framed_budget(resolved_bytes.len(), limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded)?;
            decode_go_resolved_admitted(&resolved_bytes[GO_IR_HEADER_LEN..],
                limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut decoded, gov)?
        };
        for edge in &resolved.edges {
            sink.emit_partition_edge(edge, gov).map_err(compact_error)?;
        }
        for reference in &resolved.unresolved {
            sink.emit_unresolved(reference, gov).map_err(compact_error)?;
        }
        let targets = go_cached_explicit_targets(rows, members, membership.as_slice(), index, &resolved.forward_file_deps);
        deps.emit(sink, PartitionKind::Go, &row.rel_path, targets,
            resolved.unresolved_waiters.iter().map(String::as_str), true, gov)?;
    }
    Ok(())
}

pub(crate) use compact_driver::{resolve_cached_go_edits, GoPartitionDriver};

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3b_grouped_projection_preserves_roles_waiters_and_fingerprints() {
    use crate::scanner::{scan_workspace_inventory_with_options, scan_workspace_worktree_with_options,
        ScanHooks, ScanOptions, LANG_MASK_GO};
    use crate::workspace_ir::WorkspaceGraphBuilder;

    let root = tempfile::tempdir().unwrap();
    for (path, content) in [
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        ("pkg/a.go", "package p\ntype Receiver struct{}\nfunc Sibling() int { return 1 }\n// first\n//go:noinline\n// second\nconst (\nA, B = 1, 2\nC = 3\n)\n"),
        ("pkg/b.go", "package p\nfunc Call() int { r := Receiver{}; return r.Measure() }\n"),
        ("pkg/z.go", "package p\nimport \"example.com/app/pkg/lib\"\nfunc (r Receiver) Measure() int { return lib.Value()+Sibling() }\n"),
        ("pkg/white_a_test.go", "package p\nfunc WhiteA() int { return Sibling() }\n"),
        ("pkg/white_b_test.go", "package p\nfunc WhiteB() int { return WhiteA() }\n"),
        ("pkg/black_a_test.go", "package p_test\nimport \"example.com/app/pkg\"\nfunc BlackA() int { return p.Sibling() }\n"),
        ("pkg/black_b_test.go", "package p_test\nfunc BlackB() int { return BlackA() }\n"),
        ("pkg/lib/x.go", "package lib\nfunc Value() int { return 5 }\n"),
        ("other/x.go", "package other\nimport \"example.com/app/missing\"\nfunc Waiter() int { return missing.Call() }\n"),
    ] {
        let file = root.path().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }
    let options = ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..Default::default() };
    let hooks = ScanHooks::default();
    let legacy = scan_workspace_worktree_with_options(root.path(), &hooks, options).unwrap();
    let legacy = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &legacy.sources, &legacy.manifests,
    ).unwrap();
    let inventory = scan_workspace_inventory_with_options(root.path(), &hooks, options).unwrap();
    let mut governor = ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
    let compact = WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &inventory, options.enabled_langs_mask, &mut governor,
    ).unwrap();
    let projected = compact.to_legacy_graph_ir_for_test().unwrap();
    assert_eq!(&projected, legacy.graph());
    for name in ["A", "B", "C"] {
        let declaration = projected.nodes.values().find(|node| node.name == name).unwrap();
        assert_eq!(declaration.docstring.as_deref(), Some("// first\n// second"));
    }
    assert_eq!(compact.dependencies.go_groups.len(), 4);
    let deps = &projected.dependencies.forward_deps;
    assert_eq!(deps["pkg/z.go"], ["pkg/a.go", "pkg/b.go", "pkg/lib/x.go"].map(str::to_owned).into());
    assert!(deps["pkg/white_a_test.go"].contains("pkg/white_b_test.go"));
    assert!(!deps["pkg/a.go"].contains("pkg/white_a_test.go"));
    assert_eq!(deps["pkg/black_b_test.go"], ["pkg/black_a_test.go".to_owned()].into());
    assert!(projected.dependencies.unresolved_module_waiters.keys().any(|key| key.starts_with("go:go:")));

    let mut rows = Vec::new();
    let with_cache = WorkspaceGraphBuilder::build_compact_for_publish_with_cache(
        root.path(), &inventory, options.enabled_langs_mask, &mut governor,
        Some(&mut |row| { rows.push(row.unwrap().into_parts().0); true }),
    ).unwrap();
    assert_eq!(rows, legacy.export_cache_snapshot().unwrap());
    assert_eq!(&with_cache.to_legacy_graph_ir_for_test().unwrap(), legacy.graph());
    drop(with_cache);

    // Move a non-test file into the white-box role, remove a black-box
    // member, and give the formerly unresolved importer a provider.
    use crate::dep_store::{DependencyStore, GenerationFileReconciliation};
    use crate::ir::union_dependency_index;
    std::fs::rename(root.path().join("pkg/b.go"), root.path().join("pkg/b_test.go")).unwrap();
    std::fs::remove_file(root.path().join("pkg/black_b_test.go")).unwrap();
    std::fs::create_dir(root.path().join("missing")).unwrap();
    std::fs::write(root.path().join("missing/x.go"), "package missing\nfunc Call() int { return 0 }\n").unwrap();

    let next_scan = scan_workspace_worktree_with_options(root.path(), &hooks, options).unwrap();
    let next_legacy = WorkspaceGraphBuilder::build_full_from_map_with_manifests(
        &next_scan.sources, &next_scan.manifests,
    ).unwrap();
    let next_inventory = scan_workspace_inventory_with_options(root.path(), &hooks, options).unwrap();
    let next = WorkspaceGraphBuilder::build_compact_for_publish(
        root.path(), &next_inventory, options.enabled_langs_mask, &mut governor,
    ).unwrap();
    let next_projection = next.to_legacy_graph_ir_for_test().unwrap();
    assert_eq!(&next_projection, next_legacy.graph());
    assert!(next_projection.edges.iter().any(|edge| edge.provenance.site_file == "other/x.go"
        && edge.dst.starts_with("missing/x.go::")));
    let before_paths: Vec<_> = projected.files.keys().map(String::as_str).collect();
    let after_paths: Vec<_> = next_projection.files.keys().map(String::as_str).collect();
    let reconcile = GenerationFileReconciliation::from_sorted_canonical_paths(
        &before_paths, &after_paths, &governor,
    ).unwrap();
    let survive = reconcile.surviving_new_file_bitset(&governor).unwrap();
    let union = union_dependency_index(&legacy.graph().dependencies, &next_legacy.graph().dependencies);
    for seed in 0..reconcile.shared_count() as u32 {
        let seed_path = reconcile.shared_to_new(seed).map(|id| after_paths[id.0 as usize])
            .or_else(|| reconcile.shared_to_old(seed).map(|id| before_paths[id.0 as usize])).unwrap();
        let expected = union.transitive_dependents(seed_path).into_iter()
            .filter(|path| next_projection.files.contains_key(path)).collect::<BTreeSet<_>>();
        let found = DependencyStore::expand_transitive_dependents_union(
            &compact.dependencies, &next.dependencies, &reconcile, &[seed], &survive, reconcile.shared_count(),
        ).unwrap();
        let paths: BTreeSet<_> = found.iter().map(|&shared| {
            after_paths[reconcile.shared_to_new(shared).unwrap().0 as usize].to_owned()
        }).collect();
        assert_eq!(paths, expected, "{seed_path}");
    }
    drop(survive);
    drop(reconcile);
    drop(next);
    drop(compact);
    assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
}

#[cfg(all(test, feature = "compact-test-support"))]
#[test]
fn s3b_go_dense_expression_files_admit_under_default_budget() {
    use crate::scanner::{scan_workspace_inventory_with_options, ScanHooks, ScanOptions, LANG_MASK_GO};
    use crate::workspace_ir::WorkspaceGraphBuilder;

    fn build(root: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
        let inventory = scan_workspace_inventory_with_options(
            root, &ScanHooks::default(),
            ScanOptions { enabled_langs_mask: LANG_MASK_GO, ..Default::default() },
        )?;
        let mut governor = ResourceGovernor::new(crate::resource::ResourceBudgetConfig::default());
        let compact = WorkspaceGraphBuilder::build_compact_for_publish(
            root, &inventory, LANG_MASK_GO, &mut governor,
        )?;
        drop(compact);
        assert_eq!(governor.ledger_snapshot().managed_total_bytes, 0);
        Ok(())
    }

    // Selector-dense 158 KiB file: each call repeats selector syntax that
    // emits body events, never declaration records.
    let root = tempfile::tempdir().unwrap();
    for (path, content) in [
        ("go.mod", "module ex.com/sel\n\ngo 1.22\n"),
        ("dep/d.go", "package dep\ntype Client struct{}\nfunc (Client) Call(a, b int) int { return a + b }\n"),
    ] {
        let file = root.path().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }
    let mut selector = String::from(
        "package main\nimport \"ex.com/sel/dep\"\nfunc run(c dep.Client) int {\n  t := 0\n",
    );
    let mut index = 0usize;
    while selector.len() < 158 * 1024 {
        selector.push_str(&format!("  t += c.Call(t, {index})\n"));
        index += 1;
    }
    selector.push_str("  return t\n}\n");
    std::fs::write(root.path().join("main.go"), &selector).unwrap();
    build(root.path()).unwrap();

    // Arithmetic-only 158 KiB file: identifier-dense, two declaration nodes.
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("go.mod"), "module ex.com/arith\n\ngo 1.22\n").unwrap();
    let mut arithmetic = String::from(
        "package main\nfunc run(a, b, c, d int) int {\n  sum := 0\n",
    );
    while arithmetic.len() < 158 * 1024 {
        arithmetic.push_str("  sum = sum + a + b + c + d\n");
    }
    arithmetic.push_str("  return sum\n}\n");
    std::fs::write(root.path().join("main.go"), &arithmetic).unwrap();
    build(root.path()).unwrap();
}

#[cfg(all(test, feature = "compact-test-support"))]
mod s4_hydration_decode_tests {
    use super::*;
    use crate::ir_cache::decode_admission_controls::{covered, covered_and_denied, rows};

    #[test]
    fn s4_hydration_go_decode_admission_covers_parsed_and_resolved_heavy_rows() {
        let limits = priornoesis_storage::IrCacheLimits::default();
        for (calls, decls) in [(0usize, 0usize), (25, 0), (40, 30), (3_500, 0), (7_000, 0), (0, 2_000), (3_500, 2_000)] {
            let body: String = (0..calls).map(|i| format!("\tmissingTarget{i:05}(x + {})\n", i % 7)).collect();
            let defs: String = (0..decls).map(|i| format!("func Declared{i:05}(a int, b string) (int, error) {{ var v int = a; return v, nil }}\n")).collect();
            let mut srcs = BTreeMap::new();
            srcs.insert("app/heavy.go".to_string(), format!("package app\n\nimport \"example.com/m/tiny\"\n\n{defs}func HeavyEntry(x int) {{\n\t_ = tiny.Value()\n{body}}}\n").into_bytes());
            srcs.insert("tiny/tiny.go".to_string(), b"package tiny\n\nfunc Value() int { return 1 }\n".to_vec());
            let manifests = BTreeMap::from([("go.mod".to_string(), b"module example.com/m\n\ngo 1.22\n".to_vec())]);
            let rows = rows(GoGraphBuilder::build_full_from_map_with_manifests(&srcs, &manifests).unwrap().export_cache_entries().unwrap());
            for row in &rows {
                let label = format!("go calls={calls} decls={decls} {}", row.rel_path);
                covered_and_denied(&format!("{label} parsed"), |gov| {
                    decode_go_parsed_admitted(&row.parsed_payload[GO_IR_HEADER_LEN..], limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov, false)
                });
                covered_and_denied(&format!("{label} resolved"), |gov| {
                    decode_go_resolved_admitted(&row.resolved_payload[GO_IR_HEADER_LEN..], limits.max_blob_bytes, limits.max_total_hydrated_bytes, &mut 0, gov)
                });
                covered_and_denied(&format!("{label} file"), |gov| decode_verified_go_file_admitted(row, limits, &mut 0, gov));
                let source = covered(&format!("{label} edit source"), None, |gov| {
                    decode_go_parsed_admitted(&row.parsed_payload[GO_IR_HEADER_LEN..], usize::MAX, usize::MAX, &mut 0, gov, true)
                }).unwrap();
                let denied = covered(&format!("{label} edit source tight"), Some(source.peak_transient - 1), |gov| {
                    decode_go_parsed_admitted(&row.parsed_payload[GO_IR_HEADER_LEN..], usize::MAX, usize::MAX, &mut 0, gov, true)
                });
                assert!(matches!(denied, Err(crate::ir_cache::CompactCacheLoadError::Resource(ResourceBudgetError::WorkingBudgetExceeded { .. }))),
                    "{label}: source decode denial is a genuine budget failure, got {denied:?}");
            }
        }
    }
}
