//! Kotlin IR graph builder, M-CONV taint & 9-subfamily resolver (`I1`..`C6`),
//! incremental dependency/waiter invalidation (`kt:`), and lossless `KTIRV` v1 per-file codec.

use crate::ast_v2::KOTLIN_GRAMMAR_EPOCH;
use crate::partition_driver::ResolverOutputAdmission;
use crate::resource::ResourceBudgetError;
use crate::ir::{
    EdgeProvenanceKind, FileInvalidationRecord, FileIrSummary, GraphIr, IncrementalUpdateReport,
    InvalidationReason, IrEdge, IrIdentityStability, IrInvariantError, IrNode,
    IrResolutionCompleteness, NodeIdentityKind, ReverseDependencyIndex, UnresolvedRefKind,
    UnresolvedRefReason, UnresolvedReference,
};
use crate::ir_cache::{ExportedPartitionFile, HydratedPartitionFile, IrCacheError};
use crate::kotlin_lang::{
    extract_kotlin_file, KotlinArgKind, KotlinCallArg, KotlinCallForm, KotlinCallSite,
    KotlinFileExtraction, KotlinImportKind, KotlinLocalShadow, KotlinModality, KotlinParam,
    KotlinParseStatus, KotlinSourceRoot, KotlinSymbol, KotlinVisibility,
};
use crate::scanner::{
    is_kotlin_candidate_path, is_kotlin_source_admitted, KotlinPhysicalInventory,
    KOTLIN_SEMANTICS_COMPAT_VER,
};
use crate::workspace_ir::LanguagePartition;
use crate::{Confidence, FileCapability, RelationKind};
use priornoesis_symbol::{Fingerprint, SymbolKey};
use rkyv::rancor;
use std::collections::{BTreeMap, BTreeSet};

pub const KT_IR_CACHE_MAGIC: &[u8; 8] = b"KTIRV\0\0\0";
pub const KT_IR_CACHE_FORMAT_VER: u32 = 1;
pub const KT_ADMISSION_POLICY_VER: u32 = 1;
const KT_HEADER_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileResolutionOutput {
    nodes: Vec<IrNode>,
    edges: Vec<IrEdge>,
    unresolved: Vec<UnresolvedReference>,
    file_deps: BTreeSet<String>,
    waiter_keys: BTreeSet<String>,
    summary: FileIrSummary,
    file_resolution_fp: String,
    resolution_fp: String,
}

#[derive(Debug, Clone)]
pub struct KotlinGraphBuilder {
    extractions: BTreeMap<String, KotlinFileExtraction>,
    per_file: BTreeMap<String, FileResolutionOutput>,
    inventory: KotlinPhysicalInventory,
    graph: GraphIr,
}

impl KotlinGraphBuilder {
    pub fn build_from_sources(sources: &BTreeMap<String, Vec<u8>>) -> Self {
        Self::build_from_sources_with_inventory(sources, &KotlinPhysicalInventory::default())
    }

    pub fn build_from_sources_with_inventory(
        sources: &BTreeMap<String, Vec<u8>>,
        inventory: &KotlinPhysicalInventory,
    ) -> Self {
        let mut extractions = BTreeMap::new();
        for (raw_rel, bytes) in sources {
            let rel = normalize_rel(raw_rel);
            if is_kotlin_candidate_path(&rel) && is_kotlin_source_admitted(&rel, bytes) {
                extractions.insert(rel.clone(), extract_kotlin_file(&rel, bytes));
            }
        }
        let norm_inv = normalize_inventory(inventory, &extractions);
        let (per_file, graph) = resolve_all(&extractions, &norm_inv);
        Self {
            extractions,
            per_file,
            inventory: norm_inv,
            graph,
        }
    }

    pub fn known_kotlin_inventory(&self) -> &KotlinPhysicalInventory {
        &self.inventory
    }

    pub fn graph(&self) -> &GraphIr {
        &self.graph
    }

    pub fn into_graph(self) -> GraphIr {
        self.graph
    }

    pub fn apply_changes<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        self.apply_changes_with_inventory(updated_sources, removed_sources, None, check_fn)
    }

    pub fn apply_changes_with_inventory<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        next_inventory: Option<&KotlinPhysicalInventory>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        let mut next_extractions = self.extractions.clone();
        let mut rep = IncrementalUpdateReport::default();
        let mut removed_or_changed = BTreeSet::new();
        let mut reasons: BTreeMap<String, BTreeSet<InvalidationReason>> = BTreeMap::new();

        for raw_rem in removed_sources {
            let rem = normalize_rel(raw_rem);
            if next_extractions.remove(&rem).is_some() {
                removed_or_changed.insert(rem.clone());
                reasons
                    .entry(rem)
                    .or_default()
                    .insert(InvalidationReason::FileDeleted);
            }
        }

        for (raw_rel, bytes) in updated_sources {
            let rel = normalize_rel(raw_rel);
            if !is_kotlin_candidate_path(&rel) {
                continue;
            }
            if !is_kotlin_source_admitted(&rel, bytes) {
                if next_extractions.remove(&rel).is_some() {
                    removed_or_changed.insert(rel.clone());
                    reasons
                        .entry(rel)
                        .or_default()
                        .insert(InvalidationReason::FileDeleted);
                }
                continue;
            }
            let new_fp = hex::encode(blake3::hash(bytes).as_bytes());
            if let Some(prev) = next_extractions.get(&rel) {
                if prev.body_fp == new_fp {
                    continue;
                }
                reasons
                    .entry(rel.clone())
                    .or_default()
                    .insert(InvalidationReason::FileContentChanged);
            } else {
                reasons
                    .entry(rel.clone())
                    .or_default()
                    .insert(InvalidationReason::FileAdded);
            }
            let ext = extract_kotlin_file(&rel, bytes);
            rep.parsed_file_count += 1;
            rep.parse_call_count += 1;
            rep.reparsed_files.insert(rel.clone());
            next_extractions.insert(rel.clone(), ext);
            removed_or_changed.insert(rel);
        }
        if rep.parsed_file_count > 0 {
            rep.parser_init_count = 1;
        }

        let next_inv = if let Some(explicit) = next_inventory {
            normalize_inventory(explicit, &next_extractions)
        } else {
            let mut inv = self.inventory.clone();
            for raw_rem in removed_sources {
                inv.rejected_kt_paths.remove(&normalize_rel(raw_rem));
            }
            for (raw_rel, bytes) in updated_sources {
                let rel = normalize_rel(raw_rel);
                if is_kotlin_candidate_path(&rel) {
                    if is_kotlin_source_admitted(&rel, bytes) {
                        inv.rejected_kt_paths.remove(&rel);
                    } else {
                        inv.rejected_kt_paths.insert(rel);
                    }
                }
            }
            inv
        };

        let mut changed_rej_roots = BTreeSet::new();
        let mut changed_java_roots = BTreeSet::new();
        let mut changed_kmp_mods = BTreeSet::new();
        let mut changed_expect_mods = BTreeSet::new();
        let mut global_expect_changed = false;

        for rej in self
            .inventory
            .rejected_kt_paths
            .symmetric_difference(&next_inv.rejected_kt_paths)
        {
            match KotlinSourceRoot::classify(rej) {
                KotlinSourceRoot::Clean {
                    module_prefix,
                    source_set,
                } => {
                    changed_rej_roots.insert(RootKey {
                        module_prefix,
                        source_set,
                    });
                }
                KotlinSourceRoot::Kmp { module_prefix, .. } => {
                    changed_kmp_mods.insert(module_prefix);
                }
                KotlinSourceRoot::Unclassified => {}
            }
        }
        for jp in self
            .inventory
            .colocated_java_paths
            .symmetric_difference(&next_inv.colocated_java_paths)
        {
            if let Some(rk) = classify_java_root(jp) {
                changed_java_roots.insert(rk);
            }
        }
        for p in &removed_or_changed {
            for e in [self.extractions.get(p), next_extractions.get(p)]
                .into_iter()
                .flatten()
            {
                if let KotlinSourceRoot::Kmp { module_prefix, .. } = &e.source_root {
                    changed_kmp_mods.insert(module_prefix.clone());
                }
            }
            let prev_exp = self.extractions.get(p).is_some_and(|e| e.has_kmp_expect_actual);
            let next_exp = next_extractions
                .get(p)
                .is_some_and(|e| e.has_kmp_expect_actual);
            if prev_exp || next_exp {
                for e in [self.extractions.get(p), next_extractions.get(p)]
                    .into_iter()
                    .flatten()
                {
                    if e.has_kmp_expect_actual {
                        match &e.source_root {
                            KotlinSourceRoot::Clean { module_prefix, .. }
                            | KotlinSourceRoot::Kmp { module_prefix, .. } => {
                                changed_expect_mods.insert(module_prefix.clone());
                            }
                            KotlinSourceRoot::Unclassified => {
                                global_expect_changed = true;
                            }
                        }
                    }
                }
            }
        }

        let mut changed_taint_waiters = BTreeSet::new();
        for rk in &changed_rej_roots {
            changed_taint_waiters.insert(format!("kt:root_rej:{}", root_waiter_id(rk)));
        }
        for rk in &changed_java_roots {
            changed_taint_waiters.insert(format!("kt:root_java:{}", root_waiter_id(rk)));
        }
        for m in changed_kmp_mods.union(&changed_expect_mods) {
            changed_taint_waiters.insert(format!("kt:mod_taint:{}", mod_waiter_id(m)));
        }
        if global_expect_changed {
            changed_taint_waiters.insert(format!("kt:mod_taint:{}", mod_waiter_id("")));
        }

        let mut dirty_files = BTreeSet::new();
        for p in &removed_or_changed {
            if next_extractions.contains_key(p) {
                dirty_files.insert(p.clone());
            }
        }
        // Reverse dependencies from old graph
        for p in &removed_or_changed {
            if let Some(rev) = self.graph.dependencies.reverse_deps.get(p) {
                for dep in rev {
                    if next_extractions.contains_key(dep) {
                        dirty_files.insert(dep.clone());
                    }
                }
            }
        }
        // Scoped same-package peers, taint root/module sensitivity & waiter wakeup
        let mut changed_pkg_roots: BTreeSet<(Option<RootKey>, String)> = BTreeSet::new();
        let mut changed_pkgs = BTreeSet::new();
        let mut changed_fqns = BTreeSet::new();
        for p in &removed_or_changed {
            let old_opt = self.extractions.get(p);
            let new_opt = next_extractions.get(p);
            let decl_changed = match (old_opt, new_opt) {
                (Some(o), Some(n)) => decl_surface_fp(o) != decl_surface_fp(n),
                (Some(_), None) | (None, Some(_)) => true,
                (None, None) => false,
            };
            if decl_changed {
                for e in [old_opt, new_opt].into_iter().flatten() {
                    changed_pkg_roots
                        .insert((WorkspaceIndex::root_key(e), e.package_name.clone()));
                    changed_pkgs.insert(e.package_name.clone());
                    for sym in &e.symbols {
                        if sym.kind != "module" {
                            changed_fqns.insert(fq_join(&e.package_name, &sym.name));
                            if !sym.qualified_name.is_empty() {
                                changed_fqns.insert(sym.qualified_name.clone());
                            }
                        }
                    }
                }
            }
        }
        for (p, ext) in &next_extractions {
            let ext_rk = WorkspaceIndex::root_key(ext);
            let same_pkg_hit = changed_pkg_roots.contains(&(ext_rk.clone(), ext.package_name.clone()))
                || ext.imports.iter().any(|imp| match &imp.kind {
                    KotlinImportKind::Wildcard { package_prefix } => {
                        changed_pkg_roots.contains(&(ext_rk.clone(), package_prefix.clone()))
                    }
                    KotlinImportKind::Explicit { .. } => false,
                });
            let taint_root_hit = global_expect_changed
                || ext_rk.as_ref().is_some_and(|rk| {
                    changed_rej_roots.contains(rk) || changed_java_roots.contains(rk)
                })
                || module_prefix_for_ext(ext).is_some_and(|m| {
                    changed_kmp_mods.contains(m) || changed_expect_mods.contains(m)
                });
            if same_pkg_hit || taint_root_hit {
                dirty_files.insert(p.clone());
            }
        }
        for (waiter_key, waiters) in &self.graph.dependencies.unresolved_module_waiters {
            let pkg_match = waiter_key.strip_prefix("kt:pkg:").is_some_and(|tok| {
                changed_pkgs.contains(tok) || changed_fqns.contains(tok)
            });
            let fqn_match = waiter_key.strip_prefix("kt:fqn:").is_some_and(|fqn| {
                changed_fqns.contains(fqn)
                    || changed_pkgs
                        .iter()
                        .any(|pkg| fqn == pkg || fqn.starts_with(&format!("{pkg}.")))
            });
            let taint_match = changed_taint_waiters.contains(waiter_key);
            if pkg_match || fqn_match || taint_match {
                for w in waiters {
                    if next_extractions.contains_key(w) {
                        dirty_files.insert(w.clone());
                    }
                }
            }
        }

        let mut next_per_file = BTreeMap::new();
        let ctx = WorkspaceIndex::build(&next_extractions, &next_inv);
        for (p, ext) in &next_extractions {
            if dirty_files.contains(p) || !self.per_file.contains_key(p) {
                let out = resolve_file(ext, &ctx);
                rep.resolved_file_count += 1;
                rep.reresolved_files.insert(p.clone());
                next_per_file.insert(p.clone(), out);
            } else {
                let cached = self.per_file.get(p).expect("checked").clone();
                rep.parse_reused_file_count += 1;
                rep.fully_reused_file_count += 1;
                rep.unchanged_reused_files.insert(p.clone());
                next_per_file.insert(p.clone(), cached);
            }
        }
        rep.parse_reused_file_count +=
            (dirty_files.len().saturating_sub(rep.parsed_file_count as usize)) as u64;

        for (f, rset) in reasons {
            rep.invalidations.push(FileInvalidationRecord {
                file: f,
                reasons: rset,
            });
        }

        let next_graph = assemble_graph(&next_per_file);
        next_graph.validate_invariants()?;
        check_fn(&next_graph, &rep)?;

        self.extractions = next_extractions;
        self.per_file = next_per_file;
        self.inventory = next_inv;
        self.graph = next_graph;
        Ok(rep)
    }

    pub(crate) fn from_hydrated_entries(
        entries: &[&HydratedPartitionFile],
        max_blob_bytes: usize,
        max_total_bytes: usize,
        decoded_acc: &mut usize,
    ) -> Result<Self, IrCacheError> {
        let mut extractions = BTreeMap::new();
        let mut per_file = BTreeMap::new();

        let mut seen_hdr: Option<(u32, u32, u32, u32)> = None;
        for entry in entries {
            if entry.partition != "kotlin" {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "expected partition 'kotlin', got '{}'",
                    entry.partition
                )));
            }
            if !is_kotlin_candidate_path(&entry.rel_path) {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "non-Kotlin path '{}' in Kotlin cache partition",
                    entry.rel_path
                )));
            }
            let p_hdr = inspect_kt_header(&entry.parsed_payload)?;
            let r_hdr = inspect_kt_header(&entry.resolved_payload)?;
            if p_hdr != r_hdr {
                return Err(IrCacheError::Codec(format!(
                    "mixed KTIRV framing between parsed ({p_hdr:?}) and resolved ({r_hdr:?}) for '{}'",
                    entry.rel_path
                )));
            }
            if let Some(prev) = seen_hdr {
                if prev != p_hdr {
                    return Err(IrCacheError::Codec(format!(
                        "mixed KTIRV framing across Kotlin partition entries ({prev:?} vs {p_hdr:?})"
                    )));
                }
            } else {
                seen_hdr = Some(p_hdr);
            }
        }
        if let Some((fmt, sem, epoch, adm)) = seen_hdr {
            if fmt != KT_IR_CACHE_FORMAT_VER
                || sem != KOTLIN_SEMANTICS_COMPAT_VER
                || epoch != KOTLIN_GRAMMAR_EPOCH
                || adm != KT_ADMISSION_POLICY_VER
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "Kotlin cache header ({fmt}, {sem}, {epoch}, {adm}) != expected ({KT_IR_CACHE_FORMAT_VER}, {KOTLIN_SEMANTICS_COMPAT_VER}, {KOTLIN_GRAMMAR_EPOCH}, {KT_ADMISSION_POLICY_VER})"
                )));
            }
        }

        let mut expected_inv: Option<KotlinPhysicalInventory> = None;
        for entry in entries {
            let ext = decode_kt_parsed_v1(
                &entry.parsed_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
            )?;
            if ext.rel_path != entry.rel_path || !ext.is_admitted {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "invalid Kotlin admission metadata for '{}'",
                    entry.rel_path
                )));
            }
            let (res, row_inv) = decode_kt_resolved_v1(
                &entry.resolved_payload,
                max_blob_bytes,
                max_total_bytes,
                decoded_acc,
                ext.parse_status,
            )?;
            if ext.body_fp != entry.content_blake3
                || ext.body_fp != entry.body_fp
                || res.file_resolution_fp != entry.file_resolution_fp
                || res.resolution_fp != entry.resolution_fp
            {
                return Err(IrCacheError::IncompatiblePartition(format!(
                    "stale or mismatched Kotlin cache metadata for '{}'",
                    entry.rel_path
                )));
            }
            if res.file_deps != entry.expected_file_deps
                || res.waiter_keys != entry.expected_waiter_keys
                || res.summary.capability.parse_status != entry.parse_status
            {
                return Err(IrCacheError::Integrity(format!(
                    "mismatched Kotlin file_deps/waiters for '{}'",
                    entry.rel_path
                )));
            }
            if let Some(prev_inv) = &expected_inv {
                if prev_inv != &row_inv {
                    return Err(IrCacheError::Integrity(format!(
                        "mismatched KotlinPhysicalInventory in hydrated entry '{}'",
                        entry.rel_path
                    )));
                }
            } else {
                expected_inv = Some(row_inv);
            }
            extractions.insert(entry.rel_path.clone(), ext);
            per_file.insert(entry.rel_path.clone(), res);
        }

        let inventory = expected_inv.unwrap_or_default();
        let graph = assemble_graph(&per_file);
        graph
            .validate_invariants()
            .map_err(|e| IrCacheError::Integrity(e.to_string()))?;
        Ok(Self {
            extractions,
            per_file,
            inventory,
            graph,
        })
    }

    pub(crate) fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        let mut out = Vec::with_capacity(self.extractions.len());
        for (rel, ext) in &self.extractions {
            let res = self.per_file.get(rel).ok_or_else(|| {
                IrCacheError::Integrity(format!("missing resolved output for '{rel}'"))
            })?;
            let parsed_payload = encode_kt_parsed_v1(ext)?;
            let resolved_payload = encode_kt_resolved_v1(res, &self.inventory)?;
            out.push(ExportedPartitionFile {
                partition: "kotlin",
                rel_path: rel.clone(),
                content_blake3: ext.body_fp.clone(),
                body_fp: ext.body_fp.clone(),
                file_resolution_fp: res.file_resolution_fp.clone(),
                resolution_fp: res.resolution_fp.clone(),
                parse_status: ext.parse_status.as_str().to_string(),
                resolution_completeness: if res.summary.resolution_completeness
                    == IrResolutionCompleteness::Complete
                {
                    "complete"
                } else {
                    "conservative_approximate"
                },
                parse_error_count: ext.parse_error_count,
                has_wildcard_import: ext.has_wildcard_import,
                parsed_payload,
                resolved_payload,
                forward_file_deps: res.file_deps.clone(),
                unresolved_waiter_keys: res.waiter_keys.clone(),
            });
        }
        Ok(out)
    }
}

impl LanguagePartition for KotlinGraphBuilder {
    fn graph(&self) -> &GraphIr {
        &self.graph
    }

    fn apply_changes_with_staged_check<F>(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
        check_fn: F,
    ) -> Result<IncrementalUpdateReport, IrInvariantError>
    where
        F: FnOnce(&GraphIr, &IncrementalUpdateReport) -> Result<(), IrInvariantError>,
    {
        self.apply_changes(updated_sources, removed_sources, check_fn)
    }

    fn apply_changes_partition(
        &mut self,
        updated_sources: &BTreeMap<String, Vec<u8>>,
        removed_sources: &BTreeSet<String>,
        _updated_manifests: &BTreeMap<String, Vec<u8>>,
        _removed_manifests: &BTreeSet<String>,
    ) -> Result<IncrementalUpdateReport, IrInvariantError> {
        self.apply_changes(updated_sources, removed_sources, |_, _| Ok(()))
    }

    fn export_cache_entries(&self) -> Result<Vec<ExportedPartitionFile>, IrCacheError> {
        KotlinGraphBuilder::export_cache_entries(self)
    }
}

// ---------------------------------------------------------------------------
// Workspace index & taint computation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RootKey {
    module_prefix: String,
    source_set: String,
}

type KotlinPkgSymbolMap<'a> = BTreeMap<(RootKey, String, String), Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>>;

/// Names used only to diagnose a declaration that exists beyond the caller's
/// visibility boundary. Keep path ordering for the legacy first-match rule.
type KotlinForeignExports<'a> = BTreeMap<String, Vec<(&'a str, &'a str, &'a str)>>;

struct WorkspaceIndex<'a> {
    extractions: &'a BTreeMap<String, KotlinFileExtraction>,
    foreign_exports: KotlinForeignExports<'a>,
    source_sets_by_module_name: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>,
    kmp_modules: BTreeSet<String>,
    expect_actual_modules: BTreeSet<String>,
    global_expect_actual: bool,
    rejected_roots: BTreeSet<RootKey>,
    java_roots: BTreeSet<RootKey>,
    kmp_dep_paths_by_mod: BTreeMap<String, BTreeSet<String>>,
    rejected_kmp_paths_by_mod: BTreeMap<String, BTreeSet<String>>,
    expect_actual_dep_paths_by_mod: BTreeMap<String, BTreeSet<String>>,
    global_expect_actual_dep_paths: BTreeSet<String>,
    rejected_paths_by_root: BTreeMap<RootKey, BTreeSet<String>>,
    java_paths_by_root: BTreeMap<RootKey, BTreeSet<String>>,
    root_taints: BTreeMap<RootKey, &'static str>,
    known_packages: BTreeMap<RootKey, BTreeSet<String>>,
    /// (RootKey, package, simple_name) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    top_level_by_pkg_name: KotlinPkgSymbolMap<'a>,
    /// (RootKey, fq_name) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    top_level_by_fq: BTreeMap<(RootKey, String), Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>>,
    /// (RootKey, pkg, class_simple) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    types_by_pkg_name: KotlinPkgSymbolMap<'a>,
    /// (RootKey, fq_type) -> Vec<(&KotlinFileExtraction, &KotlinSymbol)>
    types_by_fq: BTreeMap<(RootKey, String), Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>>,
    /// class_key -> (&KotlinFileExtraction, &KotlinSymbol)
    symbol_by_key: BTreeMap<String, (&'a KotlinFileExtraction, &'a KotlinSymbol)>,
    /// class_key -> direct supertypes resolved
    direct_bases: BTreeMap<String, Vec<String>>,
    /// class/object key -> has unresolved supertype
    has_unresolved_base: BTreeSet<String>,
    /// class_key -> is delegated via `by`
    has_delegated_base: BTreeSet<String>,
    /// class_key -> has explicit companion object
    companion_by_class: BTreeMap<String, String>,
    /// container_key -> Vec<&KotlinSymbol> (methods, constructors, properties)
    members_by_container: BTreeMap<String, Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>>,
}

impl<'a> WorkspaceIndex<'a> {
    fn build(
        extractions: &'a BTreeMap<String, KotlinFileExtraction>,
        inventory: &KotlinPhysicalInventory,
    ) -> Self {
        let mut kmp_modules = BTreeSet::new();
        let mut expect_actual_modules = BTreeSet::new();
        let mut global_expect_actual = false;
        let mut kmp_dep_paths_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut rejected_kmp_paths_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut expect_actual_dep_paths_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut global_expect_actual_dep_paths: BTreeSet<String> = BTreeSet::new();
        let mut rejected_paths_by_root: BTreeMap<RootKey, BTreeSet<String>> = BTreeMap::new();
        let mut java_paths_by_root: BTreeMap<RootKey, BTreeSet<String>> = BTreeMap::new();

        for ext in extractions.values() {
            match &ext.source_root {
                KotlinSourceRoot::Kmp { module_prefix, .. } => {
                    kmp_modules.insert(module_prefix.clone());
                    kmp_dep_paths_by_mod
                        .entry(module_prefix.clone())
                        .or_default()
                        .insert(ext.rel_path.clone());
                    if ext.has_kmp_expect_actual {
                        expect_actual_modules.insert(module_prefix.clone());
                        expect_actual_dep_paths_by_mod
                            .entry(module_prefix.clone())
                            .or_default()
                            .insert(ext.rel_path.clone());
                    }
                }
                KotlinSourceRoot::Clean { module_prefix, .. } => {
                    if ext.has_kmp_expect_actual {
                        expect_actual_modules.insert(module_prefix.clone());
                        expect_actual_dep_paths_by_mod
                            .entry(module_prefix.clone())
                            .or_default()
                            .insert(ext.rel_path.clone());
                    }
                }
                KotlinSourceRoot::Unclassified => {
                    if ext.has_kmp_expect_actual {
                        global_expect_actual = true;
                        global_expect_actual_dep_paths.insert(ext.rel_path.clone());
                    }
                }
            }
        }
        for rej in &inventory.rejected_kt_paths {
            if let KotlinSourceRoot::Kmp { module_prefix, .. } = KotlinSourceRoot::classify(rej) {
                kmp_modules.insert(module_prefix.clone());
                rejected_kmp_paths_by_mod
                    .entry(module_prefix)
                    .or_default()
                    .insert(rej.clone());
            }
        }

        let mut rejected_roots = BTreeSet::new();
        for rej in &inventory.rejected_kt_paths {
            if let KotlinSourceRoot::Clean {
                module_prefix,
                source_set,
            } = KotlinSourceRoot::classify(rej)
            {
                let rk = RootKey {
                    module_prefix,
                    source_set,
                };
                rejected_paths_by_root
                    .entry(rk.clone())
                    .or_default()
                    .insert(rej.clone());
                rejected_roots.insert(rk);
            }
        }

        let mut java_roots = BTreeSet::new();
        for jp in &inventory.colocated_java_paths {
            if let Some(rk) = classify_java_root(jp) {
                java_paths_by_root
                    .entry(rk.clone())
                    .or_default()
                    .insert(jp.clone());
                java_roots.insert(rk);
            }
        }

        let mut root_taints = BTreeMap::new();
        let mut known_packages: BTreeMap<RootKey, BTreeSet<String>> = BTreeMap::new();
        let mut top_level_by_pkg_name: KotlinPkgSymbolMap<'a> = BTreeMap::new();
        let mut top_level_by_fq: BTreeMap<
            (RootKey, String),
            Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>,
        > = BTreeMap::new();
        let mut types_by_pkg_name: KotlinPkgSymbolMap<'a> = BTreeMap::new();
        let mut types_by_fq: BTreeMap<
            (RootKey, String),
            Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>,
        > = BTreeMap::new();
        let mut foreign_exports = KotlinForeignExports::new();
        let mut source_sets_by_module_name: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
        let mut symbol_by_key = BTreeMap::new();
        let mut companion_by_class = BTreeMap::new();
        let mut members_by_container: BTreeMap<
            String,
            Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)>,
        > = BTreeMap::new();

        for ext in extractions.values() {
            if let KotlinSourceRoot::Clean {
                module_prefix,
                source_set,
            } = &ext.source_root
            {
                let rk = RootKey {
                    module_prefix: module_prefix.clone(),
                    source_set: source_set.clone(),
                };
                for sym in &ext.symbols {
                    foreign_exports.entry(fq_join(&ext.package_name, &sym.name))
                        .or_default().push((&ext.rel_path, module_prefix, source_set));
                    source_sets_by_module_name.entry((module_prefix, &sym.name))
                        .or_default().insert(source_set);
                }
                if kmp_modules.contains(module_prefix) {
                    root_taints.insert(rk.clone(), "kmp_module_taint");
                } else if global_expect_actual || expect_actual_modules.contains(module_prefix) {
                    root_taints.insert(rk.clone(), "expect_actual_taint");
                } else if rejected_roots.contains(&rk) {
                    root_taints.insert(rk.clone(), "rejected_kotlin_sources_in_root");
                } else if java_roots.contains(&rk) {
                    root_taints.insert(rk.clone(), "colocated_java_sources_unsupported");
                }

                if !ext.poisoned_header {
                    known_packages
                        .entry(rk.clone())
                        .or_default()
                        .insert(ext.package_name.clone());
                    for sym in &ext.symbols {
                        symbol_by_key.insert(sym.key.clone(), (ext, sym));
                        if sym.kind == "module" {
                            continue;
                        }
                        if sym.container.is_none() {
                            if matches!(sym.kind.as_str(), "class" | "interface" | "object") {
                                types_by_pkg_name
                                    .entry((rk.clone(), ext.package_name.clone(), sym.name.clone()))
                                    .or_default()
                                    .push((ext, sym));
                                let fq = fq_join(&ext.package_name, &sym.name);
                                types_by_fq
                                    .entry((rk.clone(), fq))
                                    .or_default()
                                    .push((ext, sym));
                            }
                            if matches!(sym.kind.as_str(), "function" | "class" | "object") {
                                top_level_by_pkg_name
                                    .entry((rk.clone(), ext.package_name.clone(), sym.name.clone()))
                                    .or_default()
                                    .push((ext, sym));
                                let fq = fq_join(&ext.package_name, &sym.name);
                                top_level_by_fq
                                    .entry((rk.clone(), fq))
                                    .or_default()
                                    .push((ext, sym));
                            }
                        } else if let Some(ref cont) = sym.container {
                            let parent_key = if sym.is_companion {
                                format!("{}::{cont}#class", ext.rel_path)
                            } else {
                                // Could be class, object, or companion_object
                                cont.clone()
                            };
                            if sym.is_companion {
                                companion_by_class.insert(parent_key, sym.key.clone());
                            }
                            let cont_key = format!("{}::{cont}", ext.rel_path);
                            members_by_container
                                .entry(cont_key)
                                .or_default()
                                .push((ext, sym));
                        }
                    }
                }
            } else {
                for sym in &ext.symbols {
                    symbol_by_key.insert(sym.key.clone(), (ext, sym));
                }
            }
        }

        let mut idx = Self {
            extractions,
            foreign_exports,
            source_sets_by_module_name,
            kmp_modules,
            expect_actual_modules,
            global_expect_actual,
            rejected_roots,
            java_roots,
            kmp_dep_paths_by_mod,
            rejected_kmp_paths_by_mod,
            expect_actual_dep_paths_by_mod,
            global_expect_actual_dep_paths,
            rejected_paths_by_root,
            java_paths_by_root,
            root_taints,
            known_packages,
            top_level_by_pkg_name,
            top_level_by_fq,
            types_by_pkg_name,
            types_by_fq,
            symbol_by_key,
            direct_bases: BTreeMap::new(),
            has_unresolved_base: BTreeSet::new(),
            has_delegated_base: BTreeSet::new(),
            companion_by_class,
            members_by_container,
        };
        idx.precompute_heritage();
        idx
    }

    fn precompute_heritage(&mut self) {
        let mut bases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut unres = BTreeSet::new();
        let mut deleg = BTreeSet::new();
        for ext in self.extractions.values() {
            if self.taint_for(ext).is_some() || ext.poisoned_header {
                continue;
            }
            for sup in &ext.supertypes {
                if sup.is_delegated_by {
                    deleg.insert(sup.owner_class_key.clone());
                    unres.insert(sup.owner_class_key.clone());
                    continue;
                }
                match resolve_type_ref(ext, &sup.raw_type_name, self) {
                    Ok((_t_ext, t_sym)) => {
                        bases
                            .entry(sup.owner_class_key.clone())
                            .or_default()
                            .push(t_sym.key.clone());
                    }
                    Err(_) => {
                        unres.insert(sup.owner_class_key.clone());
                    }
                }
            }
        }
        self.direct_bases = bases;
        self.has_unresolved_base = unres;
        self.has_delegated_base = deleg;
    }

    fn taint_for(&self, ext: &KotlinFileExtraction) -> Option<&'static str> {
        match &ext.source_root {
            KotlinSourceRoot::Kmp { .. } => Some("kmp_module_taint"),
            KotlinSourceRoot::Unclassified => {
                if ext.has_kmp_expect_actual {
                    Some("expect_actual_taint")
                } else {
                    Some("kotlin_unclassified_source_root")
                }
            }
            KotlinSourceRoot::Clean {
                module_prefix,
                source_set,
            } => {
                let rk = RootKey {
                    module_prefix: module_prefix.clone(),
                    source_set: source_set.clone(),
                };
                self.root_taints.get(&rk).copied()
            }
        }
    }

    fn root_key(ext: &KotlinFileExtraction) -> Option<RootKey> {
        match &ext.source_root {
            KotlinSourceRoot::Clean {
                module_prefix,
                source_set,
            } => Some(RootKey {
                module_prefix: module_prefix.clone(),
                source_set: source_set.clone(),
            }),
            _ => None,
        }
    }

    fn members_of(&self, class_or_obj_key: &str) -> Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)> {
        let Some((file_part, rest)) = class_or_obj_key.split_once("::") else {
            return Vec::new();
        };
        let qual = rest.split('#').next().unwrap_or(rest);
        let prefix = format!("{file_part}::{qual}");
        self.members_by_container
            .get(&prefix)
            .cloned()
            .unwrap_or_default()
    }
}

fn resolve_all(
    extractions: &BTreeMap<String, KotlinFileExtraction>,
    inventory: &KotlinPhysicalInventory,
) -> (BTreeMap<String, FileResolutionOutput>, GraphIr) {
    let ctx = WorkspaceIndex::build(extractions, inventory);
    let mut per_file = BTreeMap::new();
    for (rel, ext) in extractions {
        per_file.insert(rel.clone(), resolve_file(ext, &ctx));
    }
    let graph = assemble_graph(&per_file);
    (per_file, graph)
}

fn assemble_graph(per_file: &BTreeMap<String, FileResolutionOutput>) -> GraphIr {
    let mut g = GraphIr::default();
    for out in per_file.values() {
        for n in &out.nodes {
            g.nodes.insert(n.canonical_key.clone(), std::sync::Arc::new(n.clone()));
        }
        for e in &out.edges {
            g.edges.insert(std::sync::Arc::new(e.clone()));
        }
        for u in &out.unresolved {
            g.unresolved_references.insert(std::sync::Arc::new(u.clone()));
        }
        g.files
            .insert(out.summary.rel_path.clone(), out.summary.clone());
        for dep in &out.file_deps {
            g.dependencies
                .forward_deps
                .entry(out.summary.rel_path.clone())
                .or_default()
                .insert(dep.clone());
            g.dependencies
                .reverse_deps
                .entry(dep.clone())
                .or_default()
                .insert(out.summary.rel_path.clone());
        }
        for wk in &out.waiter_keys {
            g.dependencies
                .unresolved_module_waiters
                .entry(wk.clone())
                .or_default()
                .insert(out.summary.rel_path.clone());
        }
    }
    let _: &ReverseDependencyIndex = &g.dependencies;
    g
}

impl<'a> WorkspaceIndex<'a> {
    fn context_taint_fp(&self, ext: &KotlinFileExtraction) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"KT_CTX_TAINT_V1\0");
        let rk = Self::root_key(ext);
        let mod_prefix = module_prefix_for_ext(ext);
        if let Some(mod_p) = mod_prefix {
            h.update(&(mod_p.len() as u32).to_le_bytes());
            h.update(mod_p.as_bytes());
            if let Some(kmp_paths) = self.kmp_dep_paths_by_mod.get(mod_p) {
                h.update(&(kmp_paths.len() as u64).to_le_bytes());
                for p in kmp_paths {
                    h.update(&(p.len() as u32).to_le_bytes());
                    h.update(p.as_bytes());
                }
            } else {
                h.update(&0u64.to_le_bytes());
            }
            if let Some(rkmp_paths) = self.rejected_kmp_paths_by_mod.get(mod_p) {
                h.update(&(rkmp_paths.len() as u64).to_le_bytes());
                for p in rkmp_paths {
                    h.update(&(p.len() as u32).to_le_bytes());
                    h.update(p.as_bytes());
                }
            } else {
                h.update(&0u64.to_le_bytes());
            }
            if let Some(exp_paths) = self.expect_actual_dep_paths_by_mod.get(mod_p) {
                h.update(&(exp_paths.len() as u64).to_le_bytes());
                for p in exp_paths {
                    h.update(&(p.len() as u32).to_le_bytes());
                    h.update(p.as_bytes());
                }
            } else {
                h.update(&0u64.to_le_bytes());
            }
        } else {
            h.update(&u32::MAX.to_le_bytes());
        }
        h.update(&(self.global_expect_actual_dep_paths.len() as u64).to_le_bytes());
        for p in &self.global_expect_actual_dep_paths {
            h.update(&(p.len() as u32).to_le_bytes());
            h.update(p.as_bytes());
        }
        if let Some(rk) = &rk {
            if let Some(rejs) = self.rejected_paths_by_root.get(rk) {
                h.update(&(rejs.len() as u64).to_le_bytes());
                for p in rejs {
                    h.update(&(p.len() as u32).to_le_bytes());
                    h.update(p.as_bytes());
                }
            } else {
                h.update(&0u64.to_le_bytes());
            }
            if let Some(javas) = self.java_paths_by_root.get(rk) {
                h.update(&(javas.len() as u64).to_le_bytes());
                for p in javas {
                    h.update(&(p.len() as u32).to_le_bytes());
                    h.update(p.as_bytes());
                }
            } else {
                h.update(&0u64.to_le_bytes());
            }
        }
        hex::encode(h.finalize().as_bytes())
    }
}

fn declaration_nodes(ext: &KotlinFileExtraction) -> Vec<IrNode> {
    ext
        .symbols
        .iter()
        .map(|s| IrNode {
            canonical_key: s.key.clone(),
            file_path: ext.rel_path.clone(),
            module_name: ext.package_name.clone(),
            container: s.container.clone(),
            name: s.name.clone(),
            qualified_name: s.qualified_name.clone(),
            kind: s.kind.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
            identity_kind: if s.kind == "module" {
                NodeIdentityKind::Module
            } else {
                NodeIdentityKind::Symbol
            },
            identity_stability: s.identity_stability,
            has_parse_error: s.has_parse_error,
            ast_v2_fp: s.fingerprint.as_ref().map(Fingerprint::as_storage_string),
            resolution_fp: ext.body_fp.clone(),
            docstring: None,
        })
        .collect()
}

fn resolve_file(ext: &KotlinFileExtraction, ctx: &WorkspaceIndex<'_>) -> FileResolutionOutput {
    resolve_file_with_admission(ext, ctx, None).expect("unmetered Kotlin resolution")
}

fn resolve_file_with_admission(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    mut admission: Option<&mut ResolverOutputAdmission>,
) -> Result<FileResolutionOutput, ResourceBudgetError> {
    let mut edges = Vec::new();
    let mut unresolved = Vec::new();
    let mut file_deps = BTreeSet::new();
    let mut waiter_keys = BTreeSet::new();

    let taint = ctx.taint_for(ext);
    if taint.is_some() {
        if let Some(mod_prefix) = module_prefix_for_ext(ext) {
            if ctx.kmp_modules.contains(mod_prefix)
                || ctx.expect_actual_modules.contains(mod_prefix)
                || ctx.global_expect_actual
            {
                waiter_keys.insert(format!("kt:mod_taint:{}", mod_waiter_id(mod_prefix)));
            }
            if let Some(kmp_paths) = ctx.kmp_dep_paths_by_mod.get(mod_prefix) {
                for dep in kmp_paths {
                    if dep != &ext.rel_path {
                        file_deps.insert(dep.clone());
                    }
                }
            }
            if let Some(exp_paths) = ctx.expect_actual_dep_paths_by_mod.get(mod_prefix) {
                for dep in exp_paths {
                    if dep != &ext.rel_path {
                        file_deps.insert(dep.clone());
                    }
                }
            }
        } else if ctx.global_expect_actual {
            waiter_keys.insert(format!("kt:mod_taint:{}", mod_waiter_id("")));
        }
        for dep in &ctx.global_expect_actual_dep_paths {
            if dep != &ext.rel_path {
                file_deps.insert(dep.clone());
            }
        }
        if let Some(rk) = WorkspaceIndex::root_key(ext) {
            if ctx.rejected_roots.contains(&rk) {
                waiter_keys.insert(format!("kt:root_rej:{}", root_waiter_id(&rk)));
            }
            if ctx.java_roots.contains(&rk) {
                waiter_keys.insert(format!("kt:root_java:{}", root_waiter_id(&rk)));
            }
        }
    }

    if !ext.poisoned_header {
        if let Some(taint_detail) = taint {
            for sup in &ext.supertypes {
                ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(sup.owner_class_key.clone()),
                    line: sup.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: sup.raw_type_name.clone(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: taint_detail.to_string(),
                    },
                });
            }
            for cs in &ext.call_sites {
                ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
                let raw = call_raw_target(&cs.form);
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: raw,
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: taint_detail.to_string(),
                    },
                });
            }
        } else {
            resolve_supertypes(
                ext,
                ctx,
                &mut edges,
                &mut unresolved,
                &mut file_deps,
                &mut waiter_keys,
                &mut admission,
            )?;
            resolve_ctor_delegations(ext, ctx, &mut edges, &mut unresolved, &mut file_deps, &mut admission)?;
            resolve_call_sites(
                ext,
                ctx,
                &mut edges,
                &mut unresolved,
                &mut file_deps,
                &mut waiter_keys,
                &mut admission,
            )?;
        }
    }

    ResolverOutputAdmission::record_step(&mut admission, &edges, &unresolved)?;
    let nodes = declaration_nodes(ext);

    unresolved.sort();
    unresolved.dedup();
    let completeness = if !unresolved.is_empty() || ext.parse_error_count > 0 || taint.is_some() {
        IrResolutionCompleteness::ConservativeApproximate
    } else {
        IrResolutionCompleteness::Complete
    };
    let ctx_fp = ctx.context_taint_fp(ext);
    let file_resolution_fp =
        compute_file_res_fp(ext, taint, &ctx_fp, &edges, &unresolved, &file_deps, &waiter_keys);
    let resolution_fp = file_resolution_fp.clone();

    let summary = FileIrSummary {
        rel_path: ext.rel_path.clone(),
        module_name: ext.package_name.clone(),
        content_blake3: ext.body_fp.clone(),
        body_fp: ext.body_fp.clone(),
        resolution_fp: resolution_fp.clone(),
        resolution_completeness: completeness,
        has_wildcard_import: ext.has_wildcard_import,
        parse_error_count: ext.parse_error_count,
        capability: FileCapability {
            language: "kotlin".to_string(),
            analysis_tier: 1,
            parse_status: ext.parse_status.as_str().to_string(),
            symbol_resolution: if ext.parse_status == KotlinParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "ast_v2_local".to_string()
            },
            call_graph: if ext.parse_status == KotlinParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "kotlin_ast_v2_cross_file".to_string()
            },
            unresolved_references: unresolved.len() as u32,
        },
    };

    Ok(FileResolutionOutput {
        nodes,
        edges,
        unresolved,
        file_deps,
        waiter_keys,
        summary,
        file_resolution_fp,
        resolution_fp,
    })
}

fn resolve_supertypes(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    file_deps: &mut BTreeSet<String>,
    waiter_keys: &mut BTreeSet<String>,
    admission: &mut Option<&mut ResolverOutputAdmission>,
) -> Result<(), ResourceBudgetError> {
    let owner_is_interface = ctx
        .symbol_by_key
        .get(ext.supertypes.first().map(|s| s.owner_class_key.as_str()).unwrap_or(""))
        .is_some_and(|(_, s)| s.is_interface);
    let _ = owner_is_interface;

    for sup in &ext.supertypes {
        ResolverOutputAdmission::record_step(admission, edges, unresolved)?;
        if sup.is_delegated_by {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(sup.owner_class_key.clone()),
                line: sup.line,
                kind: UnresolvedRefKind::Inheritance,
                raw_target: sup.raw_type_name.clone(),
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "kotlin_delegated_supertype_unsupported".to_string(),
                },
            });
            continue;
        }
        let owner_sym = ctx.symbol_by_key.get(&sup.owner_class_key).map(|x| x.1);
        let owner_iface = owner_sym.is_some_and(|s| s.is_interface);

        match resolve_type_ref(ext, &sup.raw_type_name, ctx) {
            Ok((t_ext, t_sym)) => {
                if t_ext.rel_path != ext.rel_path {
                    file_deps.insert(t_ext.rel_path.clone());
                }
                if !t_sym.is_interface && t_sym.modality == KotlinModality::Final {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(sup.owner_class_key.clone()),
                        line: sup.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: sup.raw_type_name.clone(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "kotlin_final_superclass_blocker".to_string(),
                        },
                    });
                    continue;
                }
                if !t_sym.is_interface
                    && t_sym.modality == KotlinModality::Sealed
                    && t_ext.rel_path != ext.rel_path
                {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(sup.owner_class_key.clone()),
                        line: sup.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: sup.raw_type_name.clone(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "sealed_inheritance_unproven_module".to_string(),
                        },
                    });
                    continue;
                }
                if t_sym.visibility == KotlinVisibility::Internal && t_ext.rel_path != ext.rel_path
                {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(sup.owner_class_key.clone()),
                        line: sup.line,
                        kind: UnresolvedRefKind::Inheritance,
                        raw_target: sup.raw_type_name.clone(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "internal_visibility_unproven_module".to_string(),
                        },
                    });
                    continue;
                }
                let prov = if owner_iface && t_sym.is_interface {
                    EdgeProvenanceKind::InterfaceExtends
                } else if t_sym.is_interface {
                    EdgeProvenanceKind::ImplementsInterface
                } else {
                    EdgeProvenanceKind::ExplicitClassBase
                };
                emit_kt_edge_checking_ordinal(
                    sup.owner_class_key.clone(),
                    t_sym,
                    RelationKind::Inherits,
                    prov,
                    &ext.rel_path,
                    sup.line,
                    UnresolvedRefKind::Inheritance,
                    sup.raw_type_name.clone(),
                    edges,
                    unresolved,
                );

                if sup.has_ctor_args && !t_sym.is_interface {
                    if let Some(ref owner_ctor) = sup.owner_ctor_key {
                        let ctors = find_constructors(t_sym, ctx);
                        match resolve_overload(ext, &ctors, &sup.ctor_args, ctx) {
                            Ok(target_ctor) => {
                                let ctor_prov = if target_ctor.0.rel_path == ext.rel_path {
                                    EdgeProvenanceKind::LexicalDirectCall
                                } else {
                                    EdgeProvenanceKind::ImportedDirectCall
                                };
                                emit_kt_edge_checking_ordinal(
                                    owner_ctor.clone(),
                                    target_ctor.1,
                                    RelationKind::Calls,
                                    ctor_prov,
                                    &ext.rel_path,
                                    sup.line,
                                    UnresolvedRefKind::Call,
                                    sup.raw_type_name.clone(),
                                    edges,
                                    unresolved,
                                );
                            }
                            Err(reason) => {
                                unresolved.push(UnresolvedReference {
                                    file: ext.rel_path.clone(),
                                    enclosing_symbol: Some(owner_ctor.clone()),
                                    line: sup.line,
                                    kind: UnresolvedRefKind::Call,
                                    raw_target: sup.raw_type_name.clone(),
                                    reason,
                                });
                            }
                        }
                    }
                }
            }
            Err(reason) => {
                waiter_keys.insert(format!(
                    "kt:fqn:{}",
                    fq_join(&ext.package_name, &sup.simple_name)
                ));
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(sup.owner_class_key.clone()),
                    line: sup.line,
                    kind: UnresolvedRefKind::Inheritance,
                    raw_target: sup.raw_type_name.clone(),
                    reason,
                });
            }
        }
    }
    ResolverOutputAdmission::record_step(admission, edges, unresolved)
}

fn resolve_ctor_delegations(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    file_deps: &mut BTreeSet<String>,
    admission: &mut Option<&mut ResolverOutputAdmission>,
) -> Result<(), ResourceBudgetError> {
    for deleg in &ext.ctor_delegations {
        ResolverOutputAdmission::record_step(admission, edges, unresolved)?;
        let target_class_opt = if deleg.is_this {
            ctx.symbol_by_key.get(&deleg.owner_class_key).copied()
        } else {
            ctx.direct_bases
                .get(&deleg.owner_class_key)
                .and_then(|bs| {
                    bs.iter()
                        .filter_map(|bk| ctx.symbol_by_key.get(bk).copied())
                        .find(|(_, s)| !s.is_interface)
                })
        };
        let Some((t_ext, t_cls)) = target_class_opt else {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(deleg.ctor_key.clone()),
                line: deleg.line,
                kind: UnresolvedRefKind::Call,
                raw_target: if deleg.is_this {
                    "this".to_string()
                } else {
                    "super".to_string()
                },
                reason: UnresolvedRefReason::ExternalOrMissingModule,
            });
            continue;
        };
        if t_ext.rel_path != ext.rel_path {
            file_deps.insert(t_ext.rel_path.clone());
        }
        let ctors = find_constructors(t_cls, ctx);
        match resolve_overload(ext, &ctors, &deleg.args, ctx) {
            Ok((c_ext, c_sym)) => {
                let prov = if c_ext.rel_path == ext.rel_path {
                    EdgeProvenanceKind::LexicalDirectCall
                } else {
                    EdgeProvenanceKind::ImportedDirectCall
                };
                emit_kt_edge_checking_ordinal(
                    deleg.ctor_key.clone(),
                    c_sym,
                    RelationKind::Calls,
                    prov,
                    &ext.rel_path,
                    deleg.line,
                    UnresolvedRefKind::Call,
                    c_sym.name.clone(),
                    edges,
                    unresolved,
                );
            }
            Err(reason) => {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(deleg.ctor_key.clone()),
                    line: deleg.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: if deleg.is_this {
                        "this".to_string()
                    } else {
                        "super".to_string()
                    },
                    reason,
                });
            }
        }
    }
    ResolverOutputAdmission::record_step(admission, edges, unresolved)
}

fn resolve_call_sites(
    ext: &KotlinFileExtraction,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    file_deps: &mut BTreeSet<String>,
    waiter_keys: &mut BTreeSet<String>,
    admission: &mut Option<&mut ResolverOutputAdmission>,
) -> Result<(), ResourceBudgetError> {
    for cs in &ext.call_sites {
        ResolverOutputAdmission::record_step(admission, edges, unresolved)?;
        match &cs.form {
            KotlinCallForm::Dynamic {
                raw_target,
                is_receiver_dynamic,
            } => {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: raw_target.clone(),
                    reason: if *is_receiver_dynamic {
                        UnresolvedRefReason::DynamicReceiver
                    } else {
                        UnresolvedRefReason::DynamicCallee
                    },
                });
            }
            KotlinCallForm::Direct {
                callee_name,
                has_type_args,
            } => {
                resolve_direct_call(
                    ext,
                    cs,
                    callee_name,
                    *has_type_args,
                    ctx,
                    edges,
                    unresolved,
                    file_deps,
                    waiter_keys,
                );
            }
            KotlinCallForm::Qualified {
                receiver_expr,
                callee_name,
                is_safe_call,
                receiver_is_this,
                receiver_is_super,
                super_qualifier,
                receiver_binding,
            } => {
                resolve_qualified_call(
                    ext,
                    cs,
                    receiver_expr,
                    callee_name,
                    *is_safe_call,
                    *receiver_is_this,
                    *receiver_is_super,
                    super_qualifier.as_deref(),
                    receiver_binding.as_ref(),
                    ctx,
                    edges,
                    unresolved,
                    file_deps,
                    waiter_keys,
                );
            }
        }
    }
    ResolverOutputAdmission::record_step(admission, edges, unresolved)
}

#[allow(clippy::too_many_arguments)]
fn resolve_direct_call(
    ext: &KotlinFileExtraction,
    cs: &KotlinCallSite,
    callee_name: &str,
    has_type_args: bool,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    file_deps: &mut BTreeSet<String>,
    waiter_keys: &mut BTreeSet<String>,
) {
    // 1. Local lexical shadow (KT-C05b, KT-C05c, KT-C05e)
    if cs.local_shadow.is_some() {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::DynamicCallee,
        });
        return;
    }

    // 2. Smart-cast P1-P4 check on any non-final or nullable arg before overload resolution
    if let Some(sc_err) = check_args_smart_cast(ext, &cs.args, ctx) {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: sc_err,
        });
        return;
    }

    // 3. C4a: Enclosing class/object/interface self-method lookup
    if let Some(ref cls_key) = cs.enclosing_class_key {
        let own_methods: Vec<_> = ctx
            .members_of(cls_key)
            .into_iter()
            .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
            .collect();
        if !own_methods.is_empty() {
            if cs.enclosing_is_interface {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: UnresolvedRefReason::DynamicReceiver,
                });
                return;
            }
            match resolve_overload(ext, &own_methods, &cs.args, ctx) {
                Ok((_, m_sym)) => {
                    if m_sym.modality == KotlinModality::Final
                        || m_sym.visibility == KotlinVisibility::Private
                    {
                        emit_kt_edge_checking_ordinal(
                            cs.enclosing_symbol.clone(),
                            m_sym,
                            RelationKind::Calls,
                            EdgeProvenanceKind::SelfDirectMethodCall,
                            &ext.rel_path,
                            cs.line,
                            UnresolvedRefKind::Call,
                            callee_name.to_string(),
                            edges,
                            unresolved,
                        );
                    } else {
                        unresolved.push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target: callee_name.to_string(),
                            reason: UnresolvedRefReason::DynamicReceiver,
                        });
                    }
                    return;
                }
                Err(reason) => {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    });
                    return;
                }
            }
        }
        // Implicit companion receiver check (KT-C08c)
        if !cs.enclosing_is_companion {
            if let Some(comp_key) = ctx.companion_by_class.get(cls_key) {
                let comp_has = ctx
                    .members_of(comp_key)
                    .into_iter()
                    .any(|(_, s)| s.kind == "method" && s.name == callee_name);
                if comp_has {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason: UnresolvedRefReason::UnsupportedBuildConfig {
                            detail: "kotlin_implicit_companion_receiver_deferred".to_string(),
                        },
                    });
                    return;
                }
            }
        }
    }

    let Some(rk) = WorkspaceIndex::root_key(ext) else {
        return;
    };

    // 4. Tower L3a: Explicit / aliased imports
    let matching_imports: Vec<_> = ext
        .imports
        .iter()
        .filter_map(|imp| match &imp.kind {
            KotlinImportKind::Explicit { fq_path, alias } => {
                let local_name = alias
                    .as_deref()
                    .unwrap_or_else(|| fq_path.rsplit('.').next().unwrap_or(fq_path));
                if local_name == callee_name {
                    Some(fq_path.clone())
                } else {
                    None
                }
            }
            KotlinImportKind::Wildcard { .. } => None,
        })
        .collect();

    if !matching_imports.is_empty() {
        let mut l3a_fns = Vec::new();
        let mut l3a_classes = Vec::new();
        let mut l3a_blocked: Option<UnresolvedRefReason> = None;
        let mut l3a_blocked_files: BTreeSet<String> = BTreeSet::new();

        for fq in &matching_imports {
            if let Some(cands) = ctx.top_level_by_fq.get(&(rk.clone(), fq.clone())) {
                for &(c_ext, c_sym) in cands {
                    if c_sym.kind == "function" {
                        if !c_sym.type_params.is_empty() {
                            l3a_blocked = Some(UnresolvedRefReason::DynamicCallee);
                            if c_ext.rel_path != ext.rel_path {
                                l3a_blocked_files.insert(c_ext.rel_path.clone());
                            }
                            continue;
                        }
                        if is_accessible(ext, c_ext, c_sym) {
                            l3a_fns.push((c_ext, c_sym));
                        } else if c_sym.visibility == KotlinVisibility::Internal {
                            l3a_blocked = Some(UnresolvedRefReason::UnsupportedBuildConfig {
                                detail: "internal_visibility_unproven_module".to_string(),
                            });
                            if c_ext.rel_path != ext.rel_path {
                                l3a_blocked_files.insert(c_ext.rel_path.clone());
                            }
                        }
                    } else if c_sym.kind == "class" {
                        l3a_classes.push((c_ext, c_sym));
                    }
                }
            }
        }

        if let Some(blk) = l3a_blocked {
            if l3a_fns.is_empty() && l3a_classes.is_empty() {
                file_deps.extend(l3a_blocked_files);
                for fq in &matching_imports {
                    waiter_keys.insert(format!("kt:fqn:{fq}"));
                    waiter_keys.insert(format!("kt:pkg:{fq}"));
                }
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: blk,
                });
                return;
            }
        }

        if !l3a_fns.is_empty() && !l3a_classes.is_empty() {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "kotlin_ctor_function_collision_blocker".to_string(),
                },
            });
            return;
        }

        if !l3a_fns.is_empty() {
            match resolve_overload(ext, &l3a_fns, &cs.args, ctx) {
                Ok((t_ext, t_sym)) => {
                    if t_ext.rel_path != ext.rel_path {
                        file_deps.insert(t_ext.rel_path.clone());
                    }
                    emit_kt_edge_checking_ordinal(
                        cs.enclosing_symbol.clone(),
                        t_sym,
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        &ext.rel_path,
                        cs.line,
                        UnresolvedRefKind::Call,
                        callee_name.to_string(),
                        edges,
                        unresolved,
                    );
                    return;
                }
                Err(
                    UnresolvedRefReason::SymbolNotFoundInModule
                    | UnresolvedRefReason::DynamicCallee,
                ) => {
                    // Inapplicable L3a overload falls through to L3b (KT-C03b)
                }
                Err(reason) => {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    });
                    return;
                }
            }
        } else if !l3a_classes.is_empty() {
            if has_type_args && l3a_classes.iter().any(|(_, c)| !c.type_params.is_empty()) {
                return;
            }
            let ctors: Vec<_> = l3a_classes
                .iter()
                .flat_map(|(_, cls)| find_constructors(cls, ctx))
                .collect();
            if ctors.is_empty() {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: UnresolvedRefReason::SymbolNotFoundInModule,
                });
                return;
            }
            match resolve_overload(ext, &ctors, &cs.args, ctx) {
                Ok((t_ext, t_sym)) => {
                    if t_ext.rel_path != ext.rel_path {
                        file_deps.insert(t_ext.rel_path.clone());
                    }
                    emit_kt_edge_checking_ordinal(
                        cs.enclosing_symbol.clone(),
                        t_sym,
                        RelationKind::Calls,
                        EdgeProvenanceKind::ImportedDirectCall,
                        &ext.rel_path,
                        cs.line,
                        UnresolvedRefKind::Call,
                        callee_name.to_string(),
                        edges,
                        unresolved,
                    );
                }
                Err(reason) => {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    });
                }
            }
            return;
        } else {
            // Report the first blocked file in canonical path order (KT-C02d/e).
            let first_blocked = matching_imports.iter()
                .filter_map(|fq| ctx.foreign_exports.get(fq))
                .filter_map(|matches| matches.iter().find(|&&(_, module, source_set)| {
                    module != rk.module_prefix || source_set != rk.source_set
                }))
                .min_by_key(|&&(path, _, _)| path);
            if let Some(&(_, module, _)) = first_blocked {
                let detail = if module != rk.module_prefix {
                    "cross_module_blocked"
                } else {
                    "cross_source_root_blocked"
                };
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason: UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: detail.to_string(),
                    },
                });
                return;
            }
            // Unresolved explicit import blocks fallthrough to same-package peer (KT-C04d)
            for fq in &matching_imports {
                waiter_keys.insert(format!("kt:fqn:{fq}"));
            }
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::ExternalOrMissingModule,
            });
            return;
        }
    }

    // 5. Tower L3b: Same-file + same-package same-root peers
    let mut l3b_fns = Vec::new();
    let mut l3b_classes = Vec::new();
    let mut l3b_internal_blocked = false;
    if let Some(cands) = ctx
        .top_level_by_pkg_name
        .get(&(rk.clone(), ext.package_name.clone(), callee_name.to_string()))
    {
        for &(c_ext, c_sym) in cands {
            if c_sym.kind == "function" {
                if is_accessible(ext, c_ext, c_sym) {
                    l3b_fns.push((c_ext, c_sym));
                } else if c_sym.visibility == KotlinVisibility::Internal {
                    l3b_internal_blocked = true;
                }
            } else if c_sym.kind == "class" && is_accessible(ext, c_ext, c_sym) {
                l3b_classes.push((c_ext, c_sym));
            }
        }
    }

    if !l3b_fns.is_empty() && !l3b_classes.is_empty() {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "kotlin_ctor_function_collision_blocker".to_string(),
            },
        });
        return;
    }

    if !l3b_fns.is_empty() {
        match resolve_overload(ext, &l3b_fns, &cs.args, ctx) {
            Ok((t_ext, t_sym)) => {
                if t_ext.rel_path != ext.rel_path {
                    file_deps.insert(t_ext.rel_path.clone());
                }
                emit_kt_edge_checking_ordinal(
                    cs.enclosing_symbol.clone(),
                    t_sym,
                    RelationKind::Calls,
                    EdgeProvenanceKind::LexicalDirectCall,
                    &ext.rel_path,
                    cs.line,
                    UnresolvedRefKind::Call,
                    callee_name.to_string(),
                    edges,
                    unresolved,
                );
                return;
            }
            Err(reason) => {
                for &(c_ext, _) in &l3b_fns {
                    if c_ext.rel_path != ext.rel_path {
                        file_deps.insert(c_ext.rel_path.clone());
                    }
                }
                let fq = fq_join(&ext.package_name, callee_name);
                waiter_keys.insert(format!("kt:pkg:{fq}"));
                if !ext.package_name.is_empty() {
                    waiter_keys.insert(format!("kt:pkg:{}", ext.package_name));
                }
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason,
                });
                return;
            }
        }
    }

    if !l3b_classes.is_empty() {
        if has_type_args && l3b_classes.iter().any(|(_, c)| !c.type_params.is_empty()) {
            return;
        }
        let ctors: Vec<_> = l3b_classes
            .iter()
            .flat_map(|(_, cls)| find_constructors(cls, ctx))
            .collect();
        if ctors.is_empty() {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::SymbolNotFoundInModule,
            });
            return;
        }
        match resolve_overload(ext, &ctors, &cs.args, ctx) {
            Ok((t_ext, t_sym)) => {
                if t_ext.rel_path != ext.rel_path {
                    file_deps.insert(t_ext.rel_path.clone());
                }
                emit_kt_edge_checking_ordinal(
                    cs.enclosing_symbol.clone(),
                    t_sym,
                    RelationKind::Calls,
                    EdgeProvenanceKind::LexicalDirectCall,
                    &ext.rel_path,
                    cs.line,
                    UnresolvedRefKind::Call,
                    callee_name.to_string(),
                    edges,
                    unresolved,
                );
            }
            Err(reason) => {
                for &(c_ext, _) in &ctors {
                    if c_ext.rel_path != ext.rel_path {
                        file_deps.insert(c_ext.rel_path.clone());
                    }
                }
                let fq = fq_join(&ext.package_name, callee_name);
                waiter_keys.insert(format!("kt:pkg:{fq}"));
                if !ext.package_name.is_empty() {
                    waiter_keys.insert(format!("kt:pkg:{}", ext.package_name));
                }
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target: callee_name.to_string(),
                    reason,
                });
            }
        }
        return;
    }

    if l3b_internal_blocked {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "internal_visibility_unproven_module".to_string(),
            },
        });
        return;
    }

    // 6. Tower L3c: Wildcard imports (pkg.*)
    let wildcards: Vec<_> = ext
        .imports
        .iter()
        .filter_map(|imp| match &imp.kind {
            KotlinImportKind::Wildcard { package_prefix } => Some(package_prefix.clone()),
            KotlinImportKind::Explicit { .. } => None,
        })
        .collect();
    if !wildcards.is_empty() {
        let mut unknown_wildcard = false;
        let mut l3c_fns = Vec::new();
        for wpkg in &wildcards {
            if !ctx
                .known_packages
                .get(&rk)
                .is_some_and(|ps| ps.contains(wpkg))
            {
                unknown_wildcard = true;
                waiter_keys.insert(format!("kt:pkg:{wpkg}"));
                waiter_keys.insert(format!("kt:pkg:{}.{}", wpkg, callee_name));
                continue;
            }
            if let Some(cands) =
                ctx.top_level_by_pkg_name
                    .get(&(rk.clone(), wpkg.clone(), callee_name.to_string()))
            {
                for &(c_ext, c_sym) in cands {
                    if c_sym.kind == "function" && is_accessible(ext, c_ext, c_sym) {
                        l3c_fns.push((c_ext, c_sym));
                    }
                }
            }
        }
        if unknown_wildcard {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target: callee_name.to_string(),
                reason: UnresolvedRefReason::WildcardSourceUnavailable,
            });
            return;
        }
        if !l3c_fns.is_empty() {
            match resolve_overload(ext, &l3c_fns, &cs.args, ctx) {
                Ok((t_ext, t_sym)) => {
                    if t_ext.rel_path != ext.rel_path {
                        file_deps.insert(t_ext.rel_path.clone());
                    }
                    edges.push(IrEdge::new(
                        cs.enclosing_symbol.clone(),
                        t_sym.key.clone(),
                        RelationKind::Calls,
                                                EdgeProvenanceKind::WildcardImportResolution,
                        ext.rel_path.clone(),
                        cs.line,                    Vec::new(),
                ));
                    return;
                }
                Err(reason) => {
                    for &(c_ext, _) in &l3c_fns {
                        if c_ext.rel_path != ext.rel_path {
                            file_deps.insert(c_ext.rel_path.clone());
                        }
                    }
                    for wpkg in &wildcards {
                        waiter_keys.insert(format!("kt:pkg:{wpkg}"));
                        waiter_keys.insert(format!("kt:pkg:{wpkg}.{callee_name}"));
                    }
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target: callee_name.to_string(),
                        reason,
                    });
                    return;
                }
            }
        }
    }

    // 7. Check cross-source-root boundary within the same module (KT-C02d).
    if ctx.source_sets_by_module_name.get(&(rk.module_prefix.as_str(), callee_name))
        .is_some_and(|sets| sets.len() > usize::from(sets.contains(rk.source_set.as_str())))
    {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target: callee_name.to_string(),
            reason: UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "cross_source_root_blocked".to_string(),
            },
        });
        return;
    }

    let fq = fq_join(&ext.package_name, callee_name);
    waiter_keys.insert(format!("kt:fqn:{fq}"));
    waiter_keys.insert(format!("kt:pkg:{fq}"));
    if !ext.package_name.is_empty() {
        waiter_keys.insert(format!("kt:pkg:{}", ext.package_name));
    }
    unresolved.push(UnresolvedReference {
        file: ext.rel_path.clone(),
        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
        line: cs.line,
        kind: UnresolvedRefKind::Call,
        raw_target: callee_name.to_string(),
        reason: UnresolvedRefReason::ExternalOrMissingModule,
    });
}

#[allow(clippy::too_many_arguments)]
fn resolve_qualified_call(
    ext: &KotlinFileExtraction,
    cs: &KotlinCallSite,
    receiver_expr: &str,
    callee_name: &str,
    is_safe_call: bool,
    receiver_is_this: bool,
    receiver_is_super: bool,
    super_qualifier: Option<&str>,
    receiver_binding: Option<&crate::kotlin_lang::KotlinReceiverBinding>,
    ctx: &WorkspaceIndex<'_>,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
    file_deps: &mut BTreeSet<String>,
    waiter_keys: &mut BTreeSet<String>,
) {
    let raw_target = if is_safe_call {
        format!("{receiver_expr}?.{callee_name}")
    } else {
        format!("{receiver_expr}.{callee_name}")
    };

    if is_safe_call {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target,
            reason: UnresolvedRefReason::DynamicReceiver,
        });
        return;
    }

    // 1. C4a: `this.m(...)`
    if receiver_is_this {
        let Some(ref cls_key) = cs.enclosing_class_key else {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::DynamicReceiver,
            });
            return;
        };
        if cs.enclosing_is_interface {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::DynamicReceiver,
            });
            return;
        }
        let own: Vec<_> = ctx
            .members_of(cls_key)
            .into_iter()
            .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
            .collect();
        match resolve_overload(ext, &own, &cs.args, ctx) {
            Ok((_, m_sym))
                if m_sym.modality == KotlinModality::Final
                    || m_sym.visibility == KotlinVisibility::Private =>
            {
                emit_kt_edge_checking_ordinal(
                    cs.enclosing_symbol.clone(),
                    m_sym,
                    RelationKind::Calls,
                    EdgeProvenanceKind::SelfDirectMethodCall,
                    &ext.rel_path,
                    cs.line,
                    UnresolvedRefKind::Call,
                    raw_target,
                    edges,
                    unresolved,
                );
            }
            _ => {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::DynamicReceiver,
                });
            }
        }
        return;
    }

    // 2. C4b: `super.m(...)` / `super<T>.m(...)`
    if receiver_is_super {
        if super_qualifier.is_some() {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::UnsupportedBuildConfig {
                    detail: "kotlin_qualified_super_deferred".to_string(),
                },
            });
            return;
        }
        let Some(ref cls_key) = cs.enclosing_class_key else {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::UnboundName,
            });
            return;
        };
        let bases = ctx.direct_bases.get(cls_key).cloned().unwrap_or_default();
        let mut super_cands = Vec::new();
        for bk in &bases {
            for (m_ext, m_sym) in ctx.members_of(bk) {
                if m_sym.kind == "method"
                    && m_sym.name == callee_name
                    && m_sym.modality != KotlinModality::Abstract
                {
                    super_cands.push((m_ext, m_sym));
                }
            }
        }
        if bases.len() > 1 && super_cands.len() > 1 {
            let mut keys: Vec<String> = super_cands.iter().map(|(_, s)| s.key.clone()).collect();
            keys.sort();
            keys.dedup();
            if keys.len() > 1 {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::AmbiguousTarget { candidates: keys },
                });
                return;
            }
        }
        match resolve_overload(ext, &super_cands, &cs.args, ctx) {
            Ok((m_ext, m_sym)) => {
                if m_ext.rel_path != ext.rel_path {
                    file_deps.insert(m_ext.rel_path.clone());
                }
                edges.push(IrEdge::new(
                    cs.enclosing_symbol.clone(),
                    m_sym.key.clone(),
                    RelationKind::Calls,
                                        EdgeProvenanceKind::SuperMethodDispatch,
                    ext.rel_path.clone(),
                    cs.line,                    Vec::new(),
                ));
            }
            Err(reason) => {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason,
                });
            }
        }
        return;
    }

    // 3. C6: Typed local/parameter receiver (KT-C10a, KT-C10c, KT-C10e, KT-C09d, M7)
    if let Some(rb) = receiver_binding {
        if rb.nullable {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::DynamicReceiver,
            });
            return;
        }
        match resolve_type_ref(ext, &rb.base_type, ctx) {
            Ok((_t_ext, t_cls)) => {
                if ctx.has_delegated_base.contains(&t_cls.key) {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::DynamicReceiver,
                    });
                    return;
                }
                if t_cls.is_data && callee_name == "copy" {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::DynamicCallee,
                    });
                    return;
                }
                let members: Vec<_> = ctx
                    .members_of(&t_cls.key)
                    .into_iter()
                    .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
                    .collect();
                if members.is_empty() {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    });
                    return;
                }
                // Filter by visibility (including inherited protected per KT-C09d)
                let visible: Vec<_> = members
                    .into_iter()
                    .filter(|(m_ext, m_sym)| {
                        let eff_vis = effective_member_visibility(t_cls, m_sym, ctx);
                        match eff_vis {
                            KotlinVisibility::Public => true,
                            KotlinVisibility::Internal => m_ext.rel_path == ext.rel_path,
                            KotlinVisibility::Protected => {
                                cs.enclosing_class_key.as_deref() == Some(t_cls.key.as_str())
                            }
                            KotlinVisibility::Private => {
                                cs.enclosing_class_key.as_deref() == Some(t_cls.key.as_str())
                            }
                        }
                    })
                    .collect();
                if visible.is_empty() {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    });
                    return;
                }
                match resolve_overload(ext, &visible, &cs.args, ctx) {
                    Ok((m_ext, m_sym)) => {
                        if m_sym.modality != KotlinModality::Final {
                            unresolved.push(UnresolvedReference {
                                file: ext.rel_path.clone(),
                                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                                line: cs.line,
                                kind: UnresolvedRefKind::Call,
                                raw_target,
                                reason: UnresolvedRefReason::DynamicReceiver,
                            });
                            return;
                        }
                        if m_ext.rel_path != ext.rel_path {
                            file_deps.insert(m_ext.rel_path.clone());
                        }
                        edges.push(IrEdge::new(
                            cs.enclosing_symbol.clone(),
                            m_sym.key.clone(),
                            RelationKind::Calls,
                            EdgeProvenanceKind::TypeAnnotationMethodDispatch,
                            ext.rel_path.clone(),
                            cs.line,
                            Vec::new(),
                        ));
                    }
                    Err(reason) => {
                        unresolved.push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target,
                            reason,
                        });
                    }
                }
                return;
            }
            Err(
                reason @ (UnresolvedRefReason::AmbiguousTarget { .. }
                | UnresolvedRefReason::WildcardSourceUnavailable
                | UnresolvedRefReason::SymbolNotFoundInModule),
            ) => {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason,
                });
                return;
            }
            Err(_) => {
                if cs.receiver_shadow.is_some() {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::DynamicReceiver,
                    });
                    return;
                }
            }
        }
    }

    // If local non-typed variable shadows receiver (KT-C05d `val tools = 1; tools.work(1)`)
    if cs.receiver_shadow.is_some() {
        unresolved.push(UnresolvedReference {
            file: ext.rel_path.clone(),
            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
            line: cs.line,
            kind: UnresolvedRefKind::Call,
            raw_target,
            reason: UnresolvedRefReason::DynamicReceiver,
        });
        return;
    }

    // 4. C3: Explicit Object or Companion Object call (`Util.run(1)`, `Cls.make(1)`, `E.values()`)
    match resolve_type_ref(ext, receiver_expr, ctx) {
        Ok((t_ext, t_sym)) => {
            if t_sym.is_enum && callee_name == "values" {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::DynamicCallee,
                });
                return;
            }
            if t_sym.visibility == KotlinVisibility::Private && t_ext.rel_path != ext.rel_path {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::SymbolNotFoundInModule,
                });
                return;
            }
            if ctx.has_unresolved_base.contains(&t_sym.key) {
                unresolved.push(UnresolvedReference {
                    file: ext.rel_path.clone(),
                    enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                    line: cs.line,
                    kind: UnresolvedRefKind::Call,
                    raw_target,
                    reason: UnresolvedRefReason::DynamicReceiver,
                });
                return;
            }
            let target_container_key = if t_sym.is_object {
                Some(t_sym.key.clone())
            } else {
                ctx.companion_by_class.get(&t_sym.key).cloned()
            };
            if let Some(cont_key) = target_container_key {
                let members: Vec<_> = ctx
                    .members_of(&cont_key)
                    .into_iter()
                    .filter(|(_, s)| s.kind == "method" && s.name == callee_name)
                    .collect();
                let visible: Vec<_> = members
                    .into_iter()
                    .filter(|(m_ext, m_sym)| match m_sym.visibility {
                        KotlinVisibility::Public => true,
                        KotlinVisibility::Internal => m_ext.rel_path == ext.rel_path,
                        KotlinVisibility::Private => {
                            t_ext.rel_path == ext.rel_path
                                && (cs.enclosing_class_key.as_deref() == Some(t_sym.key.as_str())
                                    || cs.enclosing_class_key.as_deref() == Some(cont_key.as_str()))
                        }
                        KotlinVisibility::Protected => false,
                    })
                    .collect();
                if visible.is_empty() {
                    unresolved.push(UnresolvedReference {
                        file: ext.rel_path.clone(),
                        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                        line: cs.line,
                        kind: UnresolvedRefKind::Call,
                        raw_target,
                        reason: UnresolvedRefReason::SymbolNotFoundInModule,
                    });
                    return;
                }
                match resolve_overload(ext, &visible, &cs.args, ctx) {
                    Ok((m_ext, m_sym)) => {
                        if m_ext.rel_path != ext.rel_path {
                            file_deps.insert(m_ext.rel_path.clone());
                        }
                        edges.push(IrEdge::new(
                            cs.enclosing_symbol.clone(),
                            m_sym.key.clone(),
                            RelationKind::Calls,
                            EdgeProvenanceKind::ModuleQualifiedCall,
                            ext.rel_path.clone(),
                            cs.line,
                            Vec::new(),
                        ));
                    }
                    Err(reason) => {
                        unresolved.push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target,
                            reason,
                        });
                    }
                }
                return;
            }
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason: UnresolvedRefReason::SymbolNotFoundInModule,
            });
            return;
        }
        Err(
            reason @ (UnresolvedRefReason::AmbiguousTarget { .. }
            | UnresolvedRefReason::WildcardSourceUnavailable
            | UnresolvedRefReason::SymbolNotFoundInModule),
        ) => {
            unresolved.push(UnresolvedReference {
                file: ext.rel_path.clone(),
                enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                line: cs.line,
                kind: UnresolvedRefKind::Call,
                raw_target,
                reason,
            });
            return;
        }
        Err(_) => {}
    }

    // 5. C2: Package-qualified top-level call (`tools.work(1)`, KT-C04e)
    if let Some(rk) = WorkspaceIndex::root_key(ext) {
        let fq = format!("{receiver_expr}.{callee_name}");
        if let Some(cands) = ctx.top_level_by_fq.get(&(rk, fq.clone())) {
            let fns: Vec<_> = cands
                .iter()
                .copied()
                .filter(|(c_ext, c_sym)| {
                    c_sym.kind == "function" && is_accessible(ext, c_ext, c_sym)
                })
                .collect();
            if !fns.is_empty() {
                match resolve_overload(ext, &fns, &cs.args, ctx) {
                    Ok((t_ext, t_sym)) => {
                        if t_ext.rel_path != ext.rel_path {
                            file_deps.insert(t_ext.rel_path.clone());
                        }
                        edges.push(IrEdge::new(
                            cs.enclosing_symbol.clone(),
                            t_sym.key.clone(),
                            RelationKind::Calls,
                                                        EdgeProvenanceKind::ModuleQualifiedCall,
                            ext.rel_path.clone(),
                            cs.line,                    Vec::new(),
                ));
                        return;
                    }
                    Err(reason) => {
                        unresolved.push(UnresolvedReference {
                            file: ext.rel_path.clone(),
                            enclosing_symbol: Some(cs.enclosing_symbol.clone()),
                            line: cs.line,
                            kind: UnresolvedRefKind::Call,
                            raw_target,
                            reason,
                        });
                        return;
                    }
                }
            }
        }
        waiter_keys.insert(format!("kt:fqn:{fq}"));
    }

    unresolved.push(UnresolvedReference {
        file: ext.rel_path.clone(),
        enclosing_symbol: Some(cs.enclosing_symbol.clone()),
        line: cs.line,
        kind: UnresolvedRefKind::Call,
        raw_target,
        reason: UnresolvedRefReason::ExternalOrMissingModule,
    });
}

// ---------------------------------------------------------------------------
// Overload Resolution, ILT, Smart-Cast P1-P4, Type & Visibility Helpers
// ---------------------------------------------------------------------------

fn check_args_smart_cast(
    ext: &KotlinFileExtraction,
    args: &[KotlinCallArg],
    ctx: &WorkspaceIndex<'_>,
) -> Option<UnresolvedRefReason> {
    for a in args {
        if a.smart_cast_failed {
            if let KotlinArgKind::TypedVar {
                base_type,
                nullable,
            } = &a.kind
            {
                let non_final = *nullable
                    || resolve_type_ref(ext, base_type, ctx)
                        .is_ok_and(|(_, s)| s.is_interface || s.modality != KotlinModality::Final);
                if non_final {
                    return Some(UnresolvedRefReason::UnsupportedBuildConfig {
                        detail: "kotlin_smart_cast_eligibility_unproven".to_string(),
                    });
                }
            }
        }
    }
    None
}

fn find_constructors<'a>(
    cls: &'a KotlinSymbol,
    ctx: &WorkspaceIndex<'a>,
) -> Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)> {
    ctx.members_of(&cls.key)
        .into_iter()
        .filter(|(_, s)| s.kind == "constructor")
        .collect()
}

fn effective_member_visibility(
    cls: &KotlinSymbol,
    member: &KotlinSymbol,
    ctx: &WorkspaceIndex<'_>,
) -> KotlinVisibility {
    if member.has_explicit_visibility || !member.is_override {
        return member.visibility;
    }
    if let Some(bases) = ctx.direct_bases.get(&cls.key) {
        for bk in bases {
            for (_, bm) in ctx.members_of(bk) {
                if bm.kind == "method" && bm.name == member.name && bm.full_sig == member.full_sig
                {
                    return effective_member_visibility(
                        ctx.symbol_by_key.get(bk).map(|x| x.1).unwrap_or(cls),
                        bm,
                        ctx,
                    );
                }
            }
        }
    }
    member.visibility
}

#[allow(clippy::too_many_arguments)]
fn emit_kt_edge_checking_ordinal(
    src: String,
    dst_sym: &KotlinSymbol,
    rel: RelationKind,
    prov: EdgeProvenanceKind,
    site_file: &str,
    site_line: u32,
    unref_kind: UnresolvedRefKind,
    raw_target: String,
    edges: &mut Vec<IrEdge>,
    unresolved: &mut Vec<UnresolvedReference>,
) {
    if prov.expected_confidence() == Confidence::Extracted
        && dst_sym.identity_stability == IrIdentityStability::SnapshotOrdinalOnly
    {
        unresolved.push(UnresolvedReference {
            file: site_file.to_string(),
            enclosing_symbol: Some(src),
            line: site_line,
            kind: unref_kind,
            raw_target,
            reason: UnresolvedRefReason::SnapshotOrdinalOnlyTarget {
                candidates: vec![dst_sym.key.clone()],
            },
        });
    } else {
        edges.push(IrEdge::new(
            src,
            dst_sym.key.clone(),
            rel,
            prov,
            site_file.to_string(),
            site_line,
            Vec::new(),
        ));
    }
}

fn resolve_overload<'a>(
    caller_ext: &KotlinFileExtraction,
    cands: &[(&'a KotlinFileExtraction, &'a KotlinSymbol)],
    args: &[KotlinCallArg],
    ctx: &WorkspaceIndex<'a>,
) -> Result<(&'a KotlinFileExtraction, &'a KotlinSymbol), UnresolvedRefReason> {
    if cands.is_empty() {
        return Err(UnresolvedRefReason::SymbolNotFoundInModule);
    }
    if cands.iter().any(|(_, s)| s.params.iter().any(|p| p.is_vararg)) {
        return Err(UnresolvedRefReason::DynamicCallee);
    }
    if args.iter().any(|a| a.is_named) {
        return Err(UnresolvedRefReason::DynamicCallee);
    }
    if args.iter().any(|a| {
        matches!(
            a.kind,
            KotlinArgKind::UnsignedLiteral | KotlinArgKind::ParenthesizedLiteral | KotlinArgKind::ComplexExpr
        )
    }) {
        return Err(UnresolvedRefReason::DynamicCallee);
    }

    // Check shadowed builtin types (e.g. `class Long` in same package, KT-C06e)
    let rk = WorkspaceIndex::root_key(caller_ext);
    let is_shadowed_builtin = |tname: &str| -> bool {
        rk.as_ref().is_some_and(|r| {
            ctx.types_by_pkg_name
                .contains_key(&(r.clone(), caller_ext.package_name.clone(), tname.to_string()))
        })
    };

    // Check competing defaulted overloads or unsupported Number/Any overloads
    let arity_cands: Vec<_> = cands
        .iter()
        .copied()
        .filter(|(_, s)| {
            let min_arity = s.params.iter().filter(|p| !p.has_default).count();
            let max_arity = s.params.len();
            args.len() >= min_arity && args.len() <= max_arity
        })
        .collect();

    if arity_cands.is_empty() {
        return Err(UnresolvedRefReason::DynamicCallee);
    }

    let defaulted_count = arity_cands
        .iter()
        .filter(|(_, s)| s.params.iter().any(|p| p.has_default) && args.len() < s.params.len())
        .count();
    if defaulted_count > 0 {
        return Err(UnresolvedRefReason::DynamicCallee);
    }

    // Filter by parameter compatibility
    let mut applicable: Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol, Vec<u8>)> = Vec::new();
    let mut has_shadowed_hit = false;
    let mut has_unsupported_num = false;

    for &(c_ext, c_sym) in &arity_cands {
        if c_sym
            .params
            .iter()
            .any(|p| matches!(p.base_type.as_str(), "Number" | "Any"))
            && arity_cands.len() > 1
        {
            has_unsupported_num = true;
            continue;
        }
        let mut ranks = Vec::with_capacity(args.len());
        let mut ok = true;
        for (i, arg) in args.iter().enumerate() {
            let p = &c_sym.params[i];
            if matches!(
                p.base_type.as_str(),
                "Byte" | "Short" | "Int" | "Long" | "String"
            ) && is_shadowed_builtin(&p.base_type)
            {
                has_shadowed_hit = true;
                ok = false;
                break;
            }
            match match_arg_param(caller_ext, arg, p, ctx) {
                Some(rank) => ranks.push(rank),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            applicable.push((c_ext, c_sym, ranks));
        }
    }

    if has_shadowed_hit || has_unsupported_num {
        return Err(UnresolvedRefReason::DynamicCallee);
    }

    if applicable.is_empty() {
        return Err(UnresolvedRefReason::DynamicCallee);
    }

    if applicable.len() == 1 {
        return Ok((applicable[0].0, applicable[0].1));
    }

    // Short-over-Byte ILT specificity deferred check (KT-C06c)
    if args.iter().any(|a| matches!(a.kind, KotlinArgKind::IntLiteral(_))) {
        let has_byte = applicable
            .iter()
            .any(|(_, s, _)| s.params.iter().any(|p| p.base_type == "Byte"));
        let has_short = applicable
            .iter()
            .any(|(_, s, _)| s.params.iter().any(|p| p.base_type == "Short"));
        let has_int = applicable
            .iter()
            .any(|(_, s, _)| s.params.iter().any(|p| p.base_type == "Int"));
        if has_byte && has_short && !has_int {
            return Err(UnresolvedRefReason::UnsupportedBuildConfig {
                detail: "kotlin_ilt_short_over_byte_specificity_deferred".to_string(),
            });
        }
    }

    // Whole-call Pareto dominance (smaller rank tuple = more specific)
    let mut maximal = Vec::new();
    for i in 0..applicable.len() {
        let mut dominated = false;
        for j in 0..applicable.len() {
            if i == j {
                continue;
            }
            if strictly_more_specific(&applicable[j].2, &applicable[i].2) {
                dominated = true;
                break;
            }
        }
        if !dominated {
            maximal.push((applicable[i].0, applicable[i].1));
        }
    }

    if maximal.len() == 1 {
        return Ok(maximal[0]);
    }

    let mut keys: Vec<String> = maximal.iter().map(|(_, s)| s.key.clone()).collect();
    keys.sort();
    keys.dedup();
    Err(UnresolvedRefReason::AmbiguousTarget { candidates: keys })
}

/// Lower rank = more specific.
/// Ranks: 0 = exact non-null / Int ILT, 1 = Long ILT / nullable exact, 2 = Short/Byte ILT, 3 = nullable ILT
fn match_arg_param(
    caller_ext: &KotlinFileExtraction,
    arg: &KotlinCallArg,
    param: &KotlinParam,
    _ctx: &WorkspaceIndex<'_>,
) -> Option<u8> {
    let _ = caller_ext;
    match &arg.kind {
        KotlinArgKind::IntLiteral(v) => match param.base_type.as_str() {
            "Int" if *v >= i32::MIN as i128 && *v <= i32::MAX as i128 => {
                Some(if param.nullable { 2 } else { 0 })
            }
            "Long" if *v >= i64::MIN as i128 && *v <= i64::MAX as i128 => {
                Some(if param.nullable { 3 } else { 1 })
            }
            "Short" if *v >= i16::MIN as i128 && *v <= i16::MAX as i128 => {
                Some(if param.nullable { 4 } else { 2 })
            }
            "Byte" if *v >= i8::MIN as i128 && *v <= i8::MAX as i128 => {
                Some(if param.nullable { 4 } else { 2 })
            }
            _ => None,
        },
        KotlinArgKind::LongLiteral => {
            if param.base_type == "Long" {
                Some(if param.nullable { 1 } else { 0 })
            } else {
                None
            }
        }
        KotlinArgKind::StringLiteral => {
            if param.base_type == "String" {
                Some(if param.nullable { 1 } else { 0 })
            } else {
                None
            }
        }
        KotlinArgKind::BooleanLiteral => {
            if param.base_type == "Boolean" {
                Some(if param.nullable { 1 } else { 0 })
            } else {
                None
            }
        }
        KotlinArgKind::CharLiteral => {
            if param.base_type == "Char" {
                Some(if param.nullable { 1 } else { 0 })
            } else {
                None
            }
        }
        KotlinArgKind::FloatLiteral => {
            if param.base_type == "Double" || param.base_type == "Float" {
                Some(if param.nullable { 1 } else { 0 })
            } else {
                None
            }
        }
        KotlinArgKind::NullLiteral => {
            if param.nullable {
                Some(0)
            } else {
                None
            }
        }
        KotlinArgKind::TypedVar {
            base_type,
            nullable,
        } => {
            if *nullable && !param.nullable {
                return None;
            }
            if base_type == &param.base_type {
                Some(if !*nullable && param.nullable { 1 } else { 0 })
            } else {
                None
            }
        }
        KotlinArgKind::UnsignedLiteral
        | KotlinArgKind::ParenthesizedLiteral
        | KotlinArgKind::NamedArg
        | KotlinArgKind::ComplexExpr => None,
    }
}

fn strictly_more_specific(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| x <= y)
        && a.iter().zip(b.iter()).any(|(x, y)| x < y)
}

fn resolve_type_ref<'a>(
    ext: &KotlinFileExtraction,
    raw_type: &str,
    ctx: &WorkspaceIndex<'a>,
) -> Result<(&'a KotlinFileExtraction, &'a KotlinSymbol), UnresolvedRefReason> {
    let Some(rk) = WorkspaceIndex::root_key(ext) else {
        return Err(UnresolvedRefReason::ExternalOrMissingModule);
    };

    // If qualified name directly (e.g. `tools.Box`)
    if raw_type.contains('.') {
        if let Some(cands) = ctx.types_by_fq.get(&(rk.clone(), raw_type.to_string())) {
            let acc: Vec<_> = cands
                .iter()
                .copied()
                .filter(|(ce, cs)| is_accessible(ext, ce, cs))
                .collect();
            if acc.len() > 1 {
                return Err(UnresolvedRefReason::AmbiguousTarget {
                    candidates: acc.iter().map(|(_, s)| s.key.clone()).collect(),
                });
            }
            if acc.len() == 1 {
                return Ok(acc[0]);
            }
            if !cands.is_empty() {
                return Err(UnresolvedRefReason::SymbolNotFoundInModule);
            }
        }
    }

    // L3a explicit import
    for imp in &ext.imports {
        if let KotlinImportKind::Explicit { fq_path, alias } = &imp.kind {
            let local_name = alias
                .as_deref()
                .unwrap_or_else(|| fq_path.rsplit('.').next().unwrap_or(fq_path));
            if local_name == raw_type {
                if let Some(cands) = ctx.types_by_fq.get(&(rk.clone(), fq_path.clone())) {
                    let acc: Vec<_> = cands
                        .iter()
                        .copied()
                        .filter(|(ce, cs)| is_accessible(ext, ce, cs))
                        .collect();
                    if acc.len() > 1 {
                        return Err(UnresolvedRefReason::AmbiguousTarget {
                            candidates: acc.iter().map(|(_, s)| s.key.clone()).collect(),
                        });
                    }
                    if acc.len() == 1 {
                        return Ok(acc[0]);
                    }
                    if !cands.is_empty() {
                        return Err(UnresolvedRefReason::SymbolNotFoundInModule);
                    }
                }
                return Err(UnresolvedRefReason::ExternalOrMissingModule);
            }
        }
    }

    // L3b same-package
    if let Some(cands) = ctx
        .types_by_pkg_name
        .get(&(rk.clone(), ext.package_name.clone(), raw_type.to_string()))
    {
        let acc: Vec<_> = cands
            .iter()
            .copied()
            .filter(|(ce, cs)| is_accessible(ext, ce, cs))
            .collect();
        if acc.len() > 1 {
            return Err(UnresolvedRefReason::AmbiguousTarget {
                candidates: acc.iter().map(|(_, s)| s.key.clone()).collect(),
            });
        }
        if acc.len() == 1 {
            return Ok(acc[0]);
        }
        if !cands.is_empty() {
            return Err(UnresolvedRefReason::SymbolNotFoundInModule);
        }
    }

    // L3c wildcard
    let mut wc_hits: Vec<(&'a KotlinFileExtraction, &'a KotlinSymbol)> = Vec::new();
    let mut unknown_wildcard = false;
    for imp in &ext.imports {
        if let KotlinImportKind::Wildcard { package_prefix } = &imp.kind {
            if !ctx
                .known_packages
                .get(&rk)
                .is_some_and(|kp| kp.contains(package_prefix))
            {
                unknown_wildcard = true;
                continue;
            }
            if let Some(cands) =
                ctx.types_by_pkg_name
                    .get(&(rk.clone(), package_prefix.clone(), raw_type.to_string()))
            {
                for &(ce, cs) in cands {
                    if is_accessible(ext, ce, cs)
                        && !wc_hits.iter().any(|(_, existing)| existing.key == cs.key)
                    {
                        wc_hits.push((ce, cs));
                    }
                }
            }
        }
    }
    if unknown_wildcard {
        return Err(UnresolvedRefReason::WildcardSourceUnavailable);
    }
    if wc_hits.len() > 1 {
        return Err(UnresolvedRefReason::AmbiguousTarget {
            candidates: wc_hits.iter().map(|(_, s)| s.key.clone()).collect(),
        });
    }
    if wc_hits.len() == 1 {
        return Ok(wc_hits[0]);
    }

    Err(UnresolvedRefReason::ExternalOrMissingModule)
}

fn is_accessible(
    caller_ext: &KotlinFileExtraction,
    target_ext: &KotlinFileExtraction,
    target_sym: &KotlinSymbol,
) -> bool {
    match target_sym.visibility {
        KotlinVisibility::Public => true,
        KotlinVisibility::Private => caller_ext.rel_path == target_ext.rel_path,
        KotlinVisibility::Internal => caller_ext.rel_path == target_ext.rel_path,
        KotlinVisibility::Protected => caller_ext.rel_path == target_ext.rel_path,
    }
}

fn call_raw_target(form: &KotlinCallForm) -> String {
    match form {
        KotlinCallForm::Direct { callee_name, .. } => callee_name.clone(),
        KotlinCallForm::Qualified {
            receiver_expr,
            callee_name,
            is_safe_call,
            ..
        } => {
            if *is_safe_call {
                format!("{receiver_expr}?.{callee_name}")
            } else {
                format!("{receiver_expr}.{callee_name}")
            }
        }
        KotlinCallForm::Dynamic { raw_target, .. } => raw_target.clone(),
    }
}

fn fq_join(pkg: &str, name: &str) -> String {
    if pkg.is_empty() || pkg == "<module>" {
        name.to_string()
    } else {
        format!("{pkg}.{name}")
    }
}

fn normalize_rel(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").to_string()
}

fn root_waiter_id(rk: &RootKey) -> String {
    if rk.module_prefix.is_empty() {
        format!(".:{}", rk.source_set)
    } else {
        format!("{}:{}", rk.module_prefix, rk.source_set)
    }
}

fn mod_waiter_id(module_prefix: &str) -> &str {
    if module_prefix.is_empty() {
        "."
    } else {
        module_prefix
    }
}

fn module_prefix_for_ext(ext: &KotlinFileExtraction) -> Option<&str> {
    match &ext.source_root {
        KotlinSourceRoot::Clean { module_prefix, .. }
        | KotlinSourceRoot::Kmp { module_prefix, .. } => Some(module_prefix.as_str()),
        KotlinSourceRoot::Unclassified => None,
    }
}

fn decl_surface_fp(ext: &KotlinFileExtraction) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"KT_DECL_SURFACE_V1\0");
    if let Some(m) = module_prefix_for_ext(ext) {
        h.update(m.as_bytes());
    }
    h.update(b"\0");
    h.update(ext.package_name.as_bytes());
    h.update(&[ext.poisoned_header as u8, ext.has_kmp_expect_actual as u8]);
    h.update(&(ext.symbols.len() as u64).to_le_bytes());
    for sym in &ext.symbols {
        h.update(sym.key.as_bytes());
        h.update(b"|");
        h.update(sym.container.as_deref().unwrap_or("").as_bytes());
        h.update(b"|");
        h.update(sym.name.as_bytes());
        h.update(b"|");
        h.update(sym.kind.as_bytes());
        h.update(b"|");
        h.update(sym.sig_hash.as_deref().unwrap_or("").as_bytes());
        h.update(&[
            sym.visibility as u8,
            sym.modality as u8,
            sym.is_companion as u8,
            sym.is_inner as u8,
        ]);
        h.update(&(sym.type_params.len() as u32).to_le_bytes());
        h.update(&(sym.params.len() as u32).to_le_bytes());
        h.update(sym.return_type.as_deref().unwrap_or("").as_bytes());
    }
    hex::encode(h.finalize().as_bytes())
}

fn classify_java_root(rel_path: &str) -> Option<RootKey> {
    let norm = normalize_rel(rel_path);
    let segs: Vec<&str> = norm.split('/').collect();
    for i in 0..segs.len() {
        if segs[i] == "src"
            && i + 2 < segs.len()
            && (segs[i + 2] == "java" || segs[i + 2] == "kotlin")
        {
            let source_set = segs[i + 1];
            if !source_set.is_empty() {
                let module_prefix = if i == 0 {
                    String::new()
                } else {
                    segs[..i].join("/")
                };
                return Some(RootKey {
                    module_prefix,
                    source_set: source_set.to_string(),
                });
            }
        }
    }
    None
}

fn normalize_inventory(
    inv: &KotlinPhysicalInventory,
    extractions: &BTreeMap<String, KotlinFileExtraction>,
) -> KotlinPhysicalInventory {
    let mut out = KotlinPhysicalInventory::default();
    for r in &inv.rejected_kt_paths {
        let nr = normalize_rel(r);
        if is_kotlin_candidate_path(&nr) && !extractions.contains_key(&nr) {
            out.rejected_kt_paths.insert(nr);
        }
    }
    for j in &inv.colocated_java_paths {
        let nj = normalize_rel(j);
        if nj.ends_with(".java") {
            out.colocated_java_paths.insert(nj);
        }
    }
    out
}

fn compute_file_res_fp(
    ext: &KotlinFileExtraction,
    taint: Option<&str>,
    context_taint_fp: &str,
    edges: &[IrEdge],
    unresolved: &[UnresolvedReference],
    file_deps: &BTreeSet<String>,
    waiter_keys: &BTreeSet<String>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"KT_FILE_RES_V2\0");
    h.update(ext.body_fp.as_bytes());
    h.update(b"\0");
    h.update(taint.unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update(context_taint_fp.as_bytes());
    h.update(&(edges.len() as u64).to_le_bytes());
    for e in edges {
        h.update(e.src.as_bytes());
        h.update(b"->");
        h.update(e.dst.as_bytes());
        h.update(&(e.relation as u32).to_le_bytes());
        h.update(&(e.confidence as u32).to_le_bytes());
        h.update(&(e.provenance.kind as u32).to_le_bytes());
        h.update(&(e.provenance.site_line).to_le_bytes());
    }
    h.update(&(unresolved.len() as u64).to_le_bytes());
    for u in unresolved {
        h.update(u.enclosing_symbol.as_deref().unwrap_or("").as_bytes());
        h.update(b"|");
        h.update(&u.line.to_le_bytes());
        h.update(&(u.kind as u32).to_le_bytes());
        h.update(b"|");
        h.update(u.raw_target.as_bytes());
        h.update(b"|");
        match &u.reason {
            UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                h.update(b"UnsupportedBuildConfig:");
                h.update(detail.as_bytes());
            }
            UnresolvedRefReason::AmbiguousTarget { candidates } => {
                h.update(b"AmbiguousTarget:");
                h.update(&(candidates.len() as u64).to_le_bytes());
                for c in candidates {
                    h.update(c.as_bytes());
                    h.update(b",");
                }
            }
            UnresolvedRefReason::SnapshotOrdinalOnlyTarget { candidates } => {
                h.update(b"SnapshotOrdinalOnlyTarget:");
                h.update(&(candidates.len() as u64).to_le_bytes());
                for c in candidates {
                    h.update(c.as_bytes());
                    h.update(b",");
                }
            }
            other => {
                h.update(format!("{other:?}").as_bytes());
            }
        }
    }
    h.update(&(file_deps.len() as u64).to_le_bytes());
    for dep in file_deps {
        h.update(dep.as_bytes());
        h.update(b"\0");
    }
    h.update(&(waiter_keys.len() as u64).to_le_bytes());
    for wk in waiter_keys {
        h.update(wk.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize().as_bytes())
}

// ---------------------------------------------------------------------------
// KTIRV v1 Cache Codec (checked rkyv 0.8)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtParsedDto {
    rel_path: String,
    body_fp: String,
    is_admitted: bool,
    source_root_kind: u8,
    source_root_mod: String,
    source_root_set: String,
    package_name: String,
    poisoned_header: bool,
    parse_status: u8,
    parse_error_count: u32,
    has_wildcard_import: bool,
    has_kmp_expect_actual: bool,
    module_key: String,
    imports: Vec<(u8, String, Option<String>, u32)>,
    symbols: Vec<KtSymbolDto>,
    supertypes: Vec<KtSupertypeDto>,
    ctor_delegations: Vec<KtCtorDelegDto>,
    call_sites: Vec<KtCallSiteDto>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtSymbolDto {
    key: String,
    container: Option<String>,
    name: String,
    qualified_name: String,
    kind: String,
    full_sig: Option<String>,
    sig_hash: Option<String>,
    visibility: u8,
    modality: u8,
    flags: u16,
    type_params: Vec<String>,
    params: Vec<(String, String, String, bool, bool, bool, bool)>,
    return_type: Option<String>,
    spans: [u32; 7],
    identity_stability: u8,
    has_parse_error: bool,
    fingerprint: Option<String>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtArgDto {
    kind: u8,
    int_val_str: String,
    str_a: String,
    flag_a: bool,
    is_named: bool,
    smart_cast_failed: bool,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtSupertypeDto {
    owner_class_key: String,
    owner_ctor_key: Option<String>,
    raw_type_name: String,
    simple_name: String,
    is_delegated_by: bool,
    has_ctor_args: bool,
    ctor_args: Vec<KtArgDto>,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtCtorDelegDto {
    owner_class_key: String,
    ctor_key: String,
    is_this: bool,
    args: Vec<KtArgDto>,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtCallSiteDto {
    enclosing_symbol: String,
    enclosing_class_key: Option<String>,
    flags: u8,
    form_kind: u8,
    str_a: String,
    str_b: String,
    super_qualifier: Option<String>,
    recv_binding: Option<(String, String, bool, bool)>,
    args: Vec<KtArgDto>,
    local_shadow: Option<u8>,
    receiver_shadow: Option<u8>,
    line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct KtResolvedDto {
    nodes: Vec<IrNodeDto>,
    edges: Vec<IrEdgeDto>,
    unresolved: Vec<UnresolvedDto>,
    file_deps: Vec<String>,
    waiter_keys: Vec<String>,
    summary_rel_path: String,
    summary_module_name: String,
    summary_content_blake3: String,
    summary_body_fp: String,
    summary_resolution_fp: String,
    summary_completeness: u8,
    summary_has_wildcard: bool,
    summary_parse_err_cnt: u32,
    file_resolution_fp: String,
    resolution_fp: String,
    rejected_kt_paths: Vec<String>,
    colocated_java_paths: Vec<String>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct IrNodeDto {
    canonical_key: String,
    file_path: String,
    module_name: String,
    container: Option<String>,
    name: String,
    qualified_name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    is_module: bool,
    stability: u8,
    has_parse_error: bool,
    ast_v2_fp: Option<String>,
    resolution_fp: String,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct IrEdgeDto {
    src: String,
    dst: String,
    rel: u8,
    conf: u8,
    prov: u8,
    site_file: String,
    site_line: u32,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct UnresolvedDto {
    file: String,
    enclosing_symbol: Option<String>,
    line: u32,
    kind: u8,
    raw_target: String,
    reason_kind: u8,
    detail: String,
    candidates: Vec<String>,
}

fn frame_kt_blob(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KT_HEADER_LEN + payload.len());
    out.extend_from_slice(KT_IR_CACHE_MAGIC);
    out.extend_from_slice(&KT_IR_CACHE_FORMAT_VER.to_le_bytes());
    out.extend_from_slice(&KOTLIN_SEMANTICS_COMPAT_VER.to_le_bytes());
    out.extend_from_slice(&KOTLIN_GRAMMAR_EPOCH.to_le_bytes());
    out.extend_from_slice(&KT_ADMISSION_POLICY_VER.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn inspect_kt_header(bytes: &[u8]) -> Result<(u32, u32, u32, u32), IrCacheError> {
    if bytes.len() < KT_HEADER_LEN || &bytes[..8] != KT_IR_CACHE_MAGIC {
        return Err(IrCacheError::Codec("invalid KTIRV magic/header".to_string()));
    }
    let fmt = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let sem = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let epoch = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let adm = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    Ok((fmt, sem, epoch, adm))
}

fn encode_kt_parsed_v1(ext: &KotlinFileExtraction) -> Result<Vec<u8>, IrCacheError> {
    let dto = ext_to_dto(ext);
    let raw = rkyv::to_bytes::<rancor::Error>(&dto)
        .map_err(|e| IrCacheError::Codec(format!("KTIRV parsed serialize failed: {e}")))?;
    Ok(frame_kt_blob(&raw))
}

fn decode_kt_parsed_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
) -> Result<KotlinFileExtraction, IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV parsed blob exceeds max_blob_bytes".to_string()));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV total bytes exceed max_total_bytes".to_string()));
    }
    let (fmt, sem, epoch, adm) = inspect_kt_header(bytes)?;
    if fmt != KT_IR_CACHE_FORMAT_VER
        || sem != KOTLIN_SEMANTICS_COMPAT_VER
        || epoch != KOTLIN_GRAMMAR_EPOCH
        || adm != KT_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "KTIRV parsed header mismatch ({fmt},{sem},{epoch},{adm})"
        )));
    }
    let body = &bytes[KT_HEADER_LEN..];
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(body.len());
    aligned.extend_from_slice(body);
    let dto = rkyv::from_bytes::<KtParsedDto, rancor::Error>(&aligned)
        .map_err(|e| IrCacheError::Codec(format!("KTIRV parsed decode failed: {e}")))?;
    Ok(dto_to_ext(dto))
}

fn encode_kt_resolved_v1(
    res: &FileResolutionOutput,
    inv: &KotlinPhysicalInventory,
) -> Result<Vec<u8>, IrCacheError> {
    let dto = res_to_dto(res, inv);
    let raw = rkyv::to_bytes::<rancor::Error>(&dto)
        .map_err(|e| IrCacheError::Codec(format!("KTIRV resolved serialize failed: {e}")))?;
    Ok(frame_kt_blob(&raw))
}

fn decode_kt_resolved_v1(
    bytes: &[u8],
    max_blob_bytes: usize,
    max_total_bytes: usize,
    decoded_acc: &mut usize,
    parse_status: KotlinParseStatus,
) -> Result<(FileResolutionOutput, KotlinPhysicalInventory), IrCacheError> {
    if bytes.len() > max_blob_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV resolved blob exceeds max_blob_bytes".to_string()));
    }
    *decoded_acc = decoded_acc.saturating_add(bytes.len());
    if *decoded_acc > max_total_bytes {
        return Err(IrCacheError::CapExceeded("KTIRV total bytes exceed max_total_bytes".to_string()));
    }
    let (fmt, sem, epoch, adm) = inspect_kt_header(bytes)?;
    if fmt != KT_IR_CACHE_FORMAT_VER
        || sem != KOTLIN_SEMANTICS_COMPAT_VER
        || epoch != KOTLIN_GRAMMAR_EPOCH
        || adm != KT_ADMISSION_POLICY_VER
    {
        return Err(IrCacheError::IncompatiblePartition(format!(
            "KTIRV resolved header mismatch ({fmt},{sem},{epoch},{adm})"
        )));
    }
    let body = &bytes[KT_HEADER_LEN..];
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(body.len());
    aligned.extend_from_slice(body);
    let dto = rkyv::from_bytes::<KtResolvedDto, rancor::Error>(&aligned)
        .map_err(|e| IrCacheError::Codec(format!("KTIRV resolved decode failed: {e}")))?;
    Ok(dto_to_res(dto, parse_status))
}

// ---------------------------------------------------------------------------
// DTO Conversions
// ---------------------------------------------------------------------------

fn arg_to_dto(a: &KotlinCallArg) -> KtArgDto {
    let (kind, int_val_str, str_a, flag_a) = match &a.kind {
        KotlinArgKind::IntLiteral(v) => (0, v.to_string(), String::new(), false),
        KotlinArgKind::LongLiteral => (1, String::new(), String::new(), false),
        KotlinArgKind::UnsignedLiteral => (2, String::new(), String::new(), false),
        KotlinArgKind::StringLiteral => (3, String::new(), String::new(), false),
        KotlinArgKind::NullLiteral => (4, String::new(), String::new(), false),
        KotlinArgKind::BooleanLiteral => (5, String::new(), String::new(), false),
        KotlinArgKind::CharLiteral => (6, String::new(), String::new(), false),
        KotlinArgKind::FloatLiteral => (7, String::new(), String::new(), false),
        KotlinArgKind::TypedVar {
            base_type,
            nullable,
        } => (8, String::new(), base_type.clone(), *nullable),
        KotlinArgKind::ParenthesizedLiteral => (9, String::new(), String::new(), false),
        KotlinArgKind::NamedArg => (10, String::new(), String::new(), false),
        KotlinArgKind::ComplexExpr => (11, String::new(), String::new(), false),
    };
    KtArgDto {
        kind,
        int_val_str,
        str_a,
        flag_a,
        is_named: a.is_named,
        smart_cast_failed: a.smart_cast_failed,
    }
}

fn dto_to_arg(d: KtArgDto) -> KotlinCallArg {
    let kind = match d.kind {
        0 => KotlinArgKind::IntLiteral(d.int_val_str.parse::<i128>().unwrap_or(0)),
        1 => KotlinArgKind::LongLiteral,
        2 => KotlinArgKind::UnsignedLiteral,
        3 => KotlinArgKind::StringLiteral,
        4 => KotlinArgKind::NullLiteral,
        5 => KotlinArgKind::BooleanLiteral,
        6 => KotlinArgKind::CharLiteral,
        7 => KotlinArgKind::FloatLiteral,
        8 => KotlinArgKind::TypedVar {
            base_type: d.str_a,
            nullable: d.flag_a,
        },
        9 => KotlinArgKind::ParenthesizedLiteral,
        10 => KotlinArgKind::NamedArg,
        _ => KotlinArgKind::ComplexExpr,
    };
    KotlinCallArg {
        kind,
        is_named: d.is_named,
        smart_cast_failed: d.smart_cast_failed,
    }
}

fn ext_to_dto(e: &KotlinFileExtraction) -> KtParsedDto {
    let (sr_k, sr_m, sr_s) = match &e.source_root {
        KotlinSourceRoot::Clean {
            module_prefix,
            source_set,
        } => (0, module_prefix.clone(), source_set.clone()),
        KotlinSourceRoot::Kmp {
            module_prefix,
            source_set,
        } => (1, module_prefix.clone(), source_set.clone()),
        KotlinSourceRoot::Unclassified => (2, String::new(), String::new()),
    };
    let ps = match e.parse_status {
        KotlinParseStatus::Ok => 0,
        KotlinParseStatus::PartialError => 1,
        KotlinParseStatus::Failed => 2,
    };
    KtParsedDto {
        rel_path: e.rel_path.clone(),
        body_fp: e.body_fp.clone(),
        is_admitted: e.is_admitted,
        source_root_kind: sr_k,
        source_root_mod: sr_m,
        source_root_set: sr_s,
        package_name: e.package_name.clone(),
        poisoned_header: e.poisoned_header,
        parse_status: ps,
        parse_error_count: e.parse_error_count,
        has_wildcard_import: e.has_wildcard_import,
        has_kmp_expect_actual: e.has_kmp_expect_actual,
        module_key: e.module_key.clone(),
        imports: e
            .imports
            .iter()
            .map(|imp| match &imp.kind {
                KotlinImportKind::Explicit { fq_path, alias } => {
                    (0, fq_path.clone(), alias.clone(), imp.line)
                }
                KotlinImportKind::Wildcard { package_prefix } => {
                    (1, package_prefix.clone(), None, imp.line)
                }
            })
            .collect(),
        symbols: e
            .symbols
            .iter()
            .map(|s| {
                let vis = match s.visibility {
                    KotlinVisibility::Public => 0,
                    KotlinVisibility::Internal => 1,
                    KotlinVisibility::Protected => 2,
                    KotlinVisibility::Private => 3,
                };
                let mod_ = match s.modality {
                    KotlinModality::Final => 0,
                    KotlinModality::Open => 1,
                    KotlinModality::Abstract => 2,
                    KotlinModality::Sealed => 3,
                };
                let flags = (u16::from(s.is_interface))
                    | (u16::from(s.is_object) << 1)
                    | (u16::from(s.is_companion) << 2)
                    | (u16::from(s.is_data) << 3)
                    | (u16::from(s.is_enum) << 4)
                    | (u16::from(s.is_inner) << 5)
                    | (u16::from(s.is_expect) << 6)
                    | (u16::from(s.is_actual) << 7)
                    | (u16::from(s.is_override) << 8)
                    | (u16::from(s.has_explicit_visibility) << 9);
                KtSymbolDto {
                    key: s.key.clone(),
                    container: s.container.clone(),
                    name: s.name.clone(),
                    qualified_name: s.qualified_name.clone(),
                    kind: s.kind.clone(),
                    full_sig: s.full_sig.clone(),
                    sig_hash: s.sig_hash.clone(),
                    visibility: vis,
                    modality: mod_,
                    flags,
                    type_params: s.type_params.clone(),
                    params: s
                        .params
                        .iter()
                        .map(|p| {
                            (
                                p.name.clone(),
                                p.type_raw.clone(),
                                p.base_type.clone(),
                                p.nullable,
                                p.has_default,
                                p.is_vararg,
                                p.is_val_or_var,
                            )
                        })
                        .collect(),
                    return_type: s.return_type.clone(),
                    spans: [
                        s.start_line,
                        s.end_line,
                        s.header_start_byte as u32,
                        s.decl_end_byte as u32,
                        s.stmt_end_byte as u32,
                        s.name_start_byte as u32,
                        s.name_end_byte as u32,
                    ],
                    identity_stability: if s.identity_stability == IrIdentityStability::DurableCanonical {
                        0
                    } else {
                        1
                    },
                    has_parse_error: s.has_parse_error,
                    fingerprint: s.fingerprint.as_ref().map(Fingerprint::as_storage_string),
                }
            })
            .collect(),
        supertypes: e
            .supertypes
            .iter()
            .map(|sup| KtSupertypeDto {
                owner_class_key: sup.owner_class_key.clone(),
                owner_ctor_key: sup.owner_ctor_key.clone(),
                raw_type_name: sup.raw_type_name.clone(),
                simple_name: sup.simple_name.clone(),
                is_delegated_by: sup.is_delegated_by,
                has_ctor_args: sup.has_ctor_args,
                ctor_args: sup.ctor_args.iter().map(arg_to_dto).collect(),
                line: sup.line,
            })
            .collect(),
        ctor_delegations: e
            .ctor_delegations
            .iter()
            .map(|cd| KtCtorDelegDto {
                owner_class_key: cd.owner_class_key.clone(),
                ctor_key: cd.ctor_key.clone(),
                is_this: cd.is_this,
                args: cd.args.iter().map(arg_to_dto).collect(),
                line: cd.line,
            })
            .collect(),
        call_sites: e
            .call_sites
            .iter()
            .map(|cs| {
                let mut flags = (u8::from(cs.enclosing_is_companion))
                    | (u8::from(cs.enclosing_is_interface) << 1)
                    | (u8::from(cs.enclosing_is_inner) << 2);
                let (form_kind, str_a, str_b, super_qualifier, recv_binding) = match &cs.form {
                    KotlinCallForm::Direct {
                        callee_name,
                        has_type_args,
                    } => {
                        if *has_type_args {
                            flags |= 1 << 3;
                        }
                        (0, callee_name.clone(), String::new(), None, None)
                    }
                    KotlinCallForm::Qualified {
                        receiver_expr,
                        callee_name,
                        is_safe_call,
                        receiver_is_this,
                        receiver_is_super,
                        super_qualifier,
                        receiver_binding,
                    } => {
                        if *is_safe_call {
                            flags |= 1 << 4;
                        }
                        if *receiver_is_this {
                            flags |= 1 << 5;
                        }
                        if *receiver_is_super {
                            flags |= 1 << 6;
                        }
                        (
                            1,
                            receiver_expr.clone(),
                            callee_name.clone(),
                            super_qualifier.clone(),
                            receiver_binding.as_ref().map(|rb| {
                                (
                                    rb.var_name.clone(),
                                    rb.base_type.clone(),
                                    rb.nullable,
                                    rb.smart_cast_eligible,
                                )
                            }),
                        )
                    }
                    KotlinCallForm::Dynamic {
                        raw_target,
                        is_receiver_dynamic,
                    } => {
                        if *is_receiver_dynamic {
                            flags |= 1 << 7;
                        }
                        (2, raw_target.clone(), String::new(), None, None)
                    }
                };
                let encode_sh = |sh: &Option<KotlinLocalShadow>| -> Option<u8> {
                    sh.as_ref().map(|x| match x {
                        KotlinLocalShadow::LocalFunction => 0,
                        KotlinLocalShadow::LocalProperty => 1,
                        KotlinLocalShadow::Parameter => 2,
                        KotlinLocalShadow::LambdaParameter => 3,
                    })
                };
                KtCallSiteDto {
                    enclosing_symbol: cs.enclosing_symbol.clone(),
                    enclosing_class_key: cs.enclosing_class_key.clone(),
                    flags,
                    form_kind,
                    str_a,
                    str_b,
                    super_qualifier,
                    recv_binding,
                    args: cs.args.iter().map(arg_to_dto).collect(),
                    local_shadow: encode_sh(&cs.local_shadow),
                    receiver_shadow: encode_sh(&cs.receiver_shadow),
                    line: cs.line,
                }
            })
            .collect(),
    }
}

fn dto_to_ext(d: KtParsedDto) -> KotlinFileExtraction {
    let source_root = match d.source_root_kind {
        0 => KotlinSourceRoot::Clean {
            module_prefix: d.source_root_mod,
            source_set: d.source_root_set,
        },
        1 => KotlinSourceRoot::Kmp {
            module_prefix: d.source_root_mod,
            source_set: d.source_root_set,
        },
        _ => KotlinSourceRoot::Unclassified,
    };
    let parse_status = match d.parse_status {
        0 => KotlinParseStatus::Ok,
        1 => KotlinParseStatus::PartialError,
        _ => KotlinParseStatus::Failed,
    };
    let decode_sh = |v: Option<u8>| -> Option<KotlinLocalShadow> {
        v.map(|x| match x {
            0 => KotlinLocalShadow::LocalFunction,
            1 => KotlinLocalShadow::LocalProperty,
            2 => KotlinLocalShadow::Parameter,
            _ => KotlinLocalShadow::LambdaParameter,
        })
    };
    let rel_path_copy = d.rel_path.clone();
    KotlinFileExtraction {
        rel_path: d.rel_path,
        body_fp: d.body_fp,
        is_admitted: d.is_admitted,
        source_root,
        package_name: d.package_name,
        poisoned_header: d.poisoned_header,
        parse_status,
        parse_error_count: d.parse_error_count,
        has_wildcard_import: d.has_wildcard_import,
        has_kmp_expect_actual: d.has_kmp_expect_actual,
        module_key: d.module_key,
        imports: d
            .imports
            .into_iter()
            .map(|(k, s, alias, line)| crate::kotlin_lang::KotlinImport {
                kind: if k == 0 {
                    KotlinImportKind::Explicit { fq_path: s, alias }
                } else {
                    KotlinImportKind::Wildcard { package_prefix: s }
                },
                line,
            })
            .collect(),
        symbols: d
            .symbols
            .into_iter()
            .map(|s| {
                let symbol_key = SymbolKey {
                    rel_path: rel_path_copy.clone(),
                    container: s.container.clone(),
                    name: s.name.clone(),
                    kind: s.kind.clone(),
                    sig_hash: s.sig_hash.clone(),
                };
                KotlinSymbol {
                key: s.key,
                symbol_key,
                container: s.container,
                name: s.name,
                qualified_name: s.qualified_name,
                kind: s.kind,
                full_sig: s.full_sig,
                sig_hash: s.sig_hash,
                visibility: match s.visibility {
                    0 => KotlinVisibility::Public,
                    1 => KotlinVisibility::Internal,
                    2 => KotlinVisibility::Protected,
                    _ => KotlinVisibility::Private,
                },
                modality: match s.modality {
                    0 => KotlinModality::Final,
                    1 => KotlinModality::Open,
                    2 => KotlinModality::Abstract,
                    _ => KotlinModality::Sealed,
                },
                is_interface: (s.flags & (1 << 0)) != 0,
                is_object: (s.flags & (1 << 1)) != 0,
                is_companion: (s.flags & (1 << 2)) != 0,
                is_data: (s.flags & (1 << 3)) != 0,
                is_enum: (s.flags & (1 << 4)) != 0,
                is_inner: (s.flags & (1 << 5)) != 0,
                is_expect: (s.flags & (1 << 6)) != 0,
                is_actual: (s.flags & (1 << 7)) != 0,
                is_override: (s.flags & (1 << 8)) != 0,
                has_explicit_visibility: (s.flags & (1 << 9)) != 0,
                type_params: s.type_params,
                params: s
                    .params
                    .into_iter()
                    .map(|p| KotlinParam {
                        name: p.0,
                        type_raw: p.1,
                        base_type: p.2,
                        nullable: p.3,
                        has_default: p.4,
                        is_vararg: p.5,
                        is_val_or_var: p.6,
                    })
                    .collect(),
                return_type: s.return_type,
                start_line: s.spans[0],
                end_line: s.spans[1],
                header_start_byte: s.spans[2] as usize,
                decl_end_byte: s.spans[3] as usize,
                stmt_end_byte: s.spans[4] as usize,
                name_start_byte: s.spans[5] as usize,
                name_end_byte: s.spans[6] as usize,
                identity_stability: if s.identity_stability == 0 {
                    IrIdentityStability::DurableCanonical
                } else {
                    IrIdentityStability::SnapshotOrdinalOnly
                },
                has_parse_error: s.has_parse_error,
                fingerprint: s.fingerprint.and_then(|fp| {
                    let m = Fingerprint::parse_ast_v2(&fp)?;
                    let bytes = hex::decode(&m.hash_hex).ok()?;
                    if bytes.len() != 16 {
                        return None;
                    }
                    let mut blake3_128 = [0u8; 16];
                    blake3_128.copy_from_slice(&bytes);
                    Some(Fingerprint::AstV2 {
                        lang: m.lang,
                        normalizer_ver: m.normalizer_ver,
                        grammar_epoch: m.grammar_epoch,
                        blake3_128,
                    })
                }),
            }})
            .collect(),
        supertypes: d
            .supertypes
            .into_iter()
            .map(|sup| crate::kotlin_lang::KotlinSupertypeRef {
                owner_class_key: sup.owner_class_key,
                owner_ctor_key: sup.owner_ctor_key,
                raw_type_name: sup.raw_type_name,
                simple_name: sup.simple_name,
                is_delegated_by: sup.is_delegated_by,
                has_ctor_args: sup.has_ctor_args,
                ctor_args: sup.ctor_args.into_iter().map(dto_to_arg).collect(),
                line: sup.line,
            })
            .collect(),
        ctor_delegations: d
            .ctor_delegations
            .into_iter()
            .map(|cd| crate::kotlin_lang::KotlinCtorDelegation {
                owner_class_key: cd.owner_class_key,
                ctor_key: cd.ctor_key,
                is_this: cd.is_this,
                args: cd.args.into_iter().map(dto_to_arg).collect(),
                line: cd.line,
            })
            .collect(),
        call_sites: d
            .call_sites
            .into_iter()
            .map(|cs| {
                let form = match cs.form_kind {
                    0 => KotlinCallForm::Direct {
                        callee_name: cs.str_a,
                        has_type_args: (cs.flags & (1 << 3)) != 0,
                    },
                    1 => KotlinCallForm::Qualified {
                        receiver_expr: cs.str_a,
                        callee_name: cs.str_b,
                        is_safe_call: (cs.flags & (1 << 4)) != 0,
                        receiver_is_this: (cs.flags & (1 << 5)) != 0,
                        receiver_is_super: (cs.flags & (1 << 6)) != 0,
                        super_qualifier: cs.super_qualifier,
                        receiver_binding: cs.recv_binding.map(|rb| {
                            crate::kotlin_lang::KotlinReceiverBinding {
                                var_name: rb.0,
                                base_type: rb.1,
                                nullable: rb.2,
                                smart_cast_eligible: rb.3,
                            }
                        }),
                    },
                    _ => KotlinCallForm::Dynamic {
                        raw_target: cs.str_a,
                        is_receiver_dynamic: (cs.flags & (1 << 7)) != 0,
                    },
                };
                KotlinCallSite {
                    enclosing_symbol: cs.enclosing_symbol,
                    enclosing_class_key: cs.enclosing_class_key,
                    enclosing_is_companion: (cs.flags & (1 << 0)) != 0,
                    enclosing_is_interface: (cs.flags & (1 << 1)) != 0,
                    enclosing_is_inner: (cs.flags & (1 << 2)) != 0,
                    form,
                    args: cs.args.into_iter().map(dto_to_arg).collect(),
                    local_shadow: decode_sh(cs.local_shadow),
                    receiver_shadow: decode_sh(cs.receiver_shadow),
                    line: cs.line,
                }
            })
            .collect(),
    }
}

fn res_to_dto(res: &FileResolutionOutput, inv: &KotlinPhysicalInventory) -> KtResolvedDto {
    KtResolvedDto {
        nodes: res
            .nodes
            .iter()
            .map(|n| IrNodeDto {
                canonical_key: n.canonical_key.clone(),
                file_path: n.file_path.clone(),
                module_name: n.module_name.clone(),
                container: n.container.clone(),
                name: n.name.clone(),
                qualified_name: n.qualified_name.clone(),
                kind: n.kind.clone(),
                start_line: n.start_line,
                end_line: n.end_line,
                is_module: n.identity_kind == NodeIdentityKind::Module,
                stability: if n.identity_stability == IrIdentityStability::DurableCanonical {
                    0
                } else {
                    1
                },
                has_parse_error: n.has_parse_error,
                ast_v2_fp: n.ast_v2_fp.clone(),
                resolution_fp: n.resolution_fp.clone(),
            })
            .collect(),
        edges: res
            .edges
            .iter()
            .map(|e| IrEdgeDto {
                src: e.src.clone(),
                dst: e.dst.clone(),
                rel: if e.relation == RelationKind::Calls {
                    0
                } else {
                    1
                },
                conf: if e.confidence == Confidence::Extracted {
                    0
                } else {
                    1
                },
                prov: match e.provenance.kind {
                    EdgeProvenanceKind::LexicalDirectCall => 0,
                    EdgeProvenanceKind::ImportedDirectCall => 1,
                    EdgeProvenanceKind::ModuleQualifiedCall => 2,
                    EdgeProvenanceKind::WildcardImportResolution => 3,
                    EdgeProvenanceKind::SelfDirectMethodCall => 4,
                    EdgeProvenanceKind::SuperMethodDispatch => 5,
                    EdgeProvenanceKind::TypeAnnotationMethodDispatch => 6,
                    EdgeProvenanceKind::ExplicitClassBase => 7,
                    EdgeProvenanceKind::ImplementsInterface => 8,
                    EdgeProvenanceKind::InterfaceExtends => 9,
                    _ => 0,
                },
                site_file: e.provenance.site_file.clone(),
                site_line: e.provenance.site_line,
            })
            .collect(),
        unresolved: res
            .unresolved
            .iter()
            .map(|u| {
                let (rk, detail, cands) = match &u.reason {
                    UnresolvedRefReason::ExternalOrMissingModule => (0, String::new(), Vec::new()),
                    UnresolvedRefReason::SymbolNotFoundInModule => (1, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicReceiver => (2, String::new(), Vec::new()),
                    UnresolvedRefReason::DynamicCallee => (3, String::new(), Vec::new()),
                    UnresolvedRefReason::AmbiguousTarget { candidates } => {
                        (4, String::new(), candidates.clone())
                    }
                    UnresolvedRefReason::WildcardSourceUnavailable => {
                        (5, String::new(), Vec::new())
                    }
                    UnresolvedRefReason::UnsupportedBuildConfig { detail } => {
                        (6, detail.clone(), Vec::new())
                    }
                    _ => (0, String::new(), Vec::new()),
                };
                UnresolvedDto {
                    file: u.file.clone(),
                    enclosing_symbol: u.enclosing_symbol.clone(),
                    line: u.line,
                    kind: if u.kind == UnresolvedRefKind::Call {
                        0
                    } else {
                        1
                    },
                    raw_target: u.raw_target.clone(),
                    reason_kind: rk,
                    detail,
                    candidates: cands,
                }
            })
            .collect(),
        file_deps: res.file_deps.iter().cloned().collect(),
        waiter_keys: res.waiter_keys.iter().cloned().collect(),
        summary_rel_path: res.summary.rel_path.clone(),
        summary_module_name: res.summary.module_name.clone(),
        summary_content_blake3: res.summary.content_blake3.clone(),
        summary_body_fp: res.summary.body_fp.clone(),
        summary_resolution_fp: res.summary.resolution_fp.clone(),
        summary_completeness: if res.summary.resolution_completeness
            == IrResolutionCompleteness::Complete
        {
            0
        } else {
            1
        },
        summary_has_wildcard: res.summary.has_wildcard_import,
        summary_parse_err_cnt: res.summary.parse_error_count,
        file_resolution_fp: res.file_resolution_fp.clone(),
        resolution_fp: res.resolution_fp.clone(),
        rejected_kt_paths: inv.rejected_kt_paths.iter().cloned().collect(),
        colocated_java_paths: inv.colocated_java_paths.iter().cloned().collect(),
    }
}

fn dto_to_res(
    d: KtResolvedDto,
    parse_status: KotlinParseStatus,
) -> (FileResolutionOutput, KotlinPhysicalInventory) {
    let nodes = d
        .nodes
        .into_iter()
        .map(|n| IrNode {
            canonical_key: n.canonical_key,
            file_path: n.file_path,
            module_name: n.module_name,
            container: n.container,
            name: n.name,
            qualified_name: n.qualified_name,
            kind: n.kind,
            start_line: n.start_line,
            end_line: n.end_line,
            identity_kind: if n.is_module {
                NodeIdentityKind::Module
            } else {
                NodeIdentityKind::Symbol
            },
            identity_stability: if n.stability == 0 {
                IrIdentityStability::DurableCanonical
            } else {
                IrIdentityStability::SnapshotOrdinalOnly
            },
            has_parse_error: n.has_parse_error,
            ast_v2_fp: n.ast_v2_fp,
            resolution_fp: n.resolution_fp,
            docstring: None,
        })
        .collect();

    let edges = d
        .edges
        .into_iter()
        .map(|e| {
            let prov = match e.prov {
                0 => EdgeProvenanceKind::LexicalDirectCall,
                1 => EdgeProvenanceKind::ImportedDirectCall,
                2 => EdgeProvenanceKind::ModuleQualifiedCall,
                3 => EdgeProvenanceKind::WildcardImportResolution,
                4 => EdgeProvenanceKind::SelfDirectMethodCall,
                5 => EdgeProvenanceKind::SuperMethodDispatch,
                6 => EdgeProvenanceKind::TypeAnnotationMethodDispatch,
                7 => EdgeProvenanceKind::ExplicitClassBase,
                8 => EdgeProvenanceKind::ImplementsInterface,
                _ => EdgeProvenanceKind::InterfaceExtends,
            };
            IrEdge::new(
                e.src,
                e.dst,
                if e.rel == 0 {
                    RelationKind::Calls
                } else {
                    RelationKind::Inherits
                },
                prov,
                e.site_file,
                e.site_line,                    Vec::new(),
                )
        })
        .collect();

    let mut unresolved: Vec<UnresolvedReference> = d
        .unresolved
        .into_iter()
        .map(|u| {
            let reason = match u.reason_kind {
                0 => UnresolvedRefReason::ExternalOrMissingModule,
                1 => UnresolvedRefReason::SymbolNotFoundInModule,
                2 => UnresolvedRefReason::DynamicReceiver,
                3 => UnresolvedRefReason::DynamicCallee,
                4 => UnresolvedRefReason::AmbiguousTarget {
                    candidates: u.candidates,
                },
                5 => UnresolvedRefReason::WildcardSourceUnavailable,
                _ => UnresolvedRefReason::UnsupportedBuildConfig { detail: u.detail },
            };
            UnresolvedReference {
                file: u.file,
                enclosing_symbol: u.enclosing_symbol,
                line: u.line,
                kind: if u.kind == 0 {
                    UnresolvedRefKind::Call
                } else {
                    UnresolvedRefKind::Inheritance
                },
                raw_target: u.raw_target,
                reason,
            }
        })
        .collect();
    unresolved.sort();
    unresolved.dedup();

    let summary = FileIrSummary {
        rel_path: d.summary_rel_path,
        module_name: d.summary_module_name,
        content_blake3: d.summary_content_blake3,
        body_fp: d.summary_body_fp,
        resolution_fp: d.summary_resolution_fp,
        resolution_completeness: if d.summary_completeness == 0 {
            IrResolutionCompleteness::Complete
        } else {
            IrResolutionCompleteness::ConservativeApproximate
        },
        has_wildcard_import: d.summary_has_wildcard,
        parse_error_count: d.summary_parse_err_cnt,
        capability: FileCapability {
            language: "kotlin".to_string(),
            analysis_tier: 1,
            parse_status: parse_status.as_str().to_string(),
            symbol_resolution: if parse_status == KotlinParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "ast_v2_local".to_string()
            },
            call_graph: if parse_status == KotlinParseStatus::Failed {
                "unavailable".to_string()
            } else {
                "kotlin_ast_v2_cross_file".to_string()
            },
            unresolved_references: unresolved.len() as u32,
        },
    };

    let inv = KotlinPhysicalInventory {
        rejected_kt_paths: d.rejected_kt_paths.into_iter().collect(),
        colocated_java_paths: d.colocated_java_paths.into_iter().collect(),
    };

    (
        FileResolutionOutput {
            nodes,
            edges,
            unresolved,
            file_deps: d.file_deps.into_iter().collect(),
            waiter_keys: d.waiter_keys.into_iter().collect(),
            summary,
            file_resolution_fp: d.file_resolution_fp,
            resolution_fp: d.resolution_fp,
        },
        inv,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_ir::WorkspaceGraphBuilder;

    #[test]
    fn kt_pub_04_ktirv_v1_tamper_matrix_and_unknown_empty_hydration() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "src/main/kotlin/app/Prov.kt".to_string(),
            b"package app\nfun pub() {}\n".to_vec(),
        );
        srcs.insert(
            "src/main/kotlin/app/Use.kt".to_string(),
            b"package app\nfun go() { pub() }\n".to_vec(),
        );
        let kb = KotlinGraphBuilder::build_from_sources(&srcs);
        let entries = kb.export_cache_entries().unwrap();
        let hydrated: Vec<HydratedPartitionFile> = entries
            .into_iter()
            .map(|e| HydratedPartitionFile {
                rel_path: e.rel_path,
                partition: e.partition.to_string(),
                content_blake3: e.content_blake3,
                body_fp: e.body_fp,
                file_resolution_fp: e.file_resolution_fp,
                resolution_fp: e.resolution_fp,
                resolution_completeness: e.resolution_completeness.to_string(),
                parse_status: e.parse_status,
                parse_error_count: e.parse_error_count,
                has_wildcard_import: e.has_wildcard_import,
                parsed_payload: e.parsed_payload,
                resolved_payload: e.resolved_payload,
                expected_file_deps: e.forward_file_deps,
                expected_waiter_keys: e.unresolved_waiter_keys,
            })
            .collect();

        for (offset, val) in [(8usize, 2u32), (8, 99), (12, 2), (16, 2), (20, 2)] {
            let mut tam = hydrated.clone();
            for row in &mut tam {
                row.parsed_payload[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
                row.resolved_payload[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
            }
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::IncompatiblePartition(_))
            ));
        }

        // Bad magic, truncated, mixed framing
        {
            let mut tam = hydrated.clone();
            tam[0].parsed_payload[0] = b'X';
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::Codec(_))
            ));
        }
        {
            let mut tam = hydrated.clone();
            tam[0].parsed_payload.truncate(30);
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::Codec(_))
            ));
        }
        {
            let mut tam = hydrated.clone();
            tam[0].parsed_payload[8..12].copy_from_slice(&2u32.to_le_bytes());
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::Codec(_))
            ));
        }
        // cross_row_kotlin_physical_inventory_mismatch across two valid KTIRV v1 rows
        {
            let mut inv_other = KotlinPhysicalInventory::default();
            inv_other
                .colocated_java_paths
                .insert("src/main/java/other/Peer.java".to_string());
            let kb_other = KotlinGraphBuilder::build_from_sources_with_inventory(&srcs, &inv_other);
            let other_entries = kb_other.export_cache_entries().unwrap();
            let e1 = &other_entries[1];
            let mut tam = hydrated.clone();
            tam[1] = HydratedPartitionFile {
                rel_path: e1.rel_path.clone(),
                partition: e1.partition.to_string(),
                content_blake3: e1.content_blake3.clone(),
                body_fp: e1.body_fp.clone(),
                file_resolution_fp: e1.file_resolution_fp.clone(),
                resolution_fp: e1.resolution_fp.clone(),
                resolution_completeness: e1.resolution_completeness.to_string(),
                parse_status: e1.parse_status.clone(),
                parse_error_count: e1.parse_error_count,
                has_wildcard_import: e1.has_wildcard_import,
                parsed_payload: e1.parsed_payload.clone(),
                resolved_payload: e1.resolved_payload.clone(),
                expected_file_deps: e1.forward_file_deps.clone(),
                expected_waiter_keys: e1.unresolved_waiter_keys.clone(),
            };
            let refs: Vec<_> = tam.iter().collect();
            assert!(matches!(
                KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
                Err(IrCacheError::Integrity(_))
            ));
        }

        // Unknown empty hydration fail-closed
        let mut empty_hyd = WorkspaceGraphBuilder::from_hydrated_snapshot(
            &[],
            &BTreeMap::new(),
            16 * 1024 * 1024,
            64 * 1024 * 1024,
        )
        .unwrap();
        let mut upd_unk = BTreeMap::new();
        upd_unk.insert(
            "src/main/kotlin/p/A.kt".to_string(),
            b"package p\nfun a() {}\n".to_vec(),
        );
        let err = empty_hyd
            .apply_changes(&upd_unk, &BTreeSet::new(), &BTreeMap::new(), &BTreeSet::new())
            .unwrap_err();
        assert!(matches!(err, IrInvariantError::DanglingEdgeSource { .. }));
    }

    #[test]
    fn impl_gap_01_scoped_taint_waiters_and_hydrated_integrity() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "mod-a/src/main/kotlin/a/App.kt".to_string(),
            b"package a\nfun main() {\n    ping()\n}\n".to_vec(),
        );
        srcs.insert(
            "mod-a/src/main/kotlin/a/Prov.kt".to_string(),
            b"package a\nfun ping() {}\n".to_vec(),
        );
        srcs.insert(
            "mod-b/src/main/kotlin/b/AppB.kt".to_string(),
            b"package b\nfun run() {\n    ok()\n}\n".to_vec(),
        );
        srcs.insert(
            "mod-b/src/main/kotlin/b/ProvB.kt".to_string(),
            b"package b\nfun ok() {}\n".to_vec(),
        );

        let mut kb = KotlinGraphBuilder::build_from_sources(&srcs);
        assert!(kb.graph().dependencies.unresolved_module_waiters.is_empty());

        let clean_entries = kb.export_cache_entries().unwrap();
        let mut tam_hydrated: Vec<HydratedPartitionFile> = clean_entries
            .into_iter()
            .map(|e| HydratedPartitionFile {
                rel_path: e.rel_path,
                partition: e.partition.to_string(),
                content_blake3: e.content_blake3,
                body_fp: e.body_fp,
                file_resolution_fp: e.file_resolution_fp,
                resolution_fp: e.resolution_fp,
                resolution_completeness: e.resolution_completeness.to_string(),
                parse_status: e.parse_status,
                parse_error_count: e.parse_error_count,
                has_wildcard_import: e.has_wildcard_import,
                parsed_payload: e.parsed_payload,
                resolved_payload: e.resolved_payload,
                expected_file_deps: e.forward_file_deps,
                expected_waiter_keys: e.unresolved_waiter_keys,
            })
            .collect();
        tam_hydrated[0].expected_waiter_keys.insert("kt:pkg:bogus".to_string());
        let refs: Vec<_> = tam_hydrated.iter().collect();
        assert!(matches!(
            KotlinGraphBuilder::from_hydrated_entries(&refs, 16 * 1024 * 1024, 64 * 1024 * 1024, &mut 0),
            Err(IrCacheError::Integrity(_))
        ));

        let mut inv = KotlinPhysicalInventory::default();
        inv.colocated_java_paths
            .insert("mod-a/src/main/java/a/Peer.java".to_string());
        let rep = kb
            .apply_changes_with_inventory(&BTreeMap::new(), &BTreeSet::new(), Some(&inv), |_, _| Ok(()))
            .unwrap();
        assert!(rep.reparsed_files.is_empty());
        assert!(rep.reresolved_files.contains("mod-a/src/main/kotlin/a/App.kt"));
        assert!(!rep.reresolved_files.contains("mod-b/src/main/kotlin/b/AppB.kt"));
        assert!(!rep.reresolved_files.contains("mod-b/src/main/kotlin/b/ProvB.kt"));
        assert!(kb
            .graph()
            .dependencies
            .unresolved_module_waiters
            .contains_key("kt:root_java:mod-a:main"));

        inv.rejected_kt_paths
            .insert("mod-a/src/main/kotlin/a/Bad.kt".to_string());
        let rep2 = kb
            .apply_changes_with_inventory(&BTreeMap::new(), &BTreeSet::new(), Some(&inv), |_, _| Ok(()))
            .unwrap();
        assert!(rep2.reparsed_files.is_empty());
        assert!(rep2.reresolved_files.contains("mod-a/src/main/kotlin/a/App.kt"));
        assert!(!rep2.reresolved_files.contains("mod-b/src/main/kotlin/b/AppB.kt"));
        assert!(kb
            .graph()
            .dependencies
            .unresolved_module_waiters
            .contains_key("kt:root_rej:mod-a:main"));
        assert!(kb
            .graph()
            .dependencies
            .unresolved_module_waiters
            .contains_key("kt:root_java:mod-a:main"));
    }

    #[test]
    fn p2d_def010_kotlin_unaligned_valid_slice_and_cap_exceeded() {
        let mut srcs = BTreeMap::new();
        srcs.insert(
            "src/main/kotlin/app/Prov.kt".to_string(),
            b"package app\nfun pub() {}\n".to_vec(),
        );
        srcs.insert(
            "src/main/kotlin/app/Use.kt".to_string(),
            b"package app\nfun go() { pub() }\n".to_vec(),
        );
        let kb = KotlinGraphBuilder::build_from_sources(&srcs);
        let entries = kb.export_cache_entries().unwrap();
        let entry = &entries[0];

        let mut p_backing = rkyv::util::AlignedVec::<16>::with_capacity(entry.parsed_payload.len() + 1);
        p_backing.push(0xAA);
        p_backing.extend_from_slice(&entry.parsed_payload);
        let p_unaligned = &p_backing[1..];
        assert_ne!(p_unaligned.as_ptr() as usize % 16, 0);
        let mut acc = 0usize;
        let p_dec = decode_kt_parsed_v1(p_unaligned, usize::MAX, usize::MAX, &mut acc).unwrap();
        assert_eq!(p_dec.rel_path, entry.rel_path);

        let mut r_backing = rkyv::util::AlignedVec::<16>::with_capacity(entry.resolved_payload.len() + 1);
        r_backing.push(0xBB);
        r_backing.extend_from_slice(&entry.resolved_payload);
        let r_unaligned = &r_backing[1..];
        assert_ne!(r_unaligned.as_ptr() as usize % 16, 0);
        let mut racc = 0usize;
        let (r_dec, _) = decode_kt_resolved_v1(
            r_unaligned,
            usize::MAX,
            usize::MAX,
            &mut racc,
            KotlinParseStatus::Ok,
        )
        .unwrap();
        assert_eq!(r_dec.summary.rel_path, entry.rel_path);

        let mut cap_acc = 0usize;
        assert!(matches!(
            decode_kt_parsed_v1(
                &entry.parsed_payload,
                entry.parsed_payload.len() - 1,
                usize::MAX,
                &mut cap_acc,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
        let mut cap_acc2 = 0usize;
        assert!(matches!(
            decode_kt_resolved_v1(
                &entry.resolved_payload,
                usize::MAX,
                entry.resolved_payload.len() - 1,
                &mut cap_acc2,
                KotlinParseStatus::Ok,
            ),
            Err(IrCacheError::CapExceeded(_))
        ));
    }
}

mod compact_driver {
    use super::*;
    use crate::compact_ir::CompactGraphSink;
    use crate::export_index::{ExportSummaryIndex, SummaryCapacity};
    use crate::partition_driver::{
        add_work, admit_partition_index, admit_working_set, compact_error, DependencySink,
        LanguagePartitionDriver, SourceBatch, SourceBatches, RESOLVER_ROW_WIDTH,
    };
    use crate::publish::PublishError;
    use crate::resource::ResourceGovernor;
    use crate::workspace_ir::PartitionKind;

    #[derive(Default)]
    pub(crate) struct KotlinPartitionDriver {
        parser: crate::kotlin_lang::KotlinParser,
        exports: ExportSummaryIndex<KotlinFileExtraction>,
    }

    fn summary_capacity(ext: &KotlinFileExtraction) -> Result<SummaryCapacity, ResourceBudgetError> {
        let mut bytes = SummaryCapacity::default();
        bytes.texts([&ext.rel_path, &ext.body_fp, &ext.package_name, &ext.module_key])?;
        match &ext.source_root {
            KotlinSourceRoot::Clean { module_prefix, source_set }
            | KotlinSourceRoot::Kmp { module_prefix, source_set } => bytes.texts([module_prefix, source_set])?,
            KotlinSourceRoot::Unclassified => {}
        }
        bytes.rows(&ext.imports)?;
        for import in &ext.imports {
            match &import.kind {
                KotlinImportKind::Explicit { fq_path, alias } => {
                    bytes.text(fq_path)?;
                    bytes.texts(alias)?;
                }
                KotlinImportKind::Wildcard { package_prefix } => bytes.text(package_prefix)?,
            }
        }
        bytes.rows(&ext.symbols)?;
        for symbol in &ext.symbols {
            bytes.key(&symbol.symbol_key)?;
            bytes.texts([&symbol.key, &symbol.name, &symbol.qualified_name, &symbol.kind])?;
            bytes.texts(symbol.container.iter().chain(&symbol.full_sig).chain(&symbol.sig_hash).chain(&symbol.return_type))?;
            bytes.fingerprint(&symbol.fingerprint)?;
            bytes.strings(&symbol.type_params)?;
            bytes.rows(&symbol.params)?;
            for param in &symbol.params {
                bytes.texts([&param.name, &param.type_raw, &param.base_type])?;
            }
        }
        bytes.rows(&ext.supertypes)?;
        for supertype in &ext.supertypes {
            bytes.texts([&supertype.owner_class_key, &supertype.raw_type_name, &supertype.simple_name])?;
            bytes.texts(&supertype.owner_ctor_key)?;
            bytes.rows(&supertype.ctor_args)?;
            for arg in &supertype.ctor_args {
                if let KotlinArgKind::TypedVar { base_type, .. } = &arg.kind {
                    bytes.text(base_type)?;
                }
            }
        }
        Ok(bytes)
    }

    impl LanguagePartitionDriver for KotlinPartitionDriver {
        fn kind(&self) -> PartitionKind {
            PartitionKind::Kotlin
        }

        fn extract_batch(
            &mut self, batch: &SourceBatch<'_>, sink: &mut CompactGraphSink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let mut scratch = batch.rust_scratch(gov)?;
            let mut ext = self.parser.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?;
            let summary = crate::partition_driver::declaration_file(
                &ext.rel_path, &ext.package_name, &ext.body_fp,
            );
            let file = sink.emit_file(&summary, gov).map_err(compact_error)?;
            crate::partition_driver::emit_declaration_nodes(file, declaration_nodes(&ext), sink, gov)?;
            ext.call_sites = Vec::new();
            ext.ctor_delegations = Vec::new();
            let capacity = summary_capacity(&ext)?;
            self.exports.insert(ext.rel_path.clone(), ext, capacity, gov)?;
            self.parser.reset();
            Ok(())
        }

        fn resolve_partition(
            &mut self, batches: &SourceBatches<'_>, sink: &mut CompactGraphSink,
            deps: &mut DependencySink, gov: &mut ResourceGovernor,
        ) -> Result<(), PublishError> {
            let kind = self.kind();
            let exports = std::mem::take(&mut self.exports);
            const INDEX: &str = "kotlin-declaration-index";
            let mut declarations = 0;
            let mut supers = 0;
            let mut key_bytes = 0;
            let mut path_bytes = 0;
            for ext in exports.entries().values() {
                declarations = add_work(declarations, ext.symbols.len(), INDEX)?;
                supers = add_work(supers, ext.supertypes.len(), INDEX)?;
                path_bytes = add_work(path_bytes, ext.rel_path.len() + 128, INDEX)?;
                for symbol in &ext.symbols {
                    key_bytes = add_work(key_bytes, symbol.key.len() + std::mem::size_of::<String>(), INDEX)?;
                }
            }
            for path in batches.inventory.kotlin_inventory.rejected_kt_paths.iter()
                .chain(&batches.inventory.kotlin_inventory.colocated_java_paths) {
                path_bytes = add_work(path_bytes, path.len() + 128, INDEX)?;
            }
            // Grouped visibility, named and FQN lookups, owner members, and
            // root/taint indices retain copies while the export map is live.
            let _index = admit_partition_index(gov, INDEX, &[
                (declarations, 512), (8, key_bytes), (8, path_bytes), (supers, 256),
            ])?;
            let ctx = WorkspaceIndex::build(exports.entries(), &batches.inventory.kotlin_inventory);
            batches.process(kind, gov, |batch, gov| {
                let mut scratch = batch.rust_scratch(gov)?;
                let ext = self.parser.extract_with_scratch(&batch.entry.rel_path, batch.bytes(), &mut scratch)?;
                const RESOURCE: &str = "kotlin-resolver-collections";
                // Applicability and ancestry temporaries are reused between
                // calls. Borrowed lookup cohorts and possible copied keys need
                // a single envelope. Taint and dependency paths are unique
                // within the file and can include foreign roots.
                let _resolution = admit_working_set(gov, RESOURCE, &[
                    (ext.symbols.len(), RESOLVER_ROW_WIDTH), (4, batch.bytes().len()),
                    (4, key_bytes), (4, path_bytes),
                ])?;
                let mut output = ResolverOutputAdmission::new(gov)?;
                let mut resolved = resolve_file_with_admission(&ext, &ctx, Some(&mut output))?;
                sink.update_file(&resolved.summary, gov).map_err(compact_error)?;
                resolved.edges.sort_unstable();
                resolved.edges.dedup();
                for edge in &resolved.edges {
                    sink.emit_edge(edge, gov).map_err(compact_error)?;
                }
                for unresolved in &resolved.unresolved {
                    sink.emit_unresolved(unresolved, gov).map_err(compact_error)?;
                }
                deps.emit(
                    sink, kind, &ext.rel_path, resolved.file_deps.iter().map(String::as_str),
                    resolved.waiter_keys.iter().map(String::as_str), false, gov,
                )?;
                self.parser.reset();
                Ok(())
            })
        }
    }
}

pub(crate) use compact_driver::KotlinPartitionDriver;
